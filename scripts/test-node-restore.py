"""Cold-restore smoke test on synthetic data. Never opens an operator volume."""

import pathlib
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time


def start_and_stop(binary, root):
    root.mkdir(exist_ok=True, mode=0o700)
    log = root.parent / (root.name + ".log")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    # Do not inherit a configured NODE_IDENTITY_KEY or read the caller's .env.
    env = dict(STORAGE_PATH=str(root), BIND_HOST="127.0.0.1",
               BIND_PORT=str(port), METRICS_ENABLED="false",
               PUSH_ENABLED="false", RUST_LOG="info", NO_COLOR="1")
    with log.open("wb") as stream:
        process = subprocess.Popen([binary], cwd=root, env=env, stdout=stream,
                                   stderr=subprocess.STDOUT)
        try:
            for _ in range(200):
                if process.poll() is not None:
                    raise RuntimeError("Node exited before becoming ready")
                if b"listening on" in log.read_bytes():
                    break
                time.sleep(0.1)
            else:
                raise TimeoutError("Node did not start")
            process.send_signal(signal.SIGTERM)
            if process.wait(timeout=20):
                raise RuntimeError("Unclean shutdown")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
    data = log.read_bytes()
    keys = [re.search(name + rb"=([0-9a-f]{64})\b", data)
            for name in (b"node_key", b"node_identity_key")]
    if not all(keys) or b"storage flushed on shutdown" not in data:
        raise RuntimeError("Missing identity or storage flush")
    if (root / "node_identity_key").stat().st_mode & 0o077:
        raise RuntimeError("Unexpected key permissions")
    return tuple(match.group(1) for match in keys)


def main():
    source = pathlib.Path(sys.argv[1]).resolve(strict=True)
    target = pathlib.Path(sys.argv[-1]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="node-restore-") as directory:
        root = pathlib.Path(directory)
        original = start_and_stop(source, root / "original")
        shutil.copytree(root / "original", root / "restored")
        restored = start_and_stop(target, root / "restored")
        if restored != original:
            raise RuntimeError("Public identity changed on restore")
        print("Cold restore preserved both public keys and private file permissions")


if __name__ == "__main__":
    main()
