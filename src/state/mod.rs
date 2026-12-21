pub mod cert_revocations;
pub mod push_state;
pub mod push_tokens;
pub mod queues;
pub mod registry;
pub mod storage;
pub mod user_identity;

/// После drop в тестах sled иногда ещё удерживает файловую блокировку.
/// sled 0.34 оборачивает WouldBlock в io::ErrorKind::Other с текстом.
/// Повторяем только эту ошибку при открытии уже закрытой тестовой базы.
#[cfg(test)]
fn reopen<T>(mut open: impl FnMut() -> anyhow::Result<T>) -> anyhow::Result<T> {
    use std::time::{Duration, Instant};

    let start = Instant::now();
    loop {
        let err = match open() {
            Ok(value) => return Ok(value),
            Err(err) => err,
        };
        let transient = matches!(err.downcast_ref::<sled::Error>(), Some(sled::Error::Io(io))
            if io.to_string().starts_with("could not acquire lock on ")
                && io.to_string().contains("kind: WouldBlock"));
        if !transient || start.elapsed() >= Duration::from_secs(2) {
            return Err(err);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(test)]
fn reopen_db(path: impl AsRef<std::path::Path>) -> sled::Db {
    reopen(|| Ok(sled::open(&path)?)).unwrap()
}

#[test]
fn reopen_only_retries_transient_database_locks() {
    let mut attempts = 0;
    let result = reopen(|| {
        attempts += 1;
        let message = match attempts {
            1 => "could not acquire lock on db: Os { kind: WouldBlock }",
            2 => "could not acquire lock on db: Os { kind: PermissionDenied }",
            _ => panic!("a permanent error must stop the retry"),
        };
        Err::<(), _>(sled::Error::Io(std::io::Error::other(message)).into())
    });
    assert!(result.unwrap_err().to_string().contains("PermissionDenied"));
    assert_eq!(attempts, 2);
}
