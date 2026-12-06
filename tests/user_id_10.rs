//! Вход по идентификатору пользователя 10.0 (`docs/user-id.md`) на живой
//! ноде: цепочка `user_id → корень → сертификат v2 → статик Noise`, кеш
//! состояния ключей, связка с ключом аккаунта, ротация и подписанный отзыв.
//! Фаза 2: адрес сессии 10.0 — `user_id` (очереди, доставка, пуш-токены,
//! лимиты), он не меняется при ротации корня.
//!
//! Аккаунт — из тест-векторов ядра (seed `0x11…`): его genesis, событие
//! ротации и следующий ключ (SLH-DSA-SHA2-256s, выводится из seed так же,
//! как в ядре) — общие с клиентом trust_utils 10.0.

mod common;

use anyhow::{Result, bail};
use std::time::Duration;

use common::{
    Conn, FRAME_MAX, HANDSHAKE_TIMEOUT, ServerHandle, confirm, connect, connect_as, decode,
    device_key, encode_delivery_ack, expect_auth_ok, expect_connection_gone, expect_incoming,
    issue_device_cert, next_frame, next_incoming_within, random_identity, send_and_read_ack,
    spawn_server, spawn_server_with_internals, unix_now_secs, user_id_of,
};
use ed25519_dalek::{Signer as _, SigningKey};
use prost::Message as _;
use serde_json::Value;
use sha2::{Digest as _, Sha256, Sha512};
use sha3::Sha3_256;
use slh_dsa::signature::Keypair as _;
use tokio::net::TcpStream;
use trust_message_tcp::config::LimitsConfig;
use trust_message_tcp::net::noise::NoiseFramed;
use trust_message_tcp::wire::{self, Frame, QueueRejectReason, frame};

const DAY: u64 = 24 * 3600;
const DEVICE: u16 = 3;
const SCOPE_SEND: u32 = wire::DeviceCertScope::Send as u32;
const ALL_DEVICES: u32 = u32::MAX;
/// Ключ подписи устройства в сертификатах v2 этих тестов: после ротации
/// он же `identity_key` hello.
const DEVICE_SIGNING_KEY: [u8; 32] = [0x5a; 32];

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/user_id_10.json")).unwrap()
}

fn unhex(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().expect("hex string")).unwrap()
}

/// Аккаунт векторов: ключ, `user_id`, доказательства genesis и после
/// первой ротации.
struct Account {
    key: SigningKey,
    user_id: Vec<u8>,
    genesis_proof: Vec<u8>,
    rotated_proof: Vec<u8>,
}

impl Account {
    fn id(&self) -> [u8; 32] {
        self.user_id.as_slice().try_into().unwrap()
    }

    fn key_bytes(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }
}

fn account() -> Account {
    let v = vectors();
    let seed: [u8; 32] = unhex(&v["account_seed"]).try_into().unwrap();
    Account {
        key: SigningKey::from_bytes(&seed),
        user_id: unhex(&v["user_id"]),
        genesis_proof: unhex(&v["identity_proof_genesis"]),
        rotated_proof: unhex(&v["rotation_1"]["identity_proof"]),
    }
}

/// Корень после первой ротации: SLH-DSA-SHA2-256s поколения 1, выведенный
/// из seed аккаунта (`USER_ID_10.md` §2.2).
fn rotated_root(account: &Account) -> slh_dsa::SigningKey<slh_dsa::Sha2_256s> {
    let mut info = b"TM-UID-next-v1".to_vec();
    info.push(0x05);
    info.extend_from_slice(&1u32.to_be_bytes());
    let mut okm = [0u8; 96];
    hkdf::Hkdf::<sha2::Sha256>::new(Some(b"TM-UID-v1"), account.key.as_bytes())
        .expand(&info, &mut okm)
        .unwrap();
    let key = slh_dsa::SigningKey::slh_keygen_internal(&okm[..32], &okm[32..64], &okm[64..]);
    assert_eq!(
        key.verifying_key().to_vec(),
        unhex(&vectors()["next_public_slh_dsa_sha2_256s"])
    );
    key
}

/// Чем подписан корень.
enum Root<'a> {
    Ed25519(&'a SigningKey),
    SlhSha2_256s(&'a slh_dsa::SigningKey<slh_dsa::Sha2_256s>),
}

impl Root<'_> {
    /// `root_sig` (`USER_ID_10.md` §3).
    fn sign(&self, ctx: &[u8], body: &[u8]) -> Vec<u8> {
        let (alg, label): (u16, &[u8]) = match self {
            Self::Ed25519(_) => (0x0001, b"TM-SIG-Ed25519-SHA512"),
            Self::SlhSha2_256s(_) => (0x0011, b"TM-SIG-SLH-DSA-SHA2-256s"),
        };
        let mut prime = b"CompositeAlgorithmSignatures2025".to_vec();
        prime.extend_from_slice(label);
        prime.push(ctx.len() as u8);
        prime.extend_from_slice(ctx);
        prime.extend_from_slice(&Sha512::digest(body));
        let (classic, pq) = match self {
            Self::Ed25519(key) => (key.sign(&prime).to_bytes().to_vec(), Vec::new()),
            Self::SlhSha2_256s(key) => (
                Vec::new(),
                key.try_sign_with_context(&prime, label, None)
                    .unwrap()
                    .to_vec(),
            ),
        };
        let mut out = alg.to_be_bytes().to_vec();
        out.extend_from_slice(&(classic.len() as u16).to_be_bytes());
        out.extend_from_slice(&classic);
        out.extend_from_slice(&(pq.len() as u16).to_be_bytes());
        out.extend_from_slice(&pq);
        out
    }
}

/// Сертификат устройства v2 (`USER_ID_10.md` §5.1).
#[allow(clippy::too_many_arguments)]
fn cert_v2(
    root: &Root<'_>,
    user_id: &[u8],
    root_seq: u32,
    device_id: u32,
    transport_key: &[u8; 32],
    scope: u32,
    not_before: u64,
    not_after: u64,
) -> Vec<u8> {
    let mut body = vec![0x02, 0x00, 0x01];
    body.extend_from_slice(user_id);
    body.extend_from_slice(&root_seq.to_be_bytes());
    body.extend_from_slice(&device_id.to_be_bytes());
    body.extend_from_slice(&[1, 0x01, 0x00, 0x20]);
    body.extend_from_slice(transport_key);
    body.extend_from_slice(&[1, 0x02, 0x00, 0x20]);
    body.extend_from_slice(&DEVICE_SIGNING_KEY);
    body.extend_from_slice(&scope.to_be_bytes());
    body.extend_from_slice(&not_before.to_be_bytes());
    body.extend_from_slice(&not_after.to_be_bytes());
    let signature = root.sign(b"TM-DEVCERT-v2", &body);
    body.extend_from_slice(&signature);
    body
}

/// Подписанный отзыв (`USER_ID_10.md` §5.2).
fn revocation(
    root: &Root<'_>,
    user_id: &[u8],
    root_seq: u32,
    device_id: u32,
    issued_before: u64,
) -> Vec<u8> {
    let mut body = vec![0x01, 0x00, 0x01];
    body.extend_from_slice(user_id);
    body.extend_from_slice(&root_seq.to_be_bytes());
    body.extend_from_slice(&device_id.to_be_bytes());
    body.extend_from_slice(&issued_before.to_be_bytes());
    body.extend_from_slice(&0i64.to_be_bytes());
    let signature = root.sign(b"TM-DEVREV-v1", &body);
    body.extend_from_slice(&signature);
    body
}

/// Hello с полями 5–7 и статиком `static_secret`. Сессия подтверждается,
/// если нода её пустила; иначе соединение закрыто или не открылось.
async fn connect_with(
    server: &ServerHandle,
    static_secret: &[u8; 32],
    hello: wire::NoiseClientHello,
) -> Result<Conn> {
    let stream = TcpStream::connect(server.addr).await?;
    let inner = NoiseFramed::connect_with_hello(
        stream,
        &server.node_public,
        static_secret,
        &hello,
        HANDSHAKE_TIMEOUT,
        FRAME_MAX,
    )
    .await?;
    confirm(inner).await
}

/// Вход ключом аккаунта с идентичностью 10.0.
async fn account_login(
    server: &ServerHandle,
    key: &SigningKey,
    user_id: &[u8],
    proof: &[u8],
) -> Result<Conn> {
    connect_with(
        server,
        &key.to_scalar_bytes(),
        wire::NoiseClientHello {
            identity_key: key.verifying_key().to_bytes().to_vec(),
            device_id: Some(1),
            user_id: user_id.to_vec(),
            identity_proof: proof.to_vec(),
            ..Default::default()
        },
    )
    .await
}

/// Делегированный вход по сертификату v2 на корне genesis: `identity_key`
/// — ключ аккаунта (так делает клиент, пока корень не повёрнут).
async fn device_login(
    server: &ServerHandle,
    account: &Account,
    proof: &[u8],
    device_secret: &[u8; 32],
    device_id: u16,
    cert: Vec<u8>,
) -> Result<Conn> {
    device_login_as(
        server,
        &account.key_bytes(),
        &account.user_id,
        proof,
        device_secret,
        device_id,
        cert,
    )
    .await
}

/// Делегированный вход по сертификату v2 с заданным `identity_key` (после
/// ротации — ключ подписи устройства из сертификата).
async fn device_login_as(
    server: &ServerHandle,
    identity_key: &[u8; 32],
    user_id: &[u8],
    proof: &[u8],
    device_secret: &[u8; 32],
    device_id: u16,
    cert: Vec<u8>,
) -> Result<Conn> {
    connect_with(
        server,
        device_secret,
        wire::NoiseClientHello {
            identity_key: identity_key.to_vec(),
            device_id: Some(u32::from(device_id)),
            user_id: user_id.to_vec(),
            identity_proof: proof.to_vec(),
            device_cert_v2: cert,
            ..Default::default()
        },
    )
    .await
}

/// Чужой аккаунт 10.0 на корне genesis: ключ и его `user_id` с
/// доказательством. Коммитмент следующего ключа ноде проверять не нужно —
/// любые 32 байта.
struct Peer {
    key: SigningKey,
    user_id: [u8; 32],
    proof: Vec<u8>,
}

fn peer() -> Peer {
    let key = random_identity();
    let record = root_record(&key.verifying_key().to_bytes(), &[0x77; 32]);
    Peer {
        user_id: user_id_of_record(&record),
        proof: proof_of(&record, &[]),
        key,
    }
}

async fn peer_login(server: &ServerHandle, peer: &Peer, device_id: u16) -> Result<Conn> {
    connect_with(
        server,
        &peer.key.to_scalar_bytes(),
        wire::NoiseClientHello {
            identity_key: peer.key.verifying_key().to_bytes().to_vec(),
            device_id: Some(u32::from(device_id)),
            user_id: peer.user_id.to_vec(),
            identity_proof: peer.proof.clone(),
            ..Default::default()
        },
    )
    .await
}

/// `root_record` (`USER_ID_10.md` §2.1) с Ed25519-корнем.
fn root_record(root: &[u8; 32], next_commit: &[u8; 32]) -> Vec<u8> {
    let mut record = vec![0x01, 0x00, 0x01, 0x02, 0x00, 0x20];
    record.extend_from_slice(root);
    record.extend_from_slice(next_commit);
    record
}

fn user_id_of_record(record: &[u8]) -> [u8; 32] {
    let mut preimage = b"TM-UID-v1".to_vec();
    preimage.extend_from_slice(&record[1..]);
    Sha256::digest(&preimage).into()
}

/// `identity_proof` (§4.3).
fn proof_of(record: &[u8], events: &[Vec<u8>]) -> Vec<u8> {
    let mut proof = vec![0x01];
    proof.extend_from_slice(&(record.len() as u16).to_be_bytes());
    proof.extend_from_slice(record);
    proof.push(events.len() as u8);
    for event in events {
        proof.extend_from_slice(&(event.len() as u32).to_be_bytes());
        proof.extend_from_slice(event);
    }
    proof
}

/// Цепочка, которую строит любой, кто знает только открытый ключ
/// `victim`: genesis с этим ключом, но со своим следующим ключом, и
/// ротация на него. Секрет `victim` для этого не нужен — подпись genesis не
/// требует, а ротацию подписывает раскрытый (свой) ключ.
fn chain_over_foreign_genesis(
    victim: &[u8; 32],
    own_root: &slh_dsa::SigningKey<slh_dsa::Sha2_256s>,
) -> ([u8; 32], Vec<u8>) {
    let mut labeled = vec![0x05, 0x00, 0x40];
    labeled.extend_from_slice(&own_root.verifying_key().to_vec());
    let next_commit: [u8; 32] = Sha3_256::digest(&labeled).into();
    let record = root_record(victim, &next_commit);
    let user_id = user_id_of_record(&record);
    let mut prior_preimage = b"TM-UID-chain-v1".to_vec();
    prior_preimage.extend_from_slice(&record);
    let prior = Sha256::digest(&prior_preimage);
    let mut body = vec![0x01];
    body.extend_from_slice(&user_id);
    body.extend_from_slice(&1u32.to_be_bytes());
    body.extend_from_slice(&prior);
    body.extend_from_slice(&1u16.to_be_bytes());
    body.extend_from_slice(&labeled);
    body.extend_from_slice(&[0x99; 32]);
    body.extend_from_slice(&1_800_000_100_000i64.to_be_bytes());
    let signature = Root::SlhSha2_256s(own_root).sign(b"TM-ROT-v1", &body);
    body.extend_from_slice(&signature);
    (user_id, proof_of(&record, &[body]))
}

/// Нода сессию не открыла: хендшейк не сошёлся или соединение закрыто без
/// `AuthOk`.
async fn assert_refused(attempt: Result<Conn>, label: &str) {
    match attempt {
        Err(_) => {}
        Ok(mut conn) => assert!(
            expect_connection_gone(&mut conn).await,
            "{label}: node kept the session"
        ),
    }
}

/// Сессия открыта, и `AuthOk` несёт адрес `address`.
async fn expect_ok(attempt: Result<Conn>, address: &[u8; 32]) -> Result<Conn> {
    let mut conn = attempt?;
    expect_auth_ok(&next_frame(&mut conn).await?, address)?;
    Ok(conn)
}

/// Живая сессия закрыта нодой: `AuthError(403)` или просто закрытие.
async fn expect_closed(conn: &mut Conn) -> Result<()> {
    match conn.next_frame().await {
        Ok(None) | Err(_) => Ok(()),
        Ok(Some(bytes)) => match decode(&bytes)? {
            frame::Payload::AuthError(err) if err.code == 403 => {
                assert!(expect_connection_gone(conn).await);
                Ok(())
            }
            other => bail!("expected the session to be closed, got {other:?}"),
        },
    }
}

async fn signed_revoke(conn: &mut Conn, bytes: Vec<u8>) -> Result<wire::QueueAck> {
    conn.send_frame(
        &Frame {
            proto_version: 1,
            payload: Some(frame::Payload::RevokeDeviceCerts(wire::RevokeDeviceCerts {
                signed_revocation: bytes,
                ..Default::default()
            })),
        }
        .encode_to_vec(),
    )
    .await?;
    match decode(&next_frame(conn).await?)? {
        frame::Payload::QueueAck(ack) => Ok(ack),
        other => bail!("expected QueueAck, got {other:?}"),
    }
}

#[tokio::test]
async fn account_login_with_user_id_binds_the_key() -> Result<()> {
    let server = spawn_server("user_id_bind", LimitsConfig::default()).await?;
    let account = account();
    // Фаза 2: адрес сессии 10.0 — user_id, AuthOk несёт его.
    let _conn = expect_ok(
        account_login(
            &server,
            &account.key,
            &account.user_id,
            &account.genesis_proof,
        )
        .await,
        &account.id(),
    )
    .await?;

    // Клиент без ID 10.0 того же ключа (корень не повёрнут) входит как
    // прежде — под адресом-ключом.
    let mut legacy = connect(&server, &account.key).await?;
    expect_auth_ok(&next_frame(&mut legacy).await?, &user_id_of(&account.key))?;

    // Тот же ключ под другим user_id (другой коммитмент следующего ключа).
    let mut record = unhex(&vectors()["root_record"]);
    let last = record.len() - 1;
    record[last] ^= 1;
    let mut other_proof = vec![0x01];
    other_proof.extend_from_slice(&(record.len() as u16).to_be_bytes());
    other_proof.extend_from_slice(&record);
    other_proof.push(0);
    let mut preimage = b"TM-UID-v1".to_vec();
    preimage.extend_from_slice(&record[1..]);
    let other_id = sha2::Sha256::digest(&preimage).to_vec();
    assert_refused(
        account_login(&server, &account.key, &other_id, &other_proof).await,
        "same key, another user id",
    )
    .await;
    Ok(())
}

#[tokio::test]
async fn foreign_or_malformed_identity_is_refused() -> Result<()> {
    let server = spawn_server("user_id_foreign", LimitsConfig::default()).await?;
    let account = account();
    let stranger = random_identity();
    // Доказательство чужого аккаунта под своим ключом.
    assert_refused(
        account_login(&server, &stranger, &account.user_id, &account.genesis_proof).await,
        "foreign user id",
    )
    .await;
    // Свой ключ, чужой user_id для своего доказательства.
    let mut wrong_id = account.user_id.clone();
    wrong_id[0] ^= 1;
    assert_refused(
        account_login(&server, &account.key, &wrong_id, &account.genesis_proof).await,
        "user id does not match the proof",
    )
    .await;
    // Испорченное доказательство и ID без доказательства.
    let mut broken = account.genesis_proof.clone();
    broken.truncate(broken.len() - 1);
    assert_refused(
        account_login(&server, &account.key, &account.user_id, &broken).await,
        "truncated proof",
    )
    .await;
    assert_refused(
        account_login(&server, &account.key, &account.user_id, &[]).await,
        "user id without a proof",
    )
    .await;
    // Ни одна попытка не связала ключ: честный вход проходит.
    expect_ok(
        account_login(
            &server,
            &account.key,
            &account.user_id,
            &account.genesis_proof,
        )
        .await,
        &account.id(),
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn delegated_login_by_device_cert_v2() -> Result<()> {
    let server = spawn_server("user_id_cert_v2", LimitsConfig::default()).await?;
    let account = account();
    let root = Root::Ed25519(&account.key);
    let device = device_key();
    let now = unix_now_secs();
    let cert = |device_id: u32, transport: &[u8; 32]| {
        cert_v2(
            &root,
            &account.user_id,
            0,
            device_id,
            transport,
            SCOPE_SEND,
            now,
            now + DAY,
        )
    };

    let mut conn = expect_ok(
        device_login(
            &server,
            &account,
            &account.genesis_proof,
            &device.secret,
            DEVICE,
            cert(u32::from(DEVICE), &device.public),
        )
        .await,
        &account.id(),
    )
    .await?;
    // Права — из сертификата v2: управлять очередями он не даёт.
    conn.send_frame(
        &Frame {
            proto_version: 1,
            payload: Some(frame::Payload::ListQueues(wire::ListQueues {})),
        }
        .encode_to_vec(),
    )
    .await?;
    match decode(&next_frame(&mut conn).await?)? {
        frame::Payload::QueueAck(ack) => {
            assert!(!ack.ok);
            assert_eq!(ack.reason, QueueRejectReason::Forbidden as i32);
        }
        other => bail!("expected a forbidden QueueAck, got {other:?}"),
    }

    // На корне genesis identity_key может быть и ключом подписи устройства.
    expect_ok(
        device_login_as(
            &server,
            &DEVICE_SIGNING_KEY,
            &account.user_id,
            &account.genesis_proof,
            &device.secret,
            DEVICE,
            cert(u32::from(DEVICE), &device.public),
        )
        .await,
        &account.id(),
    )
    .await?;
    // А чужим ключом — нет.
    assert_refused(
        device_login_as(
            &server,
            &[0x44; 32],
            &account.user_id,
            &account.genesis_proof,
            &device.secret,
            DEVICE,
            cert(u32::from(DEVICE), &device.public),
        )
        .await,
        "identity key of neither the device nor the account",
    )
    .await;

    let other = device_key();
    let stranger = random_identity();
    for (label, device_id, cert) in [
        (
            "certificate signed by another key for this user id",
            DEVICE,
            cert_v2(
                &Root::Ed25519(&stranger),
                &account.user_id,
                0,
                u32::from(DEVICE),
                &device.public,
                SCOPE_SEND,
                now,
                now + DAY,
            ),
        ),
        (
            "certificate of another static",
            DEVICE,
            cert(u32::from(DEVICE), &other.public),
        ),
        (
            "certificate of another device",
            DEVICE + 1,
            cert(u32::from(DEVICE), &device.public),
        ),
        (
            "certificate of a root the node does not know yet",
            DEVICE,
            cert_v2(
                &root,
                &account.user_id,
                1,
                u32::from(DEVICE),
                &device.public,
                SCOPE_SEND,
                now,
                now + DAY,
            ),
        ),
        (
            "lifetime above the node ceiling",
            DEVICE,
            cert_v2(
                &root,
                &account.user_id,
                0,
                u32::from(DEVICE),
                &device.public,
                SCOPE_SEND,
                now,
                now + 365 * DAY,
            ),
        ),
    ] {
        assert_refused(
            device_login(
                &server,
                &account,
                &account.genesis_proof,
                &device.secret,
                device_id,
                cert,
            )
            .await,
            label,
        )
        .await;
    }
    Ok(())
}

#[tokio::test]
async fn rotation_locks_out_the_previous_root() -> Result<()> {
    let server = spawn_server("user_id_rotation", LimitsConfig::default()).await?;
    let account = account();
    let genesis_root = Root::Ed25519(&account.key);
    let rotated_key = rotated_root(&account);
    let rotated = Root::SlhSha2_256s(&rotated_key);
    let device = device_key();
    let now = unix_now_secs();

    // До ротации: вход ключом аккаунта (он связывает ключ с ID), клиент
    // без ID того же ключа и устройство v1.
    let mut before = expect_ok(
        account_login(
            &server,
            &account.key,
            &account.user_id,
            &account.genesis_proof,
        )
        .await,
        &account.id(),
    )
    .await?;
    let mut legacy_before =
        expect_ok(connect(&server, &account.key).await, &account.key_bytes()).await?;
    let v1_cert = issue_device_cert(
        &account.key,
        DEVICE,
        &device.public,
        SCOPE_SEND,
        now,
        now + DAY,
    );
    let old_cert = cert_v2(
        &genesis_root,
        &account.user_id,
        0,
        u32::from(DEVICE),
        &device.public,
        SCOPE_SEND,
        now,
        now + DAY,
    );

    // Ротация: устройство с сертификатом нового корня и цепочкой seq = 1.
    let new_cert = cert_v2(
        &rotated,
        &account.user_id,
        1,
        u32::from(DEVICE),
        &device.public,
        SCOPE_SEND,
        now,
        now + DAY,
    );
    // После ротации identity_key hello — ключ подписи устройства; ключ
    // аккаунта (повёрнутый корень genesis) на его месте не принимается.
    assert_refused(
        device_login(
            &server,
            &account,
            &account.rotated_proof,
            &device.secret,
            DEVICE,
            new_cert.clone(),
        )
        .await,
        "rotated genesis root as the identity key",
    )
    .await;
    let rotated_login = |cert: Vec<u8>| {
        device_login_as(
            &server,
            &DEVICE_SIGNING_KEY,
            &account.user_id,
            &account.rotated_proof,
            &device.secret,
            DEVICE,
            cert,
        )
    };
    // Адрес тот же: user_id ротацию переживает.
    let _after = expect_ok(rotated_login(new_cert).await, &account.id()).await?;
    // Сессии прежнего корня закрыты сразу: и сессия ID, и сессия без ID
    // ключа, связанного с этим ID.
    expect_closed(&mut before).await?;
    expect_closed(&mut legacy_before).await?;

    // Прежний корень больше ничего не открывает.
    assert_refused(
        account_login(
            &server,
            &account.key,
            &account.user_id,
            &account.genesis_proof,
        )
        .await,
        "rollback to the genesis proof",
    )
    .await;
    assert_refused(
        account_login(
            &server,
            &account.key,
            &account.user_id,
            &account.rotated_proof,
        )
        .await,
        "account key without a certificate after rotation",
    )
    .await;
    assert_refused(connect(&server, &account.key).await, "legacy login").await;
    assert_refused(
        common::connect_delegated(&server, &user_id_of(&account.key), &device, DEVICE, v1_cert)
            .await,
        "legacy device certificate",
    )
    .await;
    assert_refused(
        rotated_login(old_cert).await,
        "certificate of the rotated-out root",
    )
    .await;
    // Новый корень по-прежнему пускает (кеш на seq = 1, SLH-DSA цепочки
    // повторно не проверяется).
    let new_cert = cert_v2(
        &rotated,
        &account.user_id,
        1,
        u32::from(DEVICE),
        &device.public,
        SCOPE_SEND,
        now,
        now + DAY,
    );
    expect_ok(rotated_login(new_cert).await, &account.id()).await?;
    // Чужие ключи без ID 10.0 не затронуты.
    let stranger = random_identity();
    expect_ok(
        connect_as(&server, &stranger, Some(1), FRAME_MAX).await,
        &user_id_of(&stranger),
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn signed_revocation_closes_and_blocks_the_device() -> Result<()> {
    let server = spawn_server("user_id_revocation", LimitsConfig::default()).await?;
    let account = account();
    let root = Root::Ed25519(&account.key);
    let device = device_key();
    let now = unix_now_secs();
    let cert = || {
        cert_v2(
            &root,
            &account.user_id,
            0,
            u32::from(DEVICE),
            &device.public,
            SCOPE_SEND,
            now - 10,
            now + DAY,
        )
    };
    let login = || {
        device_login(
            &server,
            &account,
            &account.genesis_proof,
            &device.secret,
            DEVICE,
            cert(),
        )
    };
    let mut delegated = expect_ok(login().await, &account.id()).await?;

    // Подписанный отзыв принимает и делегированная сессия того же ID.
    let second = device_key();
    let mut sibling = expect_ok(
        device_login(
            &server,
            &account,
            &account.genesis_proof,
            &second.secret,
            DEVICE + 1,
            cert_v2(
                &root,
                &account.user_id,
                0,
                u32::from(DEVICE + 1),
                &second.public,
                SCOPE_SEND,
                now,
                now + DAY,
            ),
        )
        .await,
        &account.id(),
    )
    .await?;

    // Чужой ID, испорченная подпись — INVALID.
    let stranger = random_identity();
    let foreign = revocation(
        &Root::Ed25519(&stranger),
        &[7; 32],
        0,
        u32::from(DEVICE),
        now,
    );
    let ack = signed_revoke(&mut sibling, foreign).await?;
    assert_eq!(
        (ack.ok, ack.reason),
        (false, QueueRejectReason::Invalid as i32)
    );
    let mut tampered = revocation(&root, &account.user_id, 0, u32::from(DEVICE), now);
    tampered[1 + 2 + 32 + 4 + 4 + 7] ^= 1;
    let ack = signed_revoke(&mut sibling, tampered).await?;
    assert_eq!(
        (ack.ok, ack.reason),
        (false, QueueRejectReason::Invalid as i32)
    );

    let ack = signed_revoke(
        &mut sibling,
        revocation(&root, &account.user_id, 0, u32::from(DEVICE), now),
    )
    .await?;
    assert!(ack.ok, "signed revocation refused: {ack:?}");
    expect_closed(&mut delegated).await?;
    assert_refused(login().await, "revoked device").await;
    // Перевыпуск с not_before ≥ issued_before снова действует.
    let reissued = cert_v2(
        &root,
        &account.user_id,
        0,
        u32::from(DEVICE),
        &device.public,
        SCOPE_SEND,
        now,
        now + DAY,
    );
    expect_ok(
        device_login(
            &server,
            &account,
            &account.genesis_proof,
            &device.secret,
            DEVICE,
            reissued,
        )
        .await,
        &account.id(),
    )
    .await?;

    // Отзыв всех устройств из сессии ключом аккаунта закрывает остальные
    // делегированные сессии; саму сессию аккаунта он не касается.
    let mut owner = expect_ok(
        account_login(
            &server,
            &account.key,
            &account.user_id,
            &account.genesis_proof,
        )
        .await,
        &account.id(),
    )
    .await?;
    let ack = signed_revoke(
        &mut owner,
        revocation(&root, &account.user_id, 0, ALL_DEVICES, now + 1),
    )
    .await?;
    assert!(ack.ok, "revocation of all devices refused: {ack:?}");
    expect_closed(&mut sibling).await?;
    assert_refused(login().await, "all devices revoked").await;
    owner.send_frame(&common::encode_ping()).await?;
    assert!(matches!(
        decode(&next_frame(&mut owner).await?)?,
        frame::Payload::Pong(_)
    ));
    Ok(())
}

/// Дождаться, пока у адреса не останется живых сессий: закрытие сокета
/// клиентом нода замечает не мгновенно.
async fn wait_offline(
    registry: &trust_message_tcp::state::registry::ConnRegistry,
    user: &[u8; 32],
) {
    for _ in 0..250 {
        if !registry.has_user(user) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the session of {} did not go away", hex::encode(user));
}

/// Отказ до `AuthOk` кодом `code`.
async fn expect_auth_error(attempt: Result<Conn>, code: u32) -> Result<()> {
    let mut conn = attempt?;
    match decode(&next_frame(&mut conn).await?)? {
        frame::Payload::AuthError(err) if err.code == code => Ok(()),
        other => bail!("expected AuthError {code}, got {other:?}"),
    }
}

const QUIET: Duration = Duration::from_millis(300);

#[tokio::test]
async fn sessions_are_addressed_by_user_id() -> Result<()> {
    let server = spawn_server("user_id_addressing", LimitsConfig::default()).await?;
    let alice = account();
    let bob = peer();
    let mut alice_conn = expect_ok(
        account_login(&server, &alice.key, &alice.user_id, &alice.genesis_proof).await,
        &alice.id(),
    )
    .await?;
    let mut bob_conn = expect_ok(peer_login(&server, &bob, 1).await, &bob.user_id).await?;

    // Конверт на user_id доходит, отправитель в нём — тоже user_id.
    let ack = send_and_read_ack(&mut bob_conn, &alice.id(), b"to the user id", 0).await?;
    assert!(ack.ok, "{ack:?}");
    let incoming = next_incoming_within(&mut alice_conn, Duration::from_secs(5))
        .await?
        .expect("delivered online");
    assert_eq!(incoming.from_user_id, bob.user_id.to_vec());
    assert_eq!(incoming.body, b"to the user id");
    alice_conn
        .send_frame(&encode_delivery_ack(incoming.message_id))
        .await?;

    // Ключ аккаунта — больше не адрес сессии 10.0: конверт на него ждёт
    // в очереди адреса-ключа и достаётся только клиенту без ID.
    let ack = send_and_read_ack(&mut bob_conn, &alice.key_bytes(), b"to the key", 0).await?;
    assert!(ack.queued && !ack.ok, "{ack:?}");
    assert!(
        next_incoming_within(&mut alice_conn, QUIET)
            .await?
            .is_none(),
        "a 10.0 session must not receive envelopes for the account key"
    );
    let mut legacy = expect_ok(connect(&server, &alice.key).await, &alice.key_bytes()).await?;
    let incoming = expect_incoming(&next_frame(&mut legacy).await?)?;
    assert_eq!(incoming.body, b"to the key");
    assert_eq!(incoming.from_user_id, bob.user_id.to_vec());

    // Ответ из сессии 10.0 приходит от user_id.
    let ack = send_and_read_ack(&mut alice_conn, &bob.user_id, b"reply", 0).await?;
    assert!(ack.ok, "{ack:?}");
    let incoming = next_incoming_within(&mut bob_conn, Duration::from_secs(5))
        .await?
        .expect("reply delivered");
    assert_eq!(incoming.from_user_id, alice.user_id);
    Ok(())
}

#[tokio::test]
async fn the_address_survives_root_rotation() -> Result<()> {
    let (server, internals) =
        spawn_server_with_internals("user_id_survives_rotation", LimitsConfig::default()).await?;
    let alice = account();
    let bob = peer();
    let rotated_key = rotated_root(&alice);
    let device = device_key();
    let now = unix_now_secs();

    // Нода знает Алису на корне genesis; Алиса уходит.
    let genesis = expect_ok(
        account_login(&server, &alice.key, &alice.user_id, &alice.genesis_proof).await,
        &alice.id(),
    )
    .await?;
    drop(genesis);
    wait_offline(&internals.registry, &alice.id()).await;

    // Пока её нет, Боб пишет на её user_id.
    let mut bob_conn = expect_ok(peer_login(&server, &bob, 1).await, &bob.user_id).await?;
    let ack = send_and_read_ack(&mut bob_conn, &alice.id(), b"while you were away", 0).await?;
    assert!(ack.queued, "{ack:?}");

    // После ротации — вход устройством нового корня под тем же адресом, и
    // очередь та же.
    let cert = cert_v2(
        &Root::SlhSha2_256s(&rotated_key),
        &alice.user_id,
        1,
        u32::from(DEVICE),
        &device.public,
        SCOPE_SEND,
        now,
        now + DAY,
    );
    let mut alice_device = expect_ok(
        device_login_as(
            &server,
            &DEVICE_SIGNING_KEY,
            &alice.user_id,
            &alice.rotated_proof,
            &device.secret,
            DEVICE,
            cert,
        )
        .await,
        &alice.id(),
    )
    .await?;
    let incoming = expect_incoming(&next_frame(&mut alice_device).await?)?;
    assert_eq!(incoming.body, b"while you were away");
    assert_eq!(incoming.from_user_id, bob.user_id.to_vec());

    // И отправляет от того же user_id.
    let ack = send_and_read_ack(&mut alice_device, &bob.user_id, b"back", 0).await?;
    assert!(ack.ok, "{ack:?}");
    let incoming = next_incoming_within(&mut bob_conn, Duration::from_secs(5))
        .await?
        .expect("delivered online");
    assert_eq!(incoming.from_user_id, alice.user_id);
    Ok(())
}

/// Открытый ключ аккаунта известен всем. Цепочка, построенная поверх него
/// чужим следующим ключом, проходит проверку, но даёт свой user_id: ни
/// адрес владельца ключа, ни его ID, ни связку она не занимает.
#[tokio::test]
async fn a_foreign_address_cannot_be_taken() -> Result<()> {
    let server = spawn_server("user_id_foreign_address", LimitsConfig::default()).await?;
    let alice = account();
    let bob = peer();
    let now = unix_now_secs();
    let attacker_root = slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::slh_keygen_internal(
        &[1; 32], &[2; 32], &[3; 32],
    );
    let (forged_id, forged_proof) = chain_over_foreign_genesis(&alice.key_bytes(), &attacker_root);
    assert_ne!(forged_id, alice.id());
    let attacker_device = device_key();
    let forged_cert = |user_id: &[u8], root_seq: u32| {
        cert_v2(
            &Root::SlhSha2_256s(&attacker_root),
            user_id,
            root_seq,
            u32::from(DEVICE),
            &attacker_device.public,
            SCOPE_SEND,
            now,
            now + DAY,
        )
    };

    // Сертификат своего корня на ID Алисы не проходит ни с её genesis, ни
    // с её доказательством ротации.
    for (label, proof, root_seq) in [
        ("genesis proof", &alice.genesis_proof, 0),
        ("rotation proof", &alice.rotated_proof, 1),
    ] {
        assert_refused(
            device_login_as(
                &server,
                &DEVICE_SIGNING_KEY,
                &alice.user_id,
                proof,
                &attacker_device.secret,
                DEVICE,
                forged_cert(&alice.user_id, root_seq),
            )
            .await,
            label,
        )
        .await;
    }
    // Ключ аккаунта Алисы на месте identity_key повёрнутой цепочки — нет.
    assert_refused(
        device_login_as(
            &server,
            &alice.key_bytes(),
            &forged_id,
            &forged_proof,
            &attacker_device.secret,
            DEVICE,
            forged_cert(&forged_id, 1),
        )
        .await,
        "victim key as the identity key",
    )
    .await;
    // Своя цепочка пускает — под своим адресом.
    let mut attacker = expect_ok(
        device_login_as(
            &server,
            &DEVICE_SIGNING_KEY,
            &forged_id,
            &forged_proof,
            &attacker_device.secret,
            DEVICE,
            forged_cert(&forged_id, 1),
        )
        .await,
        &forged_id,
    )
    .await?;

    // Связку ключа Алисы такой вход не завёл: она входит и с ID 10.0, и без
    // него, и получает своё.
    let mut alice_conn = expect_ok(
        account_login(&server, &alice.key, &alice.user_id, &alice.genesis_proof).await,
        &alice.id(),
    )
    .await?;
    expect_ok(connect(&server, &alice.key).await, &alice.key_bytes()).await?;
    let mut bob_conn = expect_ok(peer_login(&server, &bob, 1).await, &bob.user_id).await?;
    let ack = send_and_read_ack(&mut bob_conn, &alice.id(), b"for alice", 0).await?;
    assert!(ack.ok, "{ack:?}");
    let incoming = next_incoming_within(&mut alice_conn, Duration::from_secs(5))
        .await?
        .expect("delivered to alice");
    assert_eq!(incoming.body, b"for alice");
    assert!(
        next_incoming_within(&mut attacker, QUIET).await?.is_none(),
        "the forged chain must not receive alice's envelopes"
    );
    Ok(())
}

#[tokio::test]
async fn push_tokens_and_limits_follow_the_user_id() -> Result<()> {
    let transport = std::sync::Arc::new(trust_message_tcp::push::MockTransport::always_ok());
    let limits = LimitsConfig {
        max_sessions_per_user: 2,
        max_push_devices_per_user: 1,
        ..LimitsConfig::default()
    };
    let (server, internals) = common::spawn_node_with(
        "user_id_push_limits",
        limits,
        common::NodeOptions {
            push: Some(transport.clone()),
            ..common::NodeOptions::default()
        },
    )
    .await?;
    let alice = account();
    let bob = peer();
    let alice_static = alice.key.to_scalar_bytes();
    let login = |device: u16| {
        connect_with(
            &server,
            &alice_static,
            wire::NoiseClientHello {
                identity_key: alice.key_bytes().to_vec(),
                device_id: Some(u32::from(device)),
                user_id: alice.user_id.clone(),
                identity_proof: alice.genesis_proof.clone(),
                ..Default::default()
            },
        )
    };

    // Лимит сессий — на user_id; адрес-ключ того же аккаунта считается
    // отдельно.
    let mut first = expect_ok(login(1).await, &alice.id()).await?;
    let mut second = expect_ok(login(2).await, &alice.id()).await?;
    expect_auth_error(login(3).await, 401).await?;
    let mut legacy = expect_ok(
        connect_as(&server, &alice.key, Some(3), FRAME_MAX).await,
        &alice.key_bytes(),
    )
    .await?;

    // Потолок устройств с пуш-токенами — тоже на user_id.
    let ack = register_push(&mut first, "fcm-alice-1").await?;
    assert!(ack.ok, "{}", ack.message);
    let ack = register_push(&mut second, "fcm-alice-2").await?;
    assert!(!ack.ok);
    assert_eq!(ack.message, "push device limit reached");
    let ack = register_push(&mut legacy, "fcm-alice-legacy").await?;
    assert!(ack.ok, "{}", ack.message);

    // Пробуждение по конверту на user_id уходит на токен сессии 10.0.
    drop(first);
    drop(second);
    wait_offline(&internals.registry, &alice.id()).await;
    let mut bob_conn = expect_ok(peer_login(&server, &bob, 1).await, &bob.user_id).await?;
    let ack = send_and_read_ack(&mut bob_conn, &alice.id(), b"wake up", 0).await?;
    assert!(ack.queued, "{ack:?}");
    let woke = |transport: &trust_message_tcp::push::MockTransport| {
        transport.sent_payloads().into_iter().any(|payload| {
            payload.kind == trust_message_tcp::push::PushKind::Wake
                && payload.user_id == alice.id()
                && payload.token == "fcm-alice-1"
        })
    };
    for _ in 0..250 {
        if woke(&transport) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(woke(&transport), "no wake push for the user id");
    assert!(
        transport.sent_payloads().iter().all(|payload| payload.kind
            != trust_message_tcp::push::PushKind::Wake
            || payload.token != "fcm-alice-legacy"),
        "the account-key address must not be woken by an envelope for the user id"
    );
    Ok(())
}

async fn register_push(conn: &mut Conn, token: &str) -> Result<wire::PushTokenAck> {
    conn.send_frame(
        &Frame {
            proto_version: 1,
            payload: Some(frame::Payload::RegisterPushToken(wire::RegisterPushToken {
                token: token.to_string(),
                platform: wire::PushPlatform::AndroidFcm as i32,
            })),
        }
        .encode_to_vec(),
    )
    .await?;
    match decode(&next_frame(conn).await?)? {
        frame::Payload::PushTokenAck(ack) => Ok(ack),
        other => bail!("expected PushTokenAck, got {other:?}"),
    }
}
