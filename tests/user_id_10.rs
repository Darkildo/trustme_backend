//! Вход по идентификатору пользователя 10.0 (`docs/user-id.md`) на живой
//! ноде: цепочка `user_id → корень → сертификат v2 → статик Noise`, кеш
//! состояния ключей, связка с ключом аккаунта, ротация и подписанный отзыв.
//!
//! Аккаунт — из тест-векторов ядра (seed `0x11…`): его genesis, событие
//! ротации и следующий ключ (SLH-DSA-SHA2-256s, выводится из seed так же,
//! как в ядре) — общие с клиентом trust_utils 10.0.

mod common;

use anyhow::{Result, bail};
use common::{
    Conn, FRAME_MAX, HANDSHAKE_TIMEOUT, ServerHandle, confirm, connect, connect_as, decode,
    device_key, expect_auth_ok, expect_connection_gone, issue_device_cert, next_frame,
    random_identity, spawn_server, unix_now_secs, user_id_of,
};
use ed25519_dalek::{Signer as _, SigningKey};
use prost::Message as _;
use serde_json::Value;
use sha2::{Digest as _, Sha512};
use slh_dsa::signature::Keypair as _;
use tokio::net::TcpStream;
use trust_message_tcp::config::LimitsConfig;
use trust_message_tcp::net::noise::NoiseFramed;
use trust_message_tcp::wire::{self, Frame, QueueRejectReason, frame};

const DAY: u64 = 24 * 3600;
const DEVICE: u16 = 3;
const SCOPE_SEND: u32 = wire::DeviceCertScope::Send as u32;
const ALL_DEVICES: u32 = u32::MAX;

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
    body.extend_from_slice(&[0x5a; 32]);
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

/// Делегированный вход по сертификату v2.
async fn device_login(
    server: &ServerHandle,
    account: &Account,
    proof: &[u8],
    device_secret: &[u8; 32],
    device_id: u16,
    cert: Vec<u8>,
) -> Result<Conn> {
    connect_with(
        server,
        device_secret,
        wire::NoiseClientHello {
            identity_key: account.key.verifying_key().to_bytes().to_vec(),
            device_id: Some(u32::from(device_id)),
            user_id: account.user_id.clone(),
            identity_proof: proof.to_vec(),
            device_cert_v2: cert,
            ..Default::default()
        },
    )
    .await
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

async fn expect_ok(attempt: Result<Conn>, account: &SigningKey) -> Result<Conn> {
    let mut conn = attempt?;
    expect_auth_ok(&next_frame(&mut conn).await?, &user_id_of(account))?;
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
    // Адрес сессии в фазе 1 — ключ аккаунта: AuthOk несёт его же.
    let _conn = expect_ok(
        account_login(
            &server,
            &account.key,
            &account.user_id,
            &account.genesis_proof,
        )
        .await,
        &account.key,
    )
    .await?;

    // Старый клиент того же ключа (корень не повёрнут) входит как прежде.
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
        &account.key,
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
        &account.key,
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

    let other = device_key();
    for (label, device_id, cert) in [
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

    // До ротации: вход ключом аккаунта и устройством v1.
    let mut before = expect_ok(
        account_login(
            &server,
            &account.key,
            &account.user_id,
            &account.genesis_proof,
        )
        .await,
        &account.key,
    )
    .await?;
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
    let _after = expect_ok(
        device_login(
            &server,
            &account,
            &account.rotated_proof,
            &device.secret,
            DEVICE,
            new_cert,
        )
        .await,
        &account.key,
    )
    .await?;
    // Сессия прежнего корня закрыта сразу.
    expect_closed(&mut before).await?;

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
        device_login(
            &server,
            &account,
            &account.rotated_proof,
            &device.secret,
            DEVICE,
            old_cert,
        )
        .await,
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
    expect_ok(
        device_login(
            &server,
            &account,
            &account.rotated_proof,
            &device.secret,
            DEVICE,
            new_cert,
        )
        .await,
        &account.key,
    )
    .await?;
    // Чужие ключи без ID 10.0 не затронуты.
    let stranger = random_identity();
    expect_ok(
        connect_as(&server, &stranger, Some(1), FRAME_MAX).await,
        &stranger,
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
    let mut delegated = expect_ok(login().await, &account.key).await?;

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
        &account.key,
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
        &account.key,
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
        &account.key,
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
