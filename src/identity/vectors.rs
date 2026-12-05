//! Тест-векторы ядра trust_utils 10.0 (`tests/vectors/user_id_10.json` —
//! байт-в-байт копия `docs/release_10/vectors/user_id_10.json` ядра). Нода
//! обязана разбирать и проверять их так же, как ядро.

use prost::Message as _;
use serde_json::Value;
use sha3::{Digest as _, Sha3_256};

use super::device_cert::{DeviceCertV2, REVOKE_ALL_DEVICES, Revocation};
use super::root::{IdentityProof, KeyState, RootRecord};
use super::{IdentityError, key_type};

const NOW: u64 = 1_800_000_000;
const TTL: u64 = 14 * 24 * 3600;

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../tests/vectors/user_id_10.json")).unwrap()
}

fn unhex(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().expect("hex string")).unwrap()
}

fn user_id(v: &Value) -> [u8; 32] {
    unhex(&v["user_id"]).try_into().unwrap()
}

#[test]
fn root_record_hashes_to_the_vector_user_id() {
    let v = vectors();
    let record = RootRecord::from_bytes(&unhex(&v["root_record"])).unwrap();
    assert_eq!(record.user_id(), user_id(&v));
    assert_eq!(
        record.root.bytes(),
        unhex(&v["root_public_ed25519"]).as_slice()
    );
    assert_eq!(
        record.next_commit.to_vec(),
        unhex(&v["next_commit_sha3_256"])
    );
    // Коммитмент — SHA3-256 от ключа с меткой типа.
    assert_eq!(v["next_key_type"], key_type::SLH_DSA_SHA2_256S);
    let mut labeled = vec![key_type::SLH_DSA_SHA2_256S, 0x00, 0x40];
    labeled.extend_from_slice(&unhex(&v["next_public_slh_dsa_sha2_256s"]));
    assert_eq!(
        Sha3_256::digest(&labeled).to_vec(),
        unhex(&v["next_commit_sha3_256"])
    );
    assert_eq!(record.to_bytes(), unhex(&v["root_record"]));
    // Корень genesis — Ed25519-ключ аккаунта из seed вектора.
    let seed: [u8; 32] = unhex(&v["account_seed"]).try_into().unwrap();
    let account = ed25519_dalek::SigningKey::from_bytes(&seed);
    assert_eq!(record.root.bytes(), account.verifying_key().as_bytes());
}

#[test]
fn genesis_and_rotated_proofs_verify() {
    let v = vectors();
    let id = user_id(&v);
    let genesis = IdentityProof::from_bytes(&unhex(&v["identity_proof_genesis"]))
        .unwrap()
        .verify(&id)
        .unwrap();
    assert_eq!(genesis.seq, 0);
    assert_eq!(
        genesis.last_digest.to_vec(),
        unhex(&v["genesis_chain_digest"])
    );

    let rotated_proof =
        IdentityProof::from_bytes(&unhex(&v["rotation_1"]["identity_proof"])).unwrap();
    let rotated = rotated_proof.verify(&id).unwrap();
    assert_eq!(
        u64::from(rotated.seq),
        v["rotation_1"]["state_seq"].as_u64().unwrap()
    );
    assert_eq!(
        rotated.last_digest.to_vec(),
        unhex(&v["rotation_1"]["state_chain_digest"])
    );
    assert_eq!(rotated.root.key_type(), key_type::SLH_DSA_SHA2_256S);
    assert_eq!(
        rotated.root.bytes(),
        unhex(&v["next_public_slh_dsa_sha2_256s"]).as_slice()
    );
    assert_eq!(
        rotated.next_commit.to_vec(),
        unhex(&v["rotation_1"]["new_next_commit"])
    );
    // Кеш ноды на genesis продолжается доказательством с ротацией, а на
    // ротированном состоянии — только им же.
    assert_eq!(rotated_proof.verify_extends(&genesis).unwrap(), rotated);
    assert_eq!(rotated_proof.verify_extends(&rotated).unwrap(), rotated);
    // Откат: доказательство genesis при кеше после ротации.
    let genesis_proof = IdentityProof::from_bytes(&unhex(&v["identity_proof_genesis"])).unwrap();
    assert_eq!(
        genesis_proof.verify_extends(&rotated),
        Err(IdentityError::RotationOutOfOrder)
    );
    // Чужой ID.
    let mut other = id;
    other[0] ^= 1;
    assert_eq!(
        rotated_proof.verify(&other),
        Err(IdentityError::UserIdMismatch)
    );
}

#[test]
fn device_cert_and_revocations_match_the_vector() {
    let v = vectors();
    let id = user_id(&v);
    let record = RootRecord::from_bytes(&unhex(&v["root_record"])).unwrap();
    let genesis = KeyState::genesis(&record);
    let c = &v["device_cert_v2"];
    let cert = DeviceCertV2::from_bytes(&unhex(&c["bytes"])).unwrap();
    assert_eq!(cert.user_id, id);
    let fields = cert.verify(&genesis, &[], NOW, Some(TTL)).unwrap();
    assert_eq!(
        u64::from(fields.device_id),
        c["device_id"].as_u64().unwrap()
    );
    assert_eq!(fields.transport_key.to_vec(), unhex(&c["transport_key"]));
    assert_eq!(fields.signing_key.to_vec(), unhex(&c["signing_key"]));
    assert_eq!(u64::from(fields.scope), c["scope"].as_u64().unwrap());
    assert_eq!(fields.not_before, c["not_before"].as_u64().unwrap());
    assert_eq!(fields.not_after, c["not_after"].as_u64().unwrap());
    assert_eq!(u64::from(fields.root_seq), c["root_seq"].as_u64().unwrap());

    let one = Revocation::verify(&unhex(&v["revocation_device_7"]["bytes"]), &genesis).unwrap();
    assert_eq!(one.device_id, 7);
    assert_eq!(
        one.issued_before,
        v["revocation_device_7"]["issued_before"].as_u64().unwrap()
    );
    let all = Revocation::verify(&unhex(&v["revocation_all_devices"]["bytes"]), &genesis).unwrap();
    assert_eq!(all.device_id, REVOKE_ALL_DEVICES);
    for rev in [one, all] {
        assert_eq!(
            cert.verify(&genesis, &[rev], NOW, None).unwrap_err().code(),
            "revoked"
        );
    }
}

#[test]
fn negative_vectors_fail_with_their_codes() {
    let v = vectors();
    let n = &v["negative"];
    let record = RootRecord::from_bytes(&unhex(&v["root_record"])).unwrap();
    let genesis = KeyState::genesis(&record);

    let forged = unhex(&n["rotation_with_substituted_next_key"]["event"]);
    assert_eq!(
        genesis.apply(&forged).unwrap_err().code(),
        n["rotation_with_substituted_next_key"]["error"]
    );
    let event = unhex(&v["rotation_1"]["event"]);
    let rotated = genesis.apply(&event).unwrap();
    assert_eq!(
        rotated.apply(&event).unwrap_err().code(),
        n["rotation_replayed"]["error"]
    );
    let cert = DeviceCertV2::from_bytes(&unhex(&v["device_cert_v2"]["bytes"])).unwrap();
    assert_eq!(
        cert.verify(&rotated, &[], NOW, None).unwrap_err().code(),
        n["device_cert_v2_after_rotation"]["error"]
    );
    let rev = Revocation::verify(&unhex(&v["revocation_device_7"]["bytes"]), &genesis).unwrap();
    assert_eq!(
        cert.verify(&genesis, &[rev], NOW, None).unwrap_err().code(),
        n["device_cert_v2_revoked"]["error"]
    );
    // Отзыв genesis-корня после ротации не применяется.
    assert_eq!(
        Revocation::verify(&unhex(&v["revocation_device_7"]["bytes"]), &rotated),
        Err(IdentityError::RootRotated)
    );
}

#[test]
fn hello_fields_decode_with_the_node_schema() {
    let v = vectors();
    let t = &v["transport"];
    let head = crate::wire::NoiseClientHello {
        identity_key: unhex(&v["root_public_ed25519"]),
        device_id: Some(7),
        ..Default::default()
    }
    .encode_to_vec();

    // Ядро дописывает поля 5–7 к байтам hello полей 1–4.
    let mut foreground = head.clone();
    foreground.extend_from_slice(&unhex(&t["noise_client_hello_fields_5_6_foreground"]));
    let hello = crate::wire::NoiseClientHello::decode(foreground.as_slice()).unwrap();
    assert_eq!(hello.identity_key, unhex(&v["root_public_ed25519"]));
    assert_eq!(hello.user_id, unhex(&v["user_id"]));
    assert_eq!(hello.identity_proof, unhex(&v["identity_proof_genesis"]));
    assert!(hello.device_cert_v2.is_empty());

    let mut device = head;
    device.extend_from_slice(&unhex(&t["noise_client_hello_fields_5_6_7_device"]));
    let hello = crate::wire::NoiseClientHello::decode(device.as_slice()).unwrap();
    assert_eq!(hello.user_id, unhex(&v["user_id"]));
    assert_eq!(hello.device_cert_v2, unhex(&v["device_cert_v2"]["bytes"]));
    assert_eq!(hello.device_id, Some(7));
}

/// Следующий ключ вектора выводится из seed аккаунта так же, как в ядре
/// (`USER_ID_10.md` §2.2): HKDF-SHA256 → `slh_keygen_internal`. Ноде вывод
/// не нужен; тест держит в согласии помощник интеграционных тестов,
/// который подписывает этим ключом сертификат после ротации.
#[test]
fn next_key_derivation_matches_the_kernel() {
    use slh_dsa::signature::Keypair as _;
    let v = vectors();
    let seed = unhex(&v["account_seed"]);
    let mut info = b"TM-UID-next-v1".to_vec();
    info.push(key_type::SLH_DSA_SHA2_256S);
    info.extend_from_slice(&1u32.to_be_bytes());
    let mut okm = [0u8; 96];
    hkdf::Hkdf::<sha2::Sha256>::new(Some(super::USER_ID_DOMAIN), &seed)
        .expand(&info, &mut okm)
        .unwrap();
    let key = slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::slh_keygen_internal(
        &okm[..32],
        &okm[32..64],
        &okm[64..],
    );
    assert_eq!(
        key.verifying_key().to_vec(),
        unhex(&v["next_public_slh_dsa_sha2_256s"])
    );
}
