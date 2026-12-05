//! Сертификат устройства v2 и подписанный отзыв — подписи корня.
//!
//! ```text
//! body = u8(0x02) ‖ u16(suite_id) ‖ user_id(32) ‖ u32(root_seq) ‖ u32(device_id)
//!        ‖ u8(n_t) ‖ labeled(транспорт) × n_t
//!        ‖ u8(n_s) ‖ labeled(подпись) × n_s
//!        ‖ u32(scope) ‖ u64(not_before) ‖ u64(not_after)
//! cert = body ‖ root_sig(ctx = "TM-DEVCERT-v2", M = body)
//!
//! rev  = u8(0x01) ‖ u16(suite_id) ‖ user_id(32) ‖ u32(root_seq) ‖ u32(device_id)
//!        ‖ u64(issued_before) ‖ i64(created_at_ms)
//!        ‖ root_sig(ctx = "TM-DEVREV-v1", M = всё до подписи)
//! ```
//!
//! * Транспорт — ровно один X25519 (статик Noise), подпись — ровно один
//!   Ed25519; резервные метки ML-KEM/ML-DSA (10.1) пропускаются, не больше
//!   двух ключей каждого вида.
//! * `root_seq` обязан совпасть с номером текущего корня: меньше —
//!   [`IdentityError::RootRotated`] (ротация отозвала сертификат), больше —
//!   [`IdentityError::RootAhead`].
//! * Отзыв закрывает сертификаты того же `root_seq` и `device_id` (или всех
//!   устройств, `0xFFFF_FFFF`) с `not_before < issued_before`.
//! * Время — Unix-секунды, допуск часов 300 с на обе границы окна.

use super::keys::RootSig;
use super::root::KeyState;
use super::wire_util::Reader;
use super::{IdentityError, Result, USER_ID_LEN, key_type, require_suite};

/// Байт версии сертификата v2.
pub const DEVICE_CERT_VERSION: u8 = 0x02;
/// Контекст подписи сертификата.
pub const DEVICE_CERT_CTX: &[u8] = b"TM-DEVCERT-v2";
/// Байт версии отзыва.
pub const REVOCATION_VERSION: u8 = 0x01;
/// Контекст подписи отзыва.
pub const REVOCATION_CTX: &[u8] = b"TM-DEVREV-v1";
/// `device_id` отзыва «все устройства».
pub const REVOKE_ALL_DEVICES: u32 = u32::MAX;
/// Допуск часов на обе границы окна сертификата v2.
pub const CLOCK_SKEW_SECS: u64 = 300;
/// Потолок ключей каждого вида.
const MAX_KEYS: u8 = 2;

/// Что нода берёт из сертификата.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedDeviceCertV2 {
    /// Устройство.
    pub device_id: u32,
    /// X25519 — статик Noise.
    pub transport_key: [u8; 32],
    /// Ed25519 — рабочий ключ подписи устройства.
    pub signing_key: [u8; 32],
    /// Биты прав (как у v1: `SEND = 1`, `PUSH_TOKENS = 2`, `QUEUES = 4`, …).
    pub scope: u32,
    /// Окно действия, Unix-секунды.
    pub not_before: u64,
    /// Окно действия, Unix-секунды.
    pub not_after: u64,
    /// Номер подписавшего корня.
    pub root_seq: u32,
}

/// Разобранный (ещё не проверенный) сертификат v2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceCertV2 {
    /// Набор.
    pub suite_id: u16,
    /// Владелец.
    pub user_id: [u8; USER_ID_LEN],
    /// Поля сертификата.
    pub fields: VerifiedDeviceCertV2,
    body: Vec<u8>,
    signature: Vec<u8>,
}

/// Прочитать список ключей; вернуть единственный ключ `wanted`. Резервные
/// PQ-метки пропускаются, прочие — отказ.
fn read_keys(reader: &mut Reader<'_>, wanted: u8) -> Result<[u8; 32]> {
    let count = reader.u8("device cert key count")?;
    if count == 0 || count > MAX_KEYS {
        return Err(IdentityError::Malformed("device cert key count"));
    }
    let mut found = None;
    for _ in 0..count {
        let (label, key) = reader.labeled_key("device cert key")?;
        if label == wanted {
            if found.is_some() {
                return Err(IdentityError::Malformed("device cert duplicate key"));
            }
            found = Some(
                <[u8; 32]>::try_from(key)
                    .map_err(|_| IdentityError::Malformed("device cert key length"))?,
            );
        } else if label != key_type::ML_KEM_1024 && label != key_type::ML_DSA_65 {
            return Err(IdentityError::UnsupportedKeyType(label));
        }
    }
    found.ok_or(IdentityError::Malformed("device cert lacks a classic key"))
}

impl DeviceCertV2 {
    /// Строгий разбор (подпись не проверяется).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        if reader.u8("device cert version")? != DEVICE_CERT_VERSION {
            return Err(IdentityError::Malformed("device cert version"));
        }
        let suite_id = reader.u16("device cert suite")?;
        let user_id = reader.array("device cert user id")?;
        let root_seq = reader.u32("device cert root seq")?;
        let device_id = reader.u32("device cert device id")?;
        let transport_key = read_keys(&mut reader, key_type::X25519)?;
        let signing_key = read_keys(&mut reader, key_type::ED25519)?;
        let scope = reader.u32("device cert scope")?;
        let not_before = reader.u64("device cert not_before")?;
        let not_after = reader.u64("device cert not_after")?;
        let body_len = reader.position();
        RootSig::read(&mut reader)?;
        reader.finish("device cert tail")?;
        Ok(Self {
            suite_id,
            user_id,
            fields: VerifiedDeviceCertV2 {
                device_id,
                transport_key,
                signing_key,
                scope,
                not_before,
                not_after,
                root_seq,
            },
            body: bytes[..body_len].to_vec(),
            signature: bytes[body_len..].to_vec(),
        })
    }

    /// Проверить сертификат против проверенного состояния владельца.
    ///
    /// `revocations` — действующие подписанные отзывы владельца (нода
    /// хранит их уже проверенными); `max_ttl_secs` — потолок окна у ноды,
    /// `None` — без потолка.
    pub fn verify(
        &self,
        state: &KeyState,
        revocations: &[Revocation],
        now_secs: u64,
        max_ttl_secs: Option<u64>,
    ) -> Result<VerifiedDeviceCertV2> {
        require_suite(self.suite_id)?;
        if self.user_id != state.user_id {
            return Err(IdentityError::WrongUser);
        }
        let f = &self.fields;
        if f.root_seq < state.seq {
            return Err(IdentityError::RootRotated);
        }
        if f.root_seq > state.seq {
            return Err(IdentityError::RootAhead);
        }
        if f.not_after <= f.not_before
            || now_secs.saturating_add(CLOCK_SKEW_SECS) < f.not_before
            || now_secs >= f.not_after.saturating_add(CLOCK_SKEW_SECS)
            || max_ttl_secs.is_some_and(|max| f.not_after - f.not_before > max)
        {
            return Err(IdentityError::NotValidNow);
        }
        // Статик малого порядка даёт DH-выход без секрета: сертификат стал
        // бы предъявительским токеном.
        if crate::net::noise::is_small_order_x25519(&f.transport_key) {
            return Err(IdentityError::Malformed(
                "device cert transport key has small order",
            ));
        }
        state
            .root
            .verify(DEVICE_CERT_CTX, &self.body, &self.signature)?;
        if revocations.iter().any(|rev| rev.covers(&state.user_id, f)) {
            return Err(IdentityError::Revoked);
        }
        Ok(*f)
    }
}

/// Проверенный подписанный отзыв.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Revocation {
    /// Владелец.
    pub user_id: [u8; USER_ID_LEN],
    /// Номер подписавшего корня.
    pub root_seq: u32,
    /// Устройство или [`REVOKE_ALL_DEVICES`].
    pub device_id: u32,
    /// Закрыты сертификаты с `not_before` раньше этого момента (Unix-с).
    pub issued_before: u64,
    /// Время отзыва у владельца, мс.
    pub created_at_ms: i64,
}

impl Revocation {
    /// `user_id` из байт отзыва без проверки — чтобы найти состояние
    /// владельца, против которого проверять.
    pub fn peek_user_id(bytes: &[u8]) -> Result<[u8; USER_ID_LEN]> {
        let mut reader = Reader::new(bytes);
        if reader.u8("revocation version")? != REVOCATION_VERSION {
            return Err(IdentityError::Malformed("revocation version"));
        }
        reader.u16("revocation suite")?;
        reader.array("revocation user id")
    }

    /// Разобрать и проверить отзыв против состояния владельца. Отзыв
    /// прежнего корня не нужен (ротация отозвала всё) — `RootRotated`.
    pub fn verify(bytes: &[u8], state: &KeyState) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        if reader.u8("revocation version")? != REVOCATION_VERSION {
            return Err(IdentityError::Malformed("revocation version"));
        }
        let suite_id = reader.u16("revocation suite")?;
        let user_id = reader.array("revocation user id")?;
        let root_seq = reader.u32("revocation root seq")?;
        let device_id = reader.u32("revocation device id")?;
        let issued_before = reader.u64("revocation issued_before")?;
        let created_at_ms = reader.i64("revocation time")?;
        let body_len = reader.position();
        RootSig::read(&mut reader)?;
        reader.finish("revocation tail")?;
        require_suite(suite_id)?;
        if user_id != state.user_id {
            return Err(IdentityError::WrongUser);
        }
        if root_seq < state.seq {
            return Err(IdentityError::RootRotated);
        }
        if root_seq > state.seq {
            return Err(IdentityError::RootAhead);
        }
        state
            .root
            .verify(REVOCATION_CTX, &bytes[..body_len], &bytes[body_len..])?;
        Ok(Self {
            user_id,
            root_seq,
            device_id,
            issued_before,
            created_at_ms,
        })
    }

    /// Закрывает ли отзыв этот сертификат.
    pub fn covers(&self, user_id: &[u8; USER_ID_LEN], cert: &VerifiedDeviceCertV2) -> bool {
        &self.user_id == user_id
            && self.root_seq == cert.root_seq
            && (self.device_id == REVOKE_ALL_DEVICES || self.device_id == cert.device_id)
            && cert.not_before < self.issued_before
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::test_support::{CertSpec, TestChain};

    const NOW: u64 = 1_800_000_000;
    const TTL: u64 = 14 * 24 * 3600;

    fn transport_key() -> [u8; 32] {
        x25519_public(&[0x22; 32])
    }

    fn x25519_public(secret: &[u8; 32]) -> [u8; 32] {
        curve25519_dalek::MontgomeryPoint::mul_base_clamped(*secret).to_bytes()
    }

    #[test]
    fn certificate_of_the_current_root_verifies() {
        let chain = TestChain::new(1);
        let cert = chain.cert(CertSpec::new(7, transport_key(), NOW, TTL));
        let parsed = DeviceCertV2::from_bytes(&cert).unwrap();
        let fields = parsed.verify(&chain.state(), &[], NOW, Some(TTL)).unwrap();
        assert_eq!(fields.device_id, 7);
        assert_eq!(fields.transport_key, transport_key());
        assert_eq!(fields.root_seq, 0);
        // Потолок ноды короче окна сертификата.
        assert_eq!(
            parsed.verify(&chain.state(), &[], NOW, Some(TTL - 1)),
            Err(IdentityError::NotValidNow)
        );
    }

    #[test]
    fn window_has_a_skew_on_both_ends() {
        let chain = TestChain::new(1);
        let parsed =
            DeviceCertV2::from_bytes(&chain.cert(CertSpec::new(7, transport_key(), NOW, TTL)))
                .unwrap();
        let state = chain.state();
        assert!(
            parsed
                .verify(&state, &[], NOW - CLOCK_SKEW_SECS, None)
                .is_ok()
        );
        assert_eq!(
            parsed.verify(&state, &[], NOW - CLOCK_SKEW_SECS - 1, None),
            Err(IdentityError::NotValidNow)
        );
        assert!(
            parsed
                .verify(&state, &[], NOW + TTL + CLOCK_SKEW_SECS - 1, None)
                .is_ok()
        );
        assert_eq!(
            parsed.verify(&state, &[], NOW + TTL + CLOCK_SKEW_SECS, None),
            Err(IdentityError::NotValidNow)
        );
        let empty = chain.cert(CertSpec {
            not_after: NOW,
            ..CertSpec::new(7, transport_key(), NOW, 0)
        });
        assert_eq!(
            DeviceCertV2::from_bytes(&empty)
                .unwrap()
                .verify(&state, &[], NOW, None),
            Err(IdentityError::NotValidNow)
        );
    }

    #[test]
    fn certificate_of_another_root_or_user_is_refused() {
        let mut chain = TestChain::new(1);
        let old =
            DeviceCertV2::from_bytes(&chain.cert(CertSpec::new(7, transport_key(), NOW, TTL)))
                .unwrap();
        let genesis = chain.state();
        chain.rotate();
        assert_eq!(
            old.verify(&chain.state(), &[], NOW, None),
            Err(IdentityError::RootRotated)
        );
        let new =
            DeviceCertV2::from_bytes(&chain.cert(CertSpec::new(7, transport_key(), NOW, TTL)))
                .unwrap();
        new.verify(&chain.state(), &[], NOW, None).unwrap();
        assert_eq!(
            new.verify(&genesis, &[], NOW, None),
            Err(IdentityError::RootAhead)
        );
        let stranger = TestChain::new(2).state();
        assert_eq!(
            new.verify(&stranger, &[], NOW, None),
            Err(IdentityError::WrongUser)
        );
        // Подпись не того корня: состояние с тем же номером, но другим
        // ключом.
        let mut wrong_root = chain.state();
        wrong_root.root = genesis.root;
        assert_eq!(
            new.verify(&wrong_root, &[], NOW, None),
            Err(IdentityError::BadSignature)
        );
    }

    #[test]
    fn small_order_transport_key_is_refused() {
        let chain = TestChain::new(1);
        let cert = chain.cert(CertSpec::new(7, [0; 32], NOW, TTL));
        assert!(matches!(
            DeviceCertV2::from_bytes(&cert)
                .unwrap()
                .verify(&chain.state(), &[], NOW, None),
            Err(IdentityError::Malformed(_))
        ));
    }

    #[test]
    fn key_lists_follow_the_format() {
        let chain = TestChain::new(1);
        let base = CertSpec::new(7, transport_key(), NOW, TTL);
        // Резервный PQ-ключ рядом с X25519 пропускается.
        let with_pq = chain.cert(CertSpec {
            extra_transport: Some((key_type::ML_KEM_1024, vec![5; 16])),
            ..base.clone()
        });
        DeviceCertV2::from_bytes(&with_pq)
            .unwrap()
            .verify(&chain.state(), &[], NOW, None)
            .unwrap();
        // Два X25519, неизвестная метка, нет X25519 — разбор не проходит.
        for extra in [(key_type::X25519, vec![6; 32]), (0x09, vec![6; 32])] {
            let cert = chain.cert(CertSpec {
                extra_transport: Some(extra),
                ..base.clone()
            });
            assert!(DeviceCertV2::from_bytes(&cert).is_err());
        }
        let no_x25519 = chain.cert(CertSpec {
            transport_label: key_type::ML_KEM_1024,
            ..base.clone()
        });
        assert_eq!(
            DeviceCertV2::from_bytes(&no_x25519),
            Err(IdentityError::Malformed("device cert lacks a classic key"))
        );
        let mut tail = chain.cert(base);
        tail.push(0);
        assert!(DeviceCertV2::from_bytes(&tail).is_err());
        assert!(DeviceCertV2::from_bytes(&[2, 0]).is_err());
        assert!(DeviceCertV2::from_bytes(&[]).is_err());
    }

    #[test]
    fn revocation_covers_by_device_root_and_issue_time() {
        let mut chain = TestChain::new(1);
        let state = chain.state();
        let cert =
            DeviceCertV2::from_bytes(&chain.cert(CertSpec::new(7, transport_key(), NOW, TTL)))
                .unwrap();
        let one = Revocation::verify(&chain.revocation(7, NOW + 1), &state).unwrap();
        let all =
            Revocation::verify(&chain.revocation(REVOKE_ALL_DEVICES, NOW + 1), &state).unwrap();
        let other = Revocation::verify(&chain.revocation(8, NOW + 1), &state).unwrap();
        let earlier = Revocation::verify(&chain.revocation(7, NOW), &state).unwrap();
        assert_eq!(
            Revocation::peek_user_id(&chain.revocation(7, NOW)).unwrap(),
            state.user_id
        );
        for rev in [one, all] {
            assert_eq!(
                cert.verify(&state, &[rev], NOW, None),
                Err(IdentityError::Revoked)
            );
        }
        for rev in [other, earlier] {
            cert.verify(&state, &[rev], NOW, None).unwrap();
        }
        // Отзыв прежнего корня после ротации не проверяется, а сертификат
        // нового корня он не закрывает.
        let old_rev = chain.revocation(7, NOW + 1);
        chain.rotate();
        assert_eq!(
            Revocation::verify(&old_rev, &chain.state()),
            Err(IdentityError::RootRotated)
        );
        let new_cert =
            DeviceCertV2::from_bytes(&chain.cert(CertSpec::new(7, transport_key(), NOW, TTL)))
                .unwrap();
        new_cert.verify(&chain.state(), &[one], NOW, None).unwrap();
        assert_eq!(
            Revocation::verify(&chain.revocation(7, NOW + 1), &state),
            Err(IdentityError::RootAhead)
        );
    }

    #[test]
    fn forged_or_foreign_revocation_is_refused() {
        let chain = TestChain::new(1);
        let state = chain.state();
        let mut bytes = chain.revocation(7, NOW + 1);
        let stranger = TestChain::new(2).state();
        assert_eq!(
            Revocation::verify(&bytes, &stranger),
            Err(IdentityError::WrongUser)
        );
        // issued_before подправлен после подписи.
        bytes[1 + 2 + 32 + 4 + 4 + 7] ^= 1;
        assert_eq!(
            Revocation::verify(&bytes, &state),
            Err(IdentityError::BadSignature)
        );
        bytes[0] = 2;
        assert!(Revocation::verify(&bytes, &state).is_err());
        assert!(Revocation::peek_user_id(&bytes).is_err());
        assert!(Revocation::peek_user_id(&[1, 0]).is_err());
        let mut suite = chain.revocation(7, NOW + 1);
        suite[1..3].copy_from_slice(&0x0101u16.to_be_bytes());
        assert_eq!(
            Revocation::verify(&suite, &state),
            Err(IdentityError::UnsupportedSuite(0x0101))
        );
    }
}
