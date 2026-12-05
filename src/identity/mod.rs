//! Идентификатор пользователя 10.0: проверка цепочки
//! `user_id → корневая запись (с событиями ротации) → сертификат устройства
//! v2`, как её делает клиентское ядро trust_utils 10.0 (документ ноды —
//! `docs/user-id.md`).
//!
//! # Схема
//!
//! ```text
//! root_record = 0x01 ‖ u16(suite_id) ‖ labeled(root) ‖ next_commit(32)
//! user_id     = SHA-256("TM-UID-v1" ‖ root_record[1..])
//! next_commit = SHA3-256(labeled(next))
//! labeled(k)  = u8(key_type) ‖ len16(k) ‖ k
//! ```
//!
//! ID фиксирован навсегда; корень меняется событием ротации, которое
//! подписывает раскрытый следующий ключ (его хэш заранее закреплён в
//! `next_commit`). Корень подписывает редкое: сертификаты устройств v2,
//! отзывы, события ротации. Итог проверки — [`KeyState`]; нода кеширует его
//! по `user_id` и принимает только продолжение цепочки.
//!
//! Модуль чисто вычислительный: без ввода-вывода и часов (время —
//! параметром), без паник на недоверенных байтах. Подписывать он не умеет
//! (кроме тестовых помощников): ноде это не нужно.

pub mod device_cert;
pub mod keys;
pub mod root;
pub mod rotation;
mod wire_util;

#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod vectors;

pub use device_cert::{DeviceCertV2, Revocation, VerifiedDeviceCertV2};
pub use keys::RootKey;
pub use root::{IdentityProof, KeyState, RootRecord};
pub use rotation::RotationEvent;

/// Доменная метка `user_id`.
pub const USER_ID_DOMAIN: &[u8] = b"TM-UID-v1";
/// Длина `user_id`.
pub const USER_ID_LEN: usize = 32;

/// Набор алгоритмов `TM-C1` (X25519, Ed25519, AES-256-GCM, HKDF-SHA256).
pub const SUITE_TM_C1: u16 = 0x0001;
/// Резерв 10.1: `TM-H1` (X25519 + ML-KEM-1024).
pub const SUITE_TM_H1: u16 = 0x0101;
/// Резерв: `TM-H2` (X25519 + ML-KEM-1024, ML-DSA-65 + Ed25519).
pub const SUITE_TM_H2: u16 = 0x0102;

/// Метки типов ключей (`labeled`).
pub mod key_type {
    /// X25519, 32 байта.
    pub const X25519: u8 = 0x01;
    /// Ed25519, 32 байта.
    pub const ED25519: u8 = 0x02;
    /// Резерв 10.1: ключ инкапсуляции ML-KEM-1024.
    pub const ML_KEM_1024: u8 = 0x03;
    /// Резерв 10.1: ключ проверки ML-DSA-65.
    pub const ML_DSA_65: u8 = 0x04;
    /// SLH-DSA-SHA2-256s, 64 байта.
    pub const SLH_DSA_SHA2_256S: u8 = 0x05;
    /// SLH-DSA-SHA2-192s, 48 байт.
    pub const SLH_DSA_SHA2_192S: u8 = 0x06;
    /// SLH-DSA-SHAKE-256s, 64 байта.
    pub const SLH_DSA_SHAKE_256S: u8 = 0x07;
}

/// Ранг набора: больше — строго сильнее. `None` — номер не из реестра.
pub fn suite_rank(suite_id: u16) -> Option<u8> {
    match suite_id {
        SUITE_TM_C1 => Some(1),
        SUITE_TM_H1 => Some(2),
        SUITE_TM_H2 => Some(3),
        _ => None,
    }
}

/// Умеет ли нода набор. В 10.0 — только `TM-C1`, как у ядра: резервные
/// наборы с ненулевым содержимым отвергаются.
pub fn suite_supported(suite_id: u16) -> bool {
    suite_id == SUITE_TM_C1
}

pub(crate) fn require_suite(suite_id: u16) -> Result<()> {
    if suite_supported(suite_id) {
        Ok(())
    } else {
        Err(IdentityError::UnsupportedSuite(suite_id))
    }
}

/// Почему структура идентичности не принята. Коды ([`IdentityError::code`])
/// совпадают с кодами ядра (`USER_ID_10.md` §10.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityError {
    /// Байты не разбираются: длины, версия, хвост.
    Malformed(&'static str),
    /// Набор алгоритмов не из реестра или не поддержан.
    UnsupportedSuite(u16),
    /// Тип ключа не годится на это место.
    UnsupportedKeyType(u8),
    /// Корневая запись не хэшируется в заявленный `user_id`.
    UserIdMismatch,
    /// Подпись корня не сходится.
    BadSignature,
    /// Раскрытый в событии ротации ключ не совпал с коммитментом.
    NextKeyMismatch,
    /// Цепочка не продолжает известную: повтор, пропуск, развилка, откат.
    RotationOutOfOrder,
    /// Сертификат вне окна действия или длиннее потолка ноды.
    NotValidNow,
    /// Сертификат отозван корнем.
    Revoked,
    /// Сертификат выписан прежним корнем.
    RootRotated,
    /// Сертификат выписан корнем новее известного.
    RootAhead,
    /// Структура чужого `user_id`.
    WrongUser,
    /// Сверх потолка размера или числа событий.
    TooLarge,
}

impl IdentityError {
    /// Стабильный код ошибки — как у ядра.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Malformed(_) => "malformed",
            Self::UnsupportedSuite(_) => "unsupported_suite",
            Self::UnsupportedKeyType(_) => "unsupported_key_type",
            Self::UserIdMismatch => "user_id_mismatch",
            Self::BadSignature => "bad_signature",
            Self::NextKeyMismatch => "next_key_mismatch",
            Self::RotationOutOfOrder => "rotation_out_of_order",
            Self::NotValidNow => "not_valid_now",
            Self::Revoked => "revoked",
            Self::RootRotated => "root_rotated",
            Self::RootAhead => "root_ahead",
            Self::WrongUser => "wrong_user",
            Self::TooLarge => "too_large",
        }
    }
}

impl std::fmt::Display for IdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(what) => write!(f, "identity_malformed: {what}"),
            Self::UnsupportedSuite(suite) => write!(f, "identity_unsupported_suite: 0x{suite:04x}"),
            Self::UnsupportedKeyType(key_type) => {
                write!(f, "identity_unsupported_key_type: 0x{key_type:02x}")
            }
            other => write!(f, "identity_{}", other.code()),
        }
    }
}

impl std::error::Error for IdentityError {}

/// Результат операций модуля.
pub type Result<T> = std::result::Result<T, IdentityError>;

/// `user_id` в hex — для логов.
pub fn user_id_hex(user_id: &[u8; USER_ID_LEN]) -> String {
    hex::encode(user_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suite_registry_matches_the_kernel() {
        assert!(suite_supported(SUITE_TM_C1));
        for reserved in [0, SUITE_TM_H1, SUITE_TM_H2, 0x7777] {
            assert!(!suite_supported(reserved));
            assert_eq!(
                require_suite(reserved),
                Err(IdentityError::UnsupportedSuite(reserved))
            );
        }
        assert!(suite_rank(SUITE_TM_C1) < suite_rank(SUITE_TM_H1));
        assert!(suite_rank(SUITE_TM_H1) < suite_rank(SUITE_TM_H2));
        assert_eq!(suite_rank(0), None);
    }

    #[test]
    fn error_codes_are_the_kernel_codes() {
        let all = [
            (IdentityError::Malformed("x"), "malformed"),
            (IdentityError::UnsupportedSuite(2), "unsupported_suite"),
            (IdentityError::UnsupportedKeyType(9), "unsupported_key_type"),
            (IdentityError::UserIdMismatch, "user_id_mismatch"),
            (IdentityError::BadSignature, "bad_signature"),
            (IdentityError::NextKeyMismatch, "next_key_mismatch"),
            (IdentityError::RotationOutOfOrder, "rotation_out_of_order"),
            (IdentityError::NotValidNow, "not_valid_now"),
            (IdentityError::Revoked, "revoked"),
            (IdentityError::RootRotated, "root_rotated"),
            (IdentityError::RootAhead, "root_ahead"),
            (IdentityError::WrongUser, "wrong_user"),
            (IdentityError::TooLarge, "too_large"),
        ];
        for (error, code) in all {
            assert_eq!(error.code(), code);
            assert!(error.to_string().starts_with(&format!("identity_{code}")));
        }
    }
}
