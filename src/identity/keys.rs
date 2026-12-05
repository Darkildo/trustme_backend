//! Ключ корня и проверка его подписи.
//!
//! ```text
//! root_sig = u16(alg) ‖ len16(classic) ‖ classic ‖ len16(pq) ‖ pq
//! M'       = "CompositeAlgorithmSignatures2025" ‖ Label(alg) ‖ u8(len(ctx)) ‖ ctx ‖ SHA-512(M)
//! ```
//!
//! | `alg` | корень | classic | pq | `Label` |
//! | --- | --- | --- | --- | --- |
//! | `0x0001` | Ed25519 | 64 Б | пусто | `TM-SIG-Ed25519-SHA512` |
//! | `0x0011` | SLH-DSA-SHA2-256s | пусто | 29 792 Б | `TM-SIG-SLH-DSA-SHA2-256s` |
//! | `0x0012` | SLH-DSA-SHA2-192s | пусто | 16 224 Б | `TM-SIG-SLH-DSA-SHA2-192s` |
//! | `0x0013` | SLH-DSA-SHAKE-256s | пусто | 29 792 Б | `TM-SIG-SLH-DSA-SHAKE-256s` |
//!
//! SLH-DSA проверяется как pure SLH-DSA (FIPS 205) над `M'` с контекстом
//! `ctx = Label`. `alg` обязан соответствовать типу корня.

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest as _, Sha512};
use sha3::Sha3_256;

use super::key_type;
use super::wire_util::{Reader, put_labeled_key};
use super::{IdentityError, Result};

/// Подпись корня Ed25519.
pub const ROOT_SIG_ED25519: u16 = 0x0001;
/// Подпись корня SLH-DSA-SHA2-256s.
pub const ROOT_SIG_SLH_DSA_SHA2_256S: u16 = 0x0011;
/// Подпись корня SLH-DSA-SHA2-192s.
pub const ROOT_SIG_SLH_DSA_SHA2_192S: u16 = 0x0012;
/// Подпись корня SLH-DSA-SHAKE-256s.
pub const ROOT_SIG_SLH_DSA_SHAKE_256S: u16 = 0x0013;

/// Префикс `M'` (draft-ietf-lamps-pq-composite-sigs, редакция 2025).
pub const COMPOSITE_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";

/// Потолок pq-части подписи корня: SLH-DSA-256s — 29 792 байта.
const MAX_ROOT_SIG_PQ_LEN: usize = 29_792;

pub(crate) fn root_sig_label(alg: u16) -> Option<&'static [u8]> {
    match alg {
        ROOT_SIG_ED25519 => Some(b"TM-SIG-Ed25519-SHA512"),
        ROOT_SIG_SLH_DSA_SHA2_256S => Some(b"TM-SIG-SLH-DSA-SHA2-256s"),
        ROOT_SIG_SLH_DSA_SHA2_192S => Some(b"TM-SIG-SLH-DSA-SHA2-192s"),
        ROOT_SIG_SLH_DSA_SHAKE_256S => Some(b"TM-SIG-SLH-DSA-SHAKE-256s"),
        _ => None,
    }
}

/// `M'` подписи корня.
pub(crate) fn message_prime(alg: u16, ctx: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    let label = root_sig_label(alg).ok_or(IdentityError::Malformed("root signature algorithm"))?;
    let ctx_len = u8::try_from(ctx.len()).map_err(|_| IdentityError::Malformed("ctx length"))?;
    let digest = Sha512::digest(message);
    let mut out = Vec::with_capacity(COMPOSITE_PREFIX.len() + label.len() + 1 + ctx.len() + 64);
    out.extend_from_slice(COMPOSITE_PREFIX);
    out.extend_from_slice(label);
    out.push(ctx_len);
    out.extend_from_slice(ctx);
    out.extend_from_slice(&digest);
    Ok(out)
}

/// Открытый ключ корня.
#[derive(Clone, PartialEq, Eq)]
pub enum RootKey {
    /// Ed25519 (genesis 10.0 — ключ аккаунта).
    Ed25519([u8; 32]),
    /// SLH-DSA-SHA2-256s.
    SlhDsaSha2_256s([u8; 64]),
    /// SLH-DSA-SHA2-192s.
    SlhDsaSha2_192s([u8; 48]),
    /// SLH-DSA-SHAKE-256s.
    SlhDsaShake256s([u8; 64]),
}

impl std::fmt::Debug for RootKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "RootKey(0x{:02x}, {})",
            self.key_type(),
            hex::encode(self.bytes())
        )
    }
}

impl RootKey {
    /// Метка типа ключа.
    pub fn key_type(&self) -> u8 {
        match self {
            Self::Ed25519(_) => key_type::ED25519,
            Self::SlhDsaSha2_256s(_) => key_type::SLH_DSA_SHA2_256S,
            Self::SlhDsaSha2_192s(_) => key_type::SLH_DSA_SHA2_192S,
            Self::SlhDsaShake256s(_) => key_type::SLH_DSA_SHAKE_256S,
        }
    }

    /// Сырые байты ключа.
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::Ed25519(key) => key,
            Self::SlhDsaSha2_256s(key) | Self::SlhDsaShake256s(key) => key,
            Self::SlhDsaSha2_192s(key) => key,
        }
    }

    /// Алгоритм подписи этого корня.
    pub fn sig_alg(&self) -> u16 {
        match self {
            Self::Ed25519(_) => ROOT_SIG_ED25519,
            Self::SlhDsaSha2_256s(_) => ROOT_SIG_SLH_DSA_SHA2_256S,
            Self::SlhDsaSha2_192s(_) => ROOT_SIG_SLH_DSA_SHA2_192S,
            Self::SlhDsaShake256s(_) => ROOT_SIG_SLH_DSA_SHAKE_256S,
        }
    }

    /// Ключ из метки типа и байт. Ed25519 обязан быть точкой кривой не
    /// малого порядка: для такого ключа подпись подделывается без секрета.
    pub fn from_labeled(key_type: u8, bytes: &[u8]) -> Result<Self> {
        let len_err = IdentityError::Malformed("root key length");
        match key_type {
            key_type::ED25519 => {
                let key: [u8; 32] = bytes.try_into().map_err(|_| len_err)?;
                let verifying = VerifyingKey::from_bytes(&key)
                    .map_err(|_| IdentityError::Malformed("ed25519 root"))?;
                if verifying.is_weak() {
                    return Err(IdentityError::Malformed("ed25519 root has small order"));
                }
                Ok(Self::Ed25519(key))
            }
            key_type::SLH_DSA_SHA2_256S => Ok(Self::SlhDsaSha2_256s(
                bytes.try_into().map_err(|_| len_err)?,
            )),
            key_type::SLH_DSA_SHA2_192S => Ok(Self::SlhDsaSha2_192s(
                bytes.try_into().map_err(|_| len_err)?,
            )),
            key_type::SLH_DSA_SHAKE_256S => Ok(Self::SlhDsaShake256s(
                bytes.try_into().map_err(|_| len_err)?,
            )),
            other => Err(IdentityError::UnsupportedKeyType(other)),
        }
    }

    /// Дописать `labeled(self)`.
    pub fn put_labeled(&self, out: &mut Vec<u8>) {
        put_labeled_key(out, self.key_type(), self.bytes());
    }

    /// `labeled(self)` отдельным буфером.
    pub fn labeled(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(3 + self.bytes().len());
        self.put_labeled(&mut out);
        out
    }

    /// Коммитмент на этот ключ как на следующий: `SHA3-256(labeled)`.
    pub fn commitment(&self) -> [u8; 32] {
        Sha3_256::digest(self.labeled()).into()
    }

    /// Проверить подпись корня `sig` (занимает буфер целиком) над
    /// `message` в контексте `ctx`.
    pub fn verify(&self, ctx: &[u8], message: &[u8], sig: &[u8]) -> Result<()> {
        let mut reader = Reader::new(sig);
        let parsed = RootSig::read(&mut reader)?;
        reader.finish("root signature tail")?;
        self.verify_parsed(ctx, message, &parsed)
    }

    fn verify_parsed(&self, ctx: &[u8], message: &[u8], sig: &RootSig<'_>) -> Result<()> {
        if sig.alg != self.sig_alg() {
            return Err(IdentityError::BadSignature);
        }
        let prime = message_prime(sig.alg, ctx, message)?;
        let bad = IdentityError::BadSignature;
        match self {
            Self::Ed25519(key) => {
                if !sig.pq.is_empty() {
                    return Err(bad);
                }
                let classic: [u8; 64] = sig.classic.try_into().map_err(|_| bad.clone())?;
                let verifying = VerifyingKey::from_bytes(key).map_err(|_| bad.clone())?;
                // `verify_strict`: без малого порядка и неканонических S.
                verifying
                    .verify_strict(&prime, &Signature::from_bytes(&classic))
                    .map_err(|_| bad)
            }
            Self::SlhDsaSha2_256s(key) => slh_verify::<slh_dsa::Sha2_256s>(key, sig, &prime),
            Self::SlhDsaSha2_192s(key) => slh_verify::<slh_dsa::Sha2_192s>(key, sig, &prime),
            Self::SlhDsaShake256s(key) => slh_verify::<slh_dsa::Shake256s>(key, sig, &prime),
        }
    }
}

fn slh_verify<P: slh_dsa::ParameterSet>(key: &[u8], sig: &RootSig<'_>, prime: &[u8]) -> Result<()> {
    let bad = IdentityError::BadSignature;
    if !sig.classic.is_empty() {
        return Err(bad);
    }
    let label = root_sig_label(sig.alg).ok_or(bad.clone())?;
    let verifying = slh_dsa::VerifyingKey::<P>::try_from(key).map_err(|_| bad.clone())?;
    let signature = slh_dsa::Signature::<P>::try_from(sig.pq).map_err(|_| bad.clone())?;
    verifying
        .try_verify_with_context(prime, label, &signature)
        .map_err(|_| bad)
}

/// Разобранная подпись корня (ссылки в исходный буфер).
pub(crate) struct RootSig<'a> {
    pub(crate) alg: u16,
    pub(crate) classic: &'a [u8],
    pub(crate) pq: &'a [u8],
}

impl<'a> RootSig<'a> {
    pub(crate) fn read(reader: &mut Reader<'a>) -> Result<Self> {
        let alg = reader.u16("root signature")?;
        if root_sig_label(alg).is_none() {
            return Err(IdentityError::Malformed("root signature algorithm"));
        }
        let classic_len = usize::from(reader.u16("root signature")?);
        if classic_len > 64 {
            return Err(IdentityError::Malformed("root signature classic part"));
        }
        let classic = reader.take(classic_len, "root signature")?;
        let pq_len = usize::from(reader.u16("root signature")?);
        if pq_len > MAX_ROOT_SIG_PQ_LEN {
            return Err(IdentityError::TooLarge);
        }
        let pq = reader.take(pq_len, "root signature")?;
        Ok(Self { alg, classic, pq })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::test_support::{TestRoot, slh_192s};

    #[test]
    fn ed25519_root_signature_verifies_and_is_bound_to_ctx() {
        let root = TestRoot::ed25519(&[3; 32]);
        let sig = root.sign(b"TM-test", b"m");
        assert_eq!(sig.len(), 70, "a wire 10 sig_block");
        root.public().verify(b"TM-test", b"m", &sig).unwrap();
        assert_eq!(
            root.public().verify(b"TM-other", b"m", &sig),
            Err(IdentityError::BadSignature)
        );
        assert_eq!(
            root.public().verify(b"TM-test", b"x", &sig),
            Err(IdentityError::BadSignature)
        );
        let stranger = TestRoot::ed25519(&[4; 32]).public();
        assert_eq!(
            stranger.verify(b"TM-test", b"m", &sig),
            Err(IdentityError::BadSignature)
        );
    }

    #[test]
    fn slh_dsa_root_signs_and_verifies() {
        let root = slh_192s(4);
        let sig = root.sign(b"TM-test", b"m");
        assert_eq!(sig.len(), 6 + 16_224);
        root.public().verify(b"TM-test", b"m", &sig).unwrap();
        assert_eq!(
            root.public().verify(b"TM-test", b"x", &sig),
            Err(IdentityError::BadSignature)
        );
        // Подпись другого алгоритма — отказ, а не попытка проверить.
        let ed = TestRoot::ed25519(&[3; 32]);
        assert_eq!(
            root.public()
                .verify(b"TM-test", b"m", &ed.sign(b"TM-test", b"m")),
            Err(IdentityError::BadSignature)
        );
        assert_eq!(
            ed.public().verify(b"TM-test", b"m", &sig),
            Err(IdentityError::BadSignature)
        );
    }

    #[test]
    fn commitment_covers_the_key_type() {
        let key = RootKey::SlhDsaSha2_256s([7; 64]);
        assert_ne!(
            key.commitment(),
            RootKey::SlhDsaShake256s([7; 64]).commitment()
        );
        let expected: [u8; 32] = Sha3_256::digest(key.labeled()).into();
        assert_eq!(key.commitment(), expected);
    }

    #[test]
    fn weak_and_unknown_keys_are_refused() {
        let mut identity_point = [0u8; 32];
        identity_point[0] = 1;
        assert!(matches!(
            RootKey::from_labeled(key_type::ED25519, &identity_point),
            Err(IdentityError::Malformed(_))
        ));
        assert_eq!(
            RootKey::from_labeled(key_type::X25519, &[9; 32]),
            Err(IdentityError::UnsupportedKeyType(key_type::X25519))
        );
        assert!(RootKey::from_labeled(key_type::SLH_DSA_SHA2_256S, &[1; 48]).is_err());
        assert!(RootKey::from_labeled(key_type::SLH_DSA_SHA2_192S, &[1; 48]).is_ok());
        assert!(RootKey::from_labeled(key_type::SLH_DSA_SHAKE_256S, &[1; 64]).is_ok());
    }

    #[test]
    fn garbage_signature_is_an_error_not_a_panic() {
        let key = TestRoot::ed25519(&[3; 32]).public();
        let mut long_pq = vec![0x00, 0x11, 0x00, 0x00];
        long_pq.extend_from_slice(&(30_000u16).to_be_bytes());
        for bytes in [
            &[][..],
            &[0, 1][..],
            &[0, 1, 0, 64][..],
            &[0xff; 80][..],
            &[0, 1, 0, 65][..],
            &long_pq[..],
        ] {
            assert!(key.verify(b"c", b"m", bytes).is_err());
        }
        // Ed25519-подпись с непустой pq-частью.
        let mut sig = TestRoot::ed25519(&[3; 32]).sign(b"c", b"m");
        let len = sig.len();
        sig[len - 1] = 1;
        sig.push(0xaa);
        assert_eq!(
            key.verify(b"c", b"m", &sig),
            Err(IdentityError::BadSignature)
        );
        assert!(message_prime(ROOT_SIG_ED25519, &[0; 256], b"m").is_err());
    }
}
