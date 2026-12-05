//! Помощники тестов: подпись корнем, цепочки с ротациями, сертификаты v2
//! и отзывы. Нода подписывать не умеет — это только для тестов.
//!
//! Следующие корни в тестовых цепочках — SLH-DSA-SHA2-192s (подпись в два
//! раза короче 256s и не медленнее); корень genesis — Ed25519, как в 10.0.

use ed25519_dalek::{Signer as _, SigningKey};
use slh_dsa::signature::Keypair as _;

use super::device_cert::{
    DEVICE_CERT_CTX, DEVICE_CERT_VERSION, REVOCATION_CTX, REVOCATION_VERSION,
};
use super::keys::{RootKey, message_prime, root_sig_label};
use super::rotation::{ROTATION_CTX, encode_body};
use super::wire_util::put_labeled_key;
use super::{IdentityProof, KeyState, RootRecord, SUITE_TM_C1, key_type};

/// Секрет корня для тестов.
#[allow(clippy::large_enum_variant)]
pub(crate) enum TestRoot {
    Ed25519(SigningKey),
    Slh192s(Box<slh_dsa::SigningKey<slh_dsa::Sha2_192s>>),
}

impl TestRoot {
    pub(crate) fn ed25519(seed: &[u8; 32]) -> Self {
        Self::Ed25519(SigningKey::from_bytes(seed))
    }

    pub(crate) fn public(&self) -> RootKey {
        match self {
            Self::Ed25519(key) => RootKey::Ed25519(key.verifying_key().to_bytes()),
            Self::Slh192s(key) => {
                let bytes = key.verifying_key().to_vec();
                RootKey::SlhDsaSha2_192s(bytes.as_slice().try_into().expect("48-byte key"))
            }
        }
    }

    /// Детерминированная подпись корня (`opt_rand = PK.seed` у SLH-DSA).
    pub(crate) fn sign(&self, ctx: &[u8], message: &[u8]) -> Vec<u8> {
        let alg = self.public().sig_alg();
        let prime = message_prime(alg, ctx, message).expect("ctx fits");
        let (classic, pq) = match self {
            Self::Ed25519(key) => (key.sign(&prime).to_bytes().to_vec(), Vec::new()),
            Self::Slh192s(key) => {
                let label = root_sig_label(alg).expect("known alg");
                let signature = key
                    .try_sign_with_context(&prime, label, None)
                    .expect("slh-dsa signs");
                (Vec::new(), signature.to_vec())
            }
        };
        let mut out = alg.to_be_bytes().to_vec();
        out.extend_from_slice(&(classic.len() as u16).to_be_bytes());
        out.extend_from_slice(&classic);
        out.extend_from_slice(&(pq.len() as u16).to_be_bytes());
        out.extend_from_slice(&pq);
        out
    }
}

/// SLH-DSA-SHA2-192s из фиксированного байта (n = 24).
pub(crate) fn slh_192s(seed: u8) -> TestRoot {
    let sk_seed = [seed; 24];
    let sk_prf = [seed ^ 0x5a; 24];
    let pk_seed = [seed ^ 0xa5; 24];
    TestRoot::Slh192s(Box::new(slh_dsa::SigningKey::slh_keygen_internal(
        &sk_seed, &sk_prf, &pk_seed,
    )))
}

/// Параметры сертификата v2.
#[derive(Clone)]
pub(crate) struct CertSpec {
    pub(crate) device_id: u32,
    pub(crate) transport_key: [u8; 32],
    pub(crate) transport_label: u8,
    pub(crate) extra_transport: Option<(u8, Vec<u8>)>,
    pub(crate) signing_key: [u8; 32],
    pub(crate) scope: u32,
    pub(crate) not_before: u64,
    pub(crate) not_after: u64,
}

impl CertSpec {
    pub(crate) fn new(device_id: u32, transport_key: [u8; 32], not_before: u64, ttl: u64) -> Self {
        Self {
            device_id,
            transport_key,
            transport_label: key_type::X25519,
            extra_transport: None,
            signing_key: [0x33; 32],
            scope: 3,
            not_before,
            not_after: not_before + ttl,
        }
    }
}

/// Цепочка пользователя: genesis на Ed25519 и ротации на SLH-DSA-192s.
pub(crate) struct TestChain {
    seed: u8,
    record: RootRecord,
    events: Vec<Vec<u8>>,
    /// Корни по номеру: `roots[k]` — корень после `k` ротаций.
    roots: Vec<TestRoot>,
}

impl TestChain {
    pub(crate) fn new(seed: u8) -> Self {
        let genesis = TestRoot::ed25519(&[seed; 32]);
        let next = Self::generation(seed, 1);
        let record = RootRecord {
            suite_id: SUITE_TM_C1,
            root: genesis.public(),
            next_commit: next.public().commitment(),
        };
        Self {
            seed,
            record,
            events: Vec::new(),
            roots: vec![genesis, next],
        }
    }

    fn generation(seed: u8, generation: u32) -> TestRoot {
        slh_192s(seed.wrapping_mul(31).wrapping_add(generation as u8))
    }

    /// Ed25519-ключ аккаунта (корень genesis) — для Noise.
    pub(crate) fn account(&self) -> SigningKey {
        SigningKey::from_bytes(&[self.seed; 32])
    }

    pub(crate) fn record(&self) -> RootRecord {
        self.record.clone()
    }

    pub(crate) fn user_id(&self) -> [u8; 32] {
        self.record.user_id()
    }

    pub(crate) fn genesis_state(&self) -> KeyState {
        KeyState::genesis(&self.record)
    }

    /// Текущее состояние (полная проверка цепочки).
    pub(crate) fn state(&self) -> KeyState {
        IdentityProof::from_bytes(&self.proof_bytes())
            .unwrap()
            .verify(&self.user_id())
            .unwrap()
    }

    /// Текущий корень.
    pub(crate) fn root(&self) -> &TestRoot {
        &self.roots[self.events.len()]
    }

    pub(crate) fn proof(&self) -> IdentityProof {
        IdentityProof {
            root_record: self.record.to_bytes(),
            rotations: self.events.clone(),
        }
    }

    pub(crate) fn proof_bytes(&self) -> Vec<u8> {
        self.proof().to_bytes().unwrap()
    }

    /// Повернуть корень: раскрыть закреплённый следующий ключ. Возвращает
    /// байты события.
    pub(crate) fn rotate(&mut self) -> Vec<u8> {
        let state = self.state();
        let generation = self.events.len() as u32 + 1;
        let next = Self::generation(self.seed, generation + 1);
        let event = self.sign_rotation(
            &state,
            &self.roots[generation as usize],
            next.public().commitment(),
        );
        self.events.push(event.clone());
        self.roots.push(next);
        event
    }

    /// Событие поверх `state`, подписанное `revealed`.
    pub(crate) fn sign_rotation(
        &self,
        state: &KeyState,
        revealed: &TestRoot,
        new_next_commit: [u8; 32],
    ) -> Vec<u8> {
        self.sign_rotation_full(state, revealed, SUITE_TM_C1, new_next_commit)
    }

    /// Событие с заданным набором, раскрывающее закреплённый ключ.
    pub(crate) fn sign_rotation_with_suite(&self, state: &KeyState, suite_id: u16) -> Vec<u8> {
        let revealed = &self.roots[state.seq as usize + 1];
        self.sign_rotation_full(state, revealed, suite_id, [9; 32])
    }

    fn sign_rotation_full(
        &self,
        state: &KeyState,
        revealed: &TestRoot,
        suite_id: u16,
        new_next_commit: [u8; 32],
    ) -> Vec<u8> {
        let mut body = encode_body(
            &state.user_id,
            state.seq + 1,
            &state.last_digest,
            suite_id,
            &revealed.public(),
            &new_next_commit,
            1_800_000_100_000,
        );
        let signature = revealed.sign(ROTATION_CTX, &body);
        body.extend_from_slice(&signature);
        body
    }

    /// Сертификат v2, подписанный текущим корнем.
    pub(crate) fn cert(&self, spec: CertSpec) -> Vec<u8> {
        let state = self.state();
        let mut body = vec![DEVICE_CERT_VERSION];
        body.extend_from_slice(&state.suite_id.to_be_bytes());
        body.extend_from_slice(&state.user_id);
        body.extend_from_slice(&state.seq.to_be_bytes());
        body.extend_from_slice(&spec.device_id.to_be_bytes());
        body.push(1 + u8::from(spec.extra_transport.is_some()));
        put_labeled_key(&mut body, spec.transport_label, &spec.transport_key);
        if let Some((label, key)) = &spec.extra_transport {
            put_labeled_key(&mut body, *label, key);
        }
        body.push(1);
        put_labeled_key(&mut body, key_type::ED25519, &spec.signing_key);
        body.extend_from_slice(&spec.scope.to_be_bytes());
        body.extend_from_slice(&spec.not_before.to_be_bytes());
        body.extend_from_slice(&spec.not_after.to_be_bytes());
        let signature = self.root().sign(DEVICE_CERT_CTX, &body);
        body.extend_from_slice(&signature);
        body
    }

    /// Отзыв, подписанный текущим корнем.
    pub(crate) fn revocation(&self, device_id: u32, issued_before: u64) -> Vec<u8> {
        let state = self.state();
        let mut body = vec![REVOCATION_VERSION];
        body.extend_from_slice(&state.suite_id.to_be_bytes());
        body.extend_from_slice(&state.user_id);
        body.extend_from_slice(&state.seq.to_be_bytes());
        body.extend_from_slice(&device_id.to_be_bytes());
        body.extend_from_slice(&issued_before.to_be_bytes());
        body.extend_from_slice(&1_800_000_060_000i64.to_be_bytes());
        let signature = self.root().sign(REVOCATION_CTX, &body);
        body.extend_from_slice(&signature);
        body
    }
}
