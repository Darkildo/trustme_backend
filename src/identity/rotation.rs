//! Событие ротации корня.
//!
//! ```text
//! body  = u8(0x01) ‖ user_id(32) ‖ u32(seq) ‖ prior(32) ‖ u16(suite_id)
//!         ‖ labeled(new_root) ‖ new_next_commit(32) ‖ i64(created_at_ms)
//! event = body ‖ root_sig(new_root, ctx = "TM-ROT-v1", M = body)
//! ```
//!
//! Подписывает **новый** корень — раскрытый следующий ключ, хэш которого
//! закреплён в `next_commit` текущего состояния. Старый корень (возможно,
//! взломанный) в переходе не участвует.

use super::keys::{RootKey, RootSig};
use super::root::KeyState;
use super::wire_util::Reader;
use super::{IdentityError, Result, USER_ID_LEN, require_suite, suite_rank};

/// Байт версии события.
pub const ROTATION_VERSION: u8 = 0x01;
/// Контекст подписи события.
pub const ROTATION_CTX: &[u8] = b"TM-ROT-v1";

/// Разобранное событие ротации.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationEvent {
    /// Чей ID поворачивается.
    pub user_id: [u8; USER_ID_LEN],
    /// Номер нового корня.
    pub seq: u32,
    /// Звено предыдущей структуры цепочки.
    pub prior: [u8; 32],
    /// Набор после ротации.
    pub suite_id: u16,
    /// Раскрытый ключ — новый корень.
    pub new_root: RootKey,
    /// Коммитмент следующего корня.
    pub new_next_commit: [u8; 32],
    /// Время события у владельца (мс); на порядок не влияет.
    pub created_at_ms: i64,
    body: Vec<u8>,
    signature: Vec<u8>,
}

/// Байты `body` события — для подписи в тестах.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn encode_body(
    user_id: &[u8; USER_ID_LEN],
    seq: u32,
    prior: &[u8; 32],
    suite_id: u16,
    new_root: &RootKey,
    new_next_commit: &[u8; 32],
    created_at_ms: i64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 32 + 4 + 32 + 2 + 3 + new_root.bytes().len() + 32 + 8);
    out.push(ROTATION_VERSION);
    out.extend_from_slice(user_id);
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(prior);
    out.extend_from_slice(&suite_id.to_be_bytes());
    new_root.put_labeled(&mut out);
    out.extend_from_slice(new_next_commit);
    out.extend_from_slice(&created_at_ms.to_be_bytes());
    out
}

impl RotationEvent {
    /// Строгий разбор (подпись не проверяется).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        if reader.u8("rotation version")? != ROTATION_VERSION {
            return Err(IdentityError::Malformed("rotation version"));
        }
        let user_id = reader.array("rotation user id")?;
        let seq = reader.u32("rotation seq")?;
        let prior = reader.array("rotation prior")?;
        let suite_id = reader.u16("rotation suite")?;
        let (key_type, key) = reader.labeled_key("rotation new root")?;
        let new_root = RootKey::from_labeled(key_type, key)?;
        let new_next_commit = reader.array("rotation next commit")?;
        let created_at_ms = reader.i64("rotation time")?;
        let body_len = reader.position();
        RootSig::read(&mut reader)?;
        reader.finish("rotation tail")?;
        Ok(Self {
            user_id,
            seq,
            prior,
            suite_id,
            new_root,
            new_next_commit,
            created_at_ms,
            body: bytes[..body_len].to_vec(),
            signature: bytes[body_len..].to_vec(),
        })
    }

    /// Проверить, что событие продолжает `state`. Порядок фиксирован
    /// (`USER_ID_10.md` §4.2) и задаёт код ошибки: чужой ID, место в
    /// цепочке, набор, коммитмент, подпись. Дорогая подпись — последней:
    /// подделка с чужим ключом отсекается сравнением хэша.
    pub fn verify_against(&self, state: &KeyState) -> Result<()> {
        if self.user_id != state.user_id {
            return Err(IdentityError::WrongUser);
        }
        if Some(self.seq) != state.seq.checked_add(1) || self.prior != state.last_digest {
            return Err(IdentityError::RotationOutOfOrder);
        }
        require_suite(self.suite_id)?;
        let rank = |suite| suite_rank(suite).unwrap_or(0);
        if rank(self.suite_id) < rank(state.suite_id) {
            return Err(IdentityError::UnsupportedSuite(self.suite_id));
        }
        if self.new_root.commitment() != state.next_commit {
            return Err(IdentityError::NextKeyMismatch);
        }
        self.new_root
            .verify(ROTATION_CTX, &self.body, &self.signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::IdentityProof;
    use crate::identity::test_support::{TestChain, TestRoot, slh_192s};

    #[test]
    fn rotation_reveals_the_committed_key_and_keeps_the_id() {
        let mut chain = TestChain::new(0x42);
        let genesis = chain.state();
        chain.rotate();
        let rotated = chain.state();
        assert_eq!(rotated.user_id, genesis.user_id);
        assert_eq!(rotated.seq, 1);
        assert_eq!(rotated.root, chain.root().public());
        assert_ne!(rotated.last_digest, genesis.last_digest);
        let proof = IdentityProof::from_bytes(&chain.proof_bytes()).unwrap();
        assert_eq!(proof.verify(&chain.user_id()).unwrap(), rotated);
        assert_eq!(proof.verify_extends(&genesis).unwrap(), rotated);
        assert_eq!(proof.verify_extends(&rotated).unwrap(), rotated);
    }

    #[test]
    fn substituted_next_key_is_rejected() {
        let chain = TestChain::new(0x42);
        let genesis = chain.state();
        // Противник со своим ключом (даже взломав Ed25519-корень) не
        // попадает в коммитмент.
        let forged = chain.sign_rotation(&genesis, &slh_192s(0x66), [9; 32]);
        assert_eq!(genesis.apply(&forged), Err(IdentityError::NextKeyMismatch));
        // Ed25519 вместо закреплённого SLH-DSA — тоже мимо.
        let ed = chain.sign_rotation(&genesis, &TestRoot::ed25519(&[0x42; 32]), [9; 32]);
        assert_eq!(genesis.apply(&ed), Err(IdentityError::NextKeyMismatch));
    }

    #[test]
    fn replayed_and_forked_events_are_rejected() {
        let mut chain = TestChain::new(0x42);
        let genesis = chain.state();
        let event = chain.rotate();
        let rotated = genesis.apply(&event).unwrap();
        assert_eq!(
            rotated.apply(&event),
            Err(IdentityError::RotationOutOfOrder)
        );
        let mut forked = genesis.clone();
        forked.last_digest = [1; 32];
        assert_eq!(forked.apply(&event), Err(IdentityError::RotationOutOfOrder));
    }

    #[test]
    fn tampered_event_fails_the_signature() {
        let mut chain = TestChain::new(0x42);
        let genesis = chain.state();
        let event = chain.rotate();
        let body_len = RotationEvent::from_bytes(&event).unwrap().body.len();
        for offset in [body_len - 1, body_len - 9] {
            let mut tampered = event.clone();
            tampered[offset] ^= 1;
            assert_eq!(genesis.apply(&tampered), Err(IdentityError::BadSignature));
        }
        let mut tail = event.clone();
        tail.push(0);
        assert!(matches!(
            genesis.apply(&tail),
            Err(IdentityError::Malformed(_))
        ));
        let mut version = event;
        version[0] = 2;
        assert!(matches!(
            genesis.apply(&version),
            Err(IdentityError::Malformed(_))
        ));
    }

    #[test]
    fn wrong_suite_is_rejected() {
        let chain = TestChain::new(0x42);
        let genesis = chain.state();
        for suite in [0u16, 0x0101, 0x7777] {
            let event = chain.sign_rotation_with_suite(&genesis, suite);
            assert_eq!(
                genesis.apply(&event),
                Err(IdentityError::UnsupportedSuite(suite))
            );
        }
    }

    #[test]
    fn suite_below_the_current_rank_is_rejected() {
        let chain = TestChain::new(0x42);
        // Состояние с набором ранга выше поддерживаемого: ротация в TM-C1
        // была бы понижением.
        let mut state = chain.state();
        state.suite_id = crate::identity::SUITE_TM_H2;
        let event = chain.sign_rotation_with_suite(&state, crate::identity::SUITE_TM_C1);
        assert_eq!(
            state.apply(&event),
            Err(IdentityError::UnsupportedSuite(
                crate::identity::SUITE_TM_C1
            ))
        );
    }

    #[test]
    fn event_of_another_user_is_rejected() {
        let mut chain = TestChain::new(0x42);
        let event = chain.rotate();
        let stranger = TestChain::new(0x43).state();
        assert_eq!(stranger.apply(&event), Err(IdentityError::WrongUser));
    }
}
