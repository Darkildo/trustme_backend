//! Корневая запись (genesis), состояние ключей и доказательство
//! идентичности.
//!
//! ```text
//! root_record    = u8(0x01) ‖ u16(suite_id) ‖ labeled(root) ‖ next_commit(32)
//! user_id        = SHA-256("TM-UID-v1" ‖ root_record[1..])
//! identity_proof = u8(0x01) ‖ len16(root_record) ‖ root_record
//!                  ‖ u8(n) ‖ (len32(event) ‖ event) × n
//! chain_digest(x) = SHA-256("TM-UID-chain-v1" ‖ x)
//! ```

use sha2::{Digest as _, Sha256};

use super::keys::RootKey;
use super::rotation::RotationEvent;
use super::wire_util::Reader;
use super::{IdentityError, Result, USER_ID_DOMAIN, USER_ID_LEN, require_suite};

/// Байт версии корневой записи.
pub const ROOT_RECORD_VERSION: u8 = 0x01;
/// Байт версии доказательства.
pub const IDENTITY_PROOF_VERSION: u8 = 0x01;
/// Потолок числа событий ротации в доказательстве.
pub const MAX_ROTATIONS: usize = 16;
/// Потолок длины доказательства.
pub const MAX_PROOF_LEN: usize = 640 * 1024;
/// Байт версии сохранённого [`KeyState`] (формат ноды, не провода).
const KEY_STATE_VERSION: u8 = 0x01;

/// Genesis: набор, корень и коммитмент следующего ключа.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootRecord {
    /// Набор алгоритмов на момент создания ID.
    pub suite_id: u16,
    /// Корень genesis (в 10.0 — Ed25519-ключ аккаунта).
    pub root: RootKey,
    /// `SHA3-256(labeled(next))`.
    pub next_commit: [u8; 32],
}

impl RootRecord {
    fn body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + 3 + self.root.bytes().len() + 32);
        out.extend_from_slice(&self.suite_id.to_be_bytes());
        self.root.put_labeled(&mut out);
        out.extend_from_slice(&self.next_commit);
        out
    }

    /// `user_id` этой записи.
    pub fn user_id(&self) -> [u8; USER_ID_LEN] {
        let mut hasher = Sha256::new();
        hasher.update(USER_ID_DOMAIN);
        hasher.update(self.body());
        hasher.finalize().into()
    }

    /// Байты записи.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![ROOT_RECORD_VERSION];
        out.extend_from_slice(&self.body());
        out
    }

    /// Строгий разбор. Genesis принимается только с Ed25519-корнем и
    /// поддерживаемым набором.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        if reader.u8("root record version")? != ROOT_RECORD_VERSION {
            return Err(IdentityError::Malformed("root record version"));
        }
        let suite_id = reader.u16("root record suite")?;
        require_suite(suite_id)?;
        let (key_type, key) = reader.labeled_key("root record key")?;
        let root = RootKey::from_labeled(key_type, key)?;
        if !matches!(root, RootKey::Ed25519(_)) {
            return Err(IdentityError::UnsupportedKeyType(key_type));
        }
        let next_commit = reader.array("root record commitment")?;
        reader.finish("root record tail")?;
        Ok(Self {
            suite_id,
            root,
            next_commit,
        })
    }
}

/// Проверенное состояние ключей пользователя — то, что нода кеширует по
/// `user_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyState {
    /// Неизменный ID.
    pub user_id: [u8; USER_ID_LEN],
    /// Текущий набор.
    pub suite_id: u16,
    /// Текущий корень.
    pub root: RootKey,
    /// Коммитмент следующего корня.
    pub next_commit: [u8; 32],
    /// Номер корня: 0 — genesis, `k` — после `k` ротаций.
    pub seq: u32,
    /// Звено последней структуры цепочки ([`chain_digest`]).
    pub last_digest: [u8; 32],
}

/// Звено цепочки: от genesis-записи или от события ротации целиком.
pub fn chain_digest(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"TM-UID-chain-v1");
    hasher.update(bytes);
    hasher.finalize().into()
}

impl KeyState {
    /// Состояние сразу после genesis.
    pub fn genesis(record: &RootRecord) -> Self {
        Self {
            user_id: record.user_id(),
            suite_id: record.suite_id,
            root: record.root.clone(),
            next_commit: record.next_commit,
            seq: 0,
            last_digest: chain_digest(&record.to_bytes()),
        }
    }

    /// Применить событие ротации с полной проверкой.
    pub fn apply(&self, event_bytes: &[u8]) -> Result<Self> {
        let event = RotationEvent::from_bytes(event_bytes)?;
        event.verify_against(self)?;
        Ok(Self {
            user_id: self.user_id,
            suite_id: event.suite_id,
            root: event.new_root.clone(),
            next_commit: event.new_next_commit,
            seq: event.seq,
            last_digest: chain_digest(event_bytes),
        })
    }

    /// Байты для хранилища ноды:
    /// `0x01 ‖ user_id(32) ‖ u16(suite_id) ‖ labeled(root) ‖ next_commit(32)
    /// ‖ u32(seq) ‖ last_digest(32)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 32 + 2 + 3 + self.root.bytes().len() + 32 + 4 + 32);
        out.push(KEY_STATE_VERSION);
        out.extend_from_slice(&self.user_id);
        out.extend_from_slice(&self.suite_id.to_be_bytes());
        self.root.put_labeled(&mut out);
        out.extend_from_slice(&self.next_commit);
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.last_digest);
        out
    }

    /// Разбор записи хранилища ([`Self::to_bytes`]).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        if reader.u8("key state version")? != KEY_STATE_VERSION {
            return Err(IdentityError::Malformed("key state version"));
        }
        let user_id = reader.array("key state user id")?;
        let suite_id = reader.u16("key state suite")?;
        let (key_type, key) = reader.labeled_key("key state root")?;
        let root = RootKey::from_labeled(key_type, key)?;
        let next_commit = reader.array("key state next commit")?;
        let seq = reader.u32("key state seq")?;
        let last_digest = reader.array("key state digest")?;
        reader.finish("key state tail")?;
        Ok(Self {
            user_id,
            suite_id,
            root,
            next_commit,
            seq,
            last_digest,
        })
    }
}

/// Доказательство идентичности: genesis и события ротации по порядку.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityProof {
    /// Байты genesis-записи.
    pub root_record: Vec<u8>,
    /// Байты событий ротации, от первого.
    pub rotations: Vec<Vec<u8>>,
}

impl IdentityProof {
    /// Байты доказательства.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if self.rotations.len() > MAX_ROTATIONS {
            return Err(IdentityError::TooLarge);
        }
        let mut out = vec![IDENTITY_PROOF_VERSION];
        let record_len =
            u16::try_from(self.root_record.len()).map_err(|_| IdentityError::TooLarge)?;
        out.extend_from_slice(&record_len.to_be_bytes());
        out.extend_from_slice(&self.root_record);
        out.push(self.rotations.len() as u8);
        for event in &self.rotations {
            let len = u32::try_from(event.len()).map_err(|_| IdentityError::TooLarge)?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(event);
        }
        if out.len() > MAX_PROOF_LEN {
            return Err(IdentityError::TooLarge);
        }
        Ok(out)
    }

    /// Строгий разбор (без проверки подписей).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_PROOF_LEN {
            return Err(IdentityError::TooLarge);
        }
        let mut reader = Reader::new(bytes);
        if reader.u8("identity proof version")? != IDENTITY_PROOF_VERSION {
            return Err(IdentityError::Malformed("identity proof version"));
        }
        let len = usize::from(reader.u16("identity proof record")?);
        let root_record = reader.take(len, "identity proof record")?.to_vec();
        let count = usize::from(reader.u8("identity proof count")?);
        if count > MAX_ROTATIONS {
            return Err(IdentityError::TooLarge);
        }
        let mut rotations = Vec::with_capacity(count);
        for _ in 0..count {
            let len = reader.u32("identity proof event")? as usize;
            rotations.push(reader.take(len, "identity proof event")?.to_vec());
        }
        reader.finish("identity proof tail")?;
        Ok(Self {
            root_record,
            rotations,
        })
    }

    /// Genesis-запись доказательства, сверенная с ожидаемым `user_id`.
    /// Дёшево (без подписей): этим шагом нода отсеивает чужой ID до
    /// проверки цепочки.
    pub fn genesis(&self, expected_user_id: &[u8; USER_ID_LEN]) -> Result<RootRecord> {
        let record = RootRecord::from_bytes(&self.root_record)?;
        if &record.user_id() != expected_user_id {
            return Err(IdentityError::UserIdMismatch);
        }
        Ok(record)
    }

    /// Полная проверка цепочки от genesis против ожидаемого `user_id`.
    pub fn verify(&self, expected_user_id: &[u8; USER_ID_LEN]) -> Result<KeyState> {
        let record = self.genesis(expected_user_id)?;
        let mut state = KeyState::genesis(&record);
        for event in &self.rotations {
            state = state.apply(event)?;
        }
        Ok(state)
    }

    /// Проверить, что доказательство продолжает известное состояние
    /// `known` (кеш ноды), и вернуть новое.
    ///
    /// Доказательство обязано пройти через известное звено: короче
    /// известного — откат, другое звено на том же номере — развилка; оба —
    /// [`IdentityError::RotationOutOfOrder`]. Подписи известной части не
    /// проверяются повторно: совпадение звена (хэш, покрывающий всю
    /// предыдущую цепочку через `prior`) означает, что эта часть уже
    /// проверена. Проверяются только события новее известного.
    pub fn verify_extends(&self, known: &KeyState) -> Result<KeyState> {
        let record = self.genesis(&known.user_id)?;
        let known_seq = known.seq as usize;
        if self.rotations.len() < known_seq {
            return Err(IdentityError::RotationOutOfOrder);
        }
        // Известная часть: только разбор и сцепка звеньев.
        let mut digest = chain_digest(&record.to_bytes());
        for (index, event_bytes) in self.rotations[..known_seq].iter().enumerate() {
            let event = RotationEvent::from_bytes(event_bytes)?;
            if event.user_id != known.user_id {
                return Err(IdentityError::WrongUser);
            }
            if event.seq as usize != index + 1 || event.prior != digest {
                return Err(IdentityError::RotationOutOfOrder);
            }
            digest = chain_digest(event_bytes);
        }
        if digest != known.last_digest {
            return Err(IdentityError::RotationOutOfOrder);
        }
        let mut state = known.clone();
        for event in &self.rotations[known_seq..] {
            state = state.apply(event)?;
        }
        Ok(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::test_support::{TestChain, slh_192s};

    #[test]
    fn genesis_hashes_to_the_id() {
        let chain = TestChain::new(7);
        let record = chain.record();
        assert_eq!(record.to_bytes().len(), 70);
        let mut preimage = USER_ID_DOMAIN.to_vec();
        preimage.extend_from_slice(&record.to_bytes()[1..]);
        let expected: [u8; 32] = Sha256::digest(&preimage).into();
        assert_eq!(record.user_id(), expected);
        assert_eq!(RootRecord::from_bytes(&record.to_bytes()).unwrap(), record);
        assert_ne!(record.user_id(), TestChain::new(8).record().user_id());
        // Корень genesis — Ed25519-ключ аккаунта.
        assert_eq!(
            record.root.bytes(),
            chain.account().verifying_key().as_bytes()
        );
    }

    #[test]
    fn fork_and_rollback_do_not_extend_the_known_state() {
        let mut chain = TestChain::new(9);
        let genesis = chain.state();
        chain.rotate();
        let known = chain.state();
        // Развилка: то же раскрытие ключа (коммитмент обязывает), но другое
        // событие — со своим следующим коммитментом. Само по себе оно
        // верно, а известное звено не продолжает.
        let fork_event = chain.sign_rotation(&genesis, chain.root(), [7; 32]);
        let fork = IdentityProof {
            root_record: chain.record().to_bytes(),
            rotations: vec![fork_event],
        };
        let fork_state = fork.verify(&chain.user_id()).unwrap();
        assert_eq!(fork_state.seq, known.seq);
        assert_ne!(fork_state.last_digest, known.last_digest);
        assert_eq!(
            fork.verify_extends(&known),
            Err(IdentityError::RotationOutOfOrder)
        );
        // Откат к genesis.
        let rollback = IdentityProof {
            root_record: chain.record().to_bytes(),
            rotations: Vec::new(),
        };
        assert_eq!(
            rollback.verify_extends(&known),
            Err(IdentityError::RotationOutOfOrder)
        );
        // Известная часть не проверяется подписью, но обязана сцепляться:
        // мусор вместо известного события — отказ.
        let garbage = IdentityProof {
            root_record: chain.record().to_bytes(),
            rotations: vec![vec![1; 10]],
        };
        assert!(matches!(
            garbage.verify_extends(&known),
            Err(IdentityError::Malformed(_))
        ));
        // Событие чужого ID на месте известного.
        let mut stranger = TestChain::new(10);
        let foreign = IdentityProof {
            root_record: chain.record().to_bytes(),
            rotations: vec![stranger.rotate()],
        };
        assert_eq!(
            foreign.verify_extends(&known),
            Err(IdentityError::WrongUser)
        );
        // Событие с неверным номером на месте известного.
        let mut misnumbered = KeyState {
            seq: 1,
            ..genesis.clone()
        };
        misnumbered.user_id = chain.user_id();
        let skipped = chain.sign_rotation(&misnumbered, chain.root(), [7; 32]);
        let skipped = IdentityProof {
            root_record: chain.record().to_bytes(),
            rotations: vec![skipped],
        };
        assert_eq!(
            skipped.verify_extends(&known),
            Err(IdentityError::RotationOutOfOrder)
        );
    }

    #[test]
    fn proof_round_trips_and_checks_the_expected_id() {
        let chain = TestChain::new(7);
        let bytes = chain.proof_bytes();
        let proof = IdentityProof::from_bytes(&bytes).unwrap();
        assert_eq!(proof.to_bytes().unwrap(), bytes);
        let state = proof.verify(&chain.user_id()).unwrap();
        assert_eq!(state.seq, 0);
        assert_eq!(state.root, chain.record().root);
        let stranger = TestChain::new(8).user_id();
        assert_eq!(proof.verify(&stranger), Err(IdentityError::UserIdMismatch));
        assert_eq!(
            proof.verify_extends(&KeyState {
                user_id: stranger,
                ..state.clone()
            }),
            Err(IdentityError::UserIdMismatch)
        );
        assert_eq!(proof.verify_extends(&state).unwrap(), state);
    }

    #[test]
    fn record_with_a_wrong_suite_or_root_is_refused() {
        let record = TestChain::new(7).record();
        let mut bytes = record.to_bytes();
        bytes[1..3].copy_from_slice(&crate::identity::SUITE_TM_H1.to_be_bytes());
        assert_eq!(
            RootRecord::from_bytes(&bytes),
            Err(IdentityError::UnsupportedSuite(
                crate::identity::SUITE_TM_H1
            ))
        );
        let slh_root = RootRecord {
            root: slh_192s(1).public(),
            ..record.clone()
        };
        assert_eq!(
            RootRecord::from_bytes(&slh_root.to_bytes()),
            Err(IdentityError::UnsupportedKeyType(
                crate::identity::key_type::SLH_DSA_SHA2_192S
            ))
        );
        let mut tail = record.to_bytes();
        tail.push(0);
        assert!(matches!(
            RootRecord::from_bytes(&tail),
            Err(IdentityError::Malformed(_))
        ));
        let mut version = record.to_bytes();
        version[0] = 2;
        assert!(RootRecord::from_bytes(&version).is_err());
        for garbage in [&[][..], &[1][..], &[2; 70][..]] {
            assert!(RootRecord::from_bytes(garbage).is_err());
            assert!(IdentityProof::from_bytes(garbage).is_err());
        }
    }

    #[test]
    fn oversized_proof_is_refused_before_parsing() {
        let mut bytes = vec![IDENTITY_PROOF_VERSION, 0, 0, (MAX_ROTATIONS + 1) as u8];
        assert_eq!(
            IdentityProof::from_bytes(&bytes),
            Err(IdentityError::TooLarge)
        );
        bytes.resize(MAX_PROOF_LEN + 1, 0);
        assert_eq!(
            IdentityProof::from_bytes(&bytes),
            Err(IdentityError::TooLarge)
        );
        let too_many = IdentityProof {
            root_record: Vec::new(),
            rotations: vec![Vec::new(); MAX_ROTATIONS + 1],
        };
        assert_eq!(too_many.to_bytes(), Err(IdentityError::TooLarge));
    }

    #[test]
    fn key_state_round_trips_through_storage_bytes() {
        let chain = TestChain::new(7);
        let state = chain.genesis_state();
        assert_eq!(KeyState::from_bytes(&state.to_bytes()).unwrap(), state);
        let rotated = KeyState {
            root: slh_192s(2).public(),
            seq: 3,
            ..state
        };
        assert_eq!(KeyState::from_bytes(&rotated.to_bytes()).unwrap(), rotated);
        let mut bad = rotated.to_bytes();
        bad.push(0);
        assert!(KeyState::from_bytes(&bad).is_err());
        bad[0] = 9;
        assert!(KeyState::from_bytes(&bad).is_err());
    }
}
