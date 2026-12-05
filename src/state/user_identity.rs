//! Состояние идентификаторов пользователя 10.0 на ноде (`docs/user-id.md`).
//!
//! Нода кеширует проверенное состояние ключей ([`KeyState`]) по `user_id` и
//! дальше принимает только продолжение цепочки: доказательство короче
//! известного (откат к прежнему, возможно взломанному корню) и другое звено
//! на известном номере (развилка) отвергаются. Повторная проверка подписей
//! известной части не нужна — сверяется звено цепочки.
//!
//! Фаза 1 адресации: адрес сессии остаётся Ed25519-ключом аккаунта
//! (`identity_key`), нода хранит связку `identity_key → user_id` и не
//! пускает тот же ключ под другим `user_id`.
//!
//! Деревья sled (общая база ноды — там же, где отзывы сертификатов v1;
//! используются при любом бэкенде доставки, JetStream или sled):
//! - `user_id_key_states`: `user_id(32)` → [`KeyState::to_bytes`] (~150 Б);
//! - `user_id_bindings`: `identity_key(32)` → `user_id(32)`;
//! - `user_id_revocations`: `user_id(32) ‖ device_id(u32 BE)` →
//!   `root_seq(u32 BE) ‖ issued_before(u64 BE)` — подписанные корнем отзывы
//!   (уже проверенные). На устройство хранится один отзыв текущего корня с
//!   максимальным `issued_before`; отзывы прежних корней удаляются при
//!   ротации (их сертификаты отозваны самой ротацией).

use anyhow::{Context, Result};
use sled::transaction::{ConflictableTransactionError, TransactionError};
use sled::{Db, Transactional, Tree};

use crate::identity::device_cert::REVOKE_ALL_DEVICES;
use crate::identity::{IdentityError, IdentityProof, KeyState, Revocation, RootKey, USER_ID_LEN};
use crate::state::cert_revocations::{
    MAX_DEVICE_CERT_REVOCATIONS_PER_USER, RevocationError, revocation_horizon,
};
use crate::state::registry::UserId;

/// `user_id` 10.0.
pub type UserIdV10 = [u8; USER_ID_LEN];

/// Сколько раз повторить запись состояния при гонке входов одного ID.
const COMMIT_ATTEMPTS: usize = 4;
const REVOCATION_KEY_LEN: usize = USER_ID_LEN + 4;

/// Почему вход с идентичностью 10.0 не принят.
#[derive(Debug)]
pub enum AdmitError {
    /// Доказательство не проверено (код — как у ядра).
    Identity(IdentityError),
    /// `identity_key` уже связан с другим `user_id`.
    BoundToAnotherUser,
    /// Хранилище не ответило.
    Storage(anyhow::Error),
}

impl std::fmt::Display for AdmitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Identity(err) => write!(f, "{err}"),
            Self::BoundToAnotherUser => {
                write!(f, "identity key is already bound to another user id")
            }
            Self::Storage(err) => write!(f, "user identity storage failed: {err:#}"),
        }
    }
}

impl std::error::Error for AdmitError {}

impl From<IdentityError> for AdmitError {
    fn from(err: IdentityError) -> Self {
        Self::Identity(err)
    }
}

impl AdmitError {
    /// Откат или развилка цепочки — кто-то предъявил не то, что нода уже
    /// видела от владельца. Логируется как возможная атака.
    pub fn is_chain_conflict(&self) -> bool {
        matches!(self, Self::Identity(IdentityError::RotationOutOfOrder))
            || matches!(self, Self::BoundToAnotherUser)
    }
}

/// Принятое доказательство.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofAdmission {
    /// Текущее состояние ключей после входа.
    pub state: KeyState,
    /// Вход продвинул корень дальше известного ноде (ротация): сессии,
    /// открытые прежним корнем, пора закрыть.
    pub advanced: bool,
}

/// Итог записи состояния одной попытки.
enum Commit {
    Done,
    /// Состояние поменял параллельный вход: проверить заново.
    Raced,
}

#[derive(Clone)]
pub struct UserIdentityStore {
    states: Tree,
    bindings: Tree,
    revocations: Tree,
}

impl UserIdentityStore {
    pub fn open(db: &Db) -> Result<Self> {
        Ok(Self {
            states: db
                .open_tree("user_id_key_states")
                .context("failed to open `user_id_key_states` tree")?,
            bindings: db
                .open_tree("user_id_bindings")
                .context("failed to open `user_id_bindings` tree")?,
            revocations: db
                .open_tree("user_id_revocations")
                .context("failed to open `user_id_revocations` tree")?,
        })
    }

    /// Известное состояние ключей `user_id`.
    pub fn key_state(&self, user_id: &UserIdV10) -> Result<Option<KeyState>> {
        let Some(raw) = self
            .states
            .get(user_id)
            .context("failed to read a user id key state")?
        else {
            return Ok(None);
        };
        let state = KeyState::from_bytes(&raw)
            .map_err(|err| anyhow::anyhow!("stored key state is corrupt: {err}"))?;
        Ok(Some(state))
    }

    /// С каким `user_id` связан ключ аккаунта.
    pub fn bound_user_id(&self, identity_key: &UserId) -> Result<Option<UserIdV10>> {
        Ok(self
            .bindings
            .get(identity_key)
            .context("failed to read a user id binding")?
            .and_then(|raw| <[u8; USER_ID_LEN]>::try_from(raw.as_ref()).ok()))
    }

    /// Номер текущего корня ID, с которым связан ключ аккаунта. `None` —
    /// ключ ни разу не входил с идентичностью 10.0.
    pub fn bound_root_seq(&self, identity_key: &UserId) -> Result<Option<u32>> {
        let Some(user_id) = self.bound_user_id(identity_key)? else {
            return Ok(None);
        };
        Ok(self.key_state(&user_id)?.map(|state| state.seq))
    }

    /// Проверить доказательство `proof` для `user_id`, предъявленное
    /// сессией ключа `identity_key`, и сохранить продолжение цепочки.
    ///
    /// Фаза 1: корень genesis обязан быть `identity_key` (иначе
    /// `WrongUser`), а ключ не может быть связан с другим `user_id`. Есть
    /// кеш — доказательство обязано его продолжать; нет — полная проверка.
    /// Состояние сохраняется только продолжением: запись — сравнением с
    /// прочитанным, при гонке проверка повторяется.
    pub fn admit_proof(
        &self,
        identity_key: &UserId,
        user_id: &UserIdV10,
        proof: &IdentityProof,
    ) -> Result<ProofAdmission, AdmitError> {
        let record = proof.genesis(user_id)?;
        if record.root != RootKey::Ed25519(*identity_key) {
            return Err(IdentityError::WrongUser.into());
        }
        if self
            .bound_user_id(identity_key)
            .map_err(AdmitError::Storage)?
            .is_some_and(|bound| &bound != user_id)
        {
            return Err(AdmitError::BoundToAnotherUser);
        }
        for _ in 0..COMMIT_ATTEMPTS {
            let known = self.key_state(user_id).map_err(AdmitError::Storage)?;
            let state = match &known {
                Some(known) => proof.verify_extends(known)?,
                None => proof.verify(user_id)?,
            };
            match self.commit(identity_key, &known, &state)? {
                Commit::Done => {
                    let advanced = state.seq > known.as_ref().map_or(0, |known| known.seq);
                    if advanced {
                        // Отзывы прежнего корня больше ничего не закрывают:
                        // его сертификаты отозваны самой ротацией.
                        self.purge_revocations(user_id, |root_seq, _| root_seq < state.seq)
                            .map_err(AdmitError::Storage)?;
                    }
                    return Ok(ProofAdmission { state, advanced });
                }
                Commit::Raced => continue,
            }
        }
        Err(AdmitError::Storage(anyhow::anyhow!(
            "user id key state kept changing under concurrent logins"
        )))
    }

    fn commit(
        &self,
        identity_key: &UserId,
        known: &Option<KeyState>,
        state: &KeyState,
    ) -> Result<Commit, AdmitError> {
        let known_bytes = known.as_ref().map(KeyState::to_bytes);
        let write_state = known.as_ref().is_none_or(|known| state.seq > known.seq);
        let new_bytes = state.to_bytes();
        let outcome: Result<Commit, TransactionError<AdmitAbort>> = (&self.states, &self.bindings)
            .transaction(|(states, bindings)| {
                match bindings.get(identity_key)? {
                    Some(bound) if bound.as_ref() != state.user_id => {
                        return Err(ConflictableTransactionError::Abort(AdmitAbort::Bound));
                    }
                    Some(_) => {}
                    None => {
                        bindings.insert(&identity_key[..], &state.user_id[..])?;
                    }
                }
                let current = states.get(state.user_id)?;
                if current.as_deref() != known_bytes.as_deref() {
                    return Ok(Commit::Raced);
                }
                if write_state {
                    states.insert(&state.user_id[..], new_bytes.as_slice())?;
                }
                Ok(Commit::Done)
            });
        match outcome {
            Ok(commit) => Ok(commit),
            Err(TransactionError::Abort(AdmitAbort::Bound)) => Err(AdmitError::BoundToAnotherUser),
            Err(TransactionError::Storage(err)) => Err(AdmitError::Storage(
                anyhow::Error::new(err).context("failed to store a user id key state"),
            )),
        }
    }

    /// Действующие подписанные отзывы корня `root_seq`.
    pub fn revocations(&self, user_id: &UserIdV10, root_seq: u32) -> Result<Vec<Revocation>> {
        let mut out = Vec::new();
        for item in self.revocations.scan_prefix(user_id) {
            let (key, value) = item.context("failed to scan user id revocations")?;
            let Some((device_id, stored_seq, issued_before)) = decode_revocation(&key, &value)
            else {
                continue;
            };
            if stored_seq == root_seq {
                out.push(Revocation {
                    user_id: *user_id,
                    root_seq,
                    device_id,
                    issued_before,
                    created_at_ms: 0,
                });
            }
        }
        Ok(out)
    }

    /// Отозван ли сертификат v2 (`root_seq`, `device_id`, `not_before`)
    /// подписанным отзывом: устройства или всех устройств.
    pub fn is_revoked(
        &self,
        user_id: &UserIdV10,
        root_seq: u32,
        device_id: u32,
        not_before: u64,
    ) -> Result<bool> {
        for device in [device_id, REVOKE_ALL_DEVICES] {
            let key = revocation_key(user_id, device);
            let Some(value) = self
                .revocations
                .get(key)
                .context("failed to read a user id revocation")?
            else {
                continue;
            };
            if let Some((_, stored_seq, issued_before)) = decode_revocation(&key, &value)
                && stored_seq == root_seq
                && not_before < issued_before
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Записать проверенный отзыв ([`Revocation::verify`] против текущего
    /// состояния). Хранится максимум `issued_before` на устройство текущего
    /// корня. Перед проверкой потолка удаляются отзывы прежних корней и
    /// устаревшие (горизонт — как у отзывов v1).
    pub fn store_revocation(
        &self,
        revocation: &Revocation,
        now_secs: u64,
        max_ttl_secs: u64,
    ) -> Result<Result<(), RevocationError>> {
        if revocation.issued_before == 0 {
            return Ok(Err(RevocationError::Invalid));
        }
        let user_id = revocation.user_id;
        let active = self.purge_revocations(&user_id, |root_seq, issued_before| {
            root_seq < revocation.root_seq
                || (max_ttl_secs != 0
                    && now_secs > issued_before.saturating_add(revocation_horizon(max_ttl_secs)))
        })?;
        let key = revocation_key(&user_id, revocation.device_id);
        let mut value = [0u8; 12];
        value[..4].copy_from_slice(&revocation.root_seq.to_be_bytes());
        value[4..].copy_from_slice(&revocation.issued_before.to_be_bytes());
        let limit_reached = active >= MAX_DEVICE_CERT_REVOCATIONS_PER_USER;

        let outcome: Result<bool, TransactionError> =
            self.revocations.transaction(|tree| {
                match tree.get(key)?.and_then(|raw| decode_revocation(&key, &raw)) {
                    Some((_, root_seq, issued_before))
                        if root_seq > revocation.root_seq
                            || (root_seq == revocation.root_seq
                                && issued_before >= revocation.issued_before) =>
                    {
                        Ok(true)
                    }
                    Some(_) => {
                        tree.insert(&key[..], &value[..])?;
                        Ok(true)
                    }
                    None if limit_reached => Ok(false),
                    None => {
                        tree.insert(&key[..], &value[..])?;
                        Ok(true)
                    }
                }
            });
        if outcome.context("failed to store a user id revocation")? {
            Ok(Ok(()))
        } else {
            Ok(Err(RevocationError::Limit))
        }
    }

    /// Удалить отзывы `user_id`, для которых `stale(root_seq, issued_before)`;
    /// вернуть, сколько осталось.
    fn purge_revocations(
        &self,
        user_id: &UserIdV10,
        stale: impl Fn(u32, u64) -> bool,
    ) -> Result<usize> {
        let mut remaining = 0;
        for item in self.revocations.scan_prefix(user_id) {
            let (key, value) = item.context("failed to scan user id revocations")?;
            match decode_revocation(&key, &value) {
                Some((_, root_seq, issued_before)) if !stale(root_seq, issued_before) => {
                    remaining += 1;
                }
                _ => {
                    // Удаляется только то самое значение: параллельная запись
                    // могла его поднять.
                    let _ = self
                        .revocations
                        .compare_and_swap(&key, Some(value), None::<&[u8]>)
                        .context("failed to remove a stale user id revocation")?;
                }
            }
        }
        Ok(remaining)
    }
}

#[derive(Debug)]
enum AdmitAbort {
    Bound,
}

fn revocation_key(user_id: &UserIdV10, device_id: u32) -> [u8; REVOCATION_KEY_LEN] {
    let mut key = [0u8; REVOCATION_KEY_LEN];
    key[..USER_ID_LEN].copy_from_slice(user_id);
    key[USER_ID_LEN..].copy_from_slice(&device_id.to_be_bytes());
    key
}

/// `(device_id, root_seq, issued_before)` записи; `None` — запись не того
/// формата.
fn decode_revocation(key: &[u8], value: &[u8]) -> Option<(u32, u32, u64)> {
    if key.len() != REVOCATION_KEY_LEN || value.len() != 12 {
        return None;
    }
    let device_id = u32::from_be_bytes(key[USER_ID_LEN..].try_into().ok()?);
    let root_seq = u32::from_be_bytes(value[..4].try_into().ok()?);
    let issued_before = u64::from_be_bytes(value[4..].try_into().ok()?);
    Some((device_id, root_seq, issued_before))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::test_support::TestChain;

    const NOW: u64 = 1_800_000_000;
    const TTL: u64 = 14 * 24 * 3600;

    fn store() -> UserIdentityStore {
        let db = sled::Config::new().temporary(true).open().unwrap();
        UserIdentityStore::open(&db).unwrap()
    }

    fn key_of(chain: &TestChain) -> UserId {
        chain.account().verifying_key().to_bytes()
    }

    fn rev(chain: &TestChain, device_id: u32, issued_before: u64) -> Revocation {
        Revocation::verify(&chain.revocation(device_id, issued_before), &chain.state()).unwrap()
    }

    #[test]
    fn first_login_caches_the_state_and_binds_the_key() {
        let store = store();
        let chain = TestChain::new(1);
        let key = key_of(&chain);
        assert_eq!(store.bound_root_seq(&key).unwrap(), None);
        let admission = store
            .admit_proof(&key, &chain.user_id(), &chain.proof())
            .unwrap();
        assert!(!admission.advanced);
        let state = admission.state;
        assert_eq!(state, chain.state());
        assert_eq!(store.key_state(&chain.user_id()).unwrap(), Some(state));
        assert_eq!(store.bound_user_id(&key).unwrap(), Some(chain.user_id()));
        assert_eq!(store.bound_root_seq(&key).unwrap(), Some(0));
        // Повтор — то же состояние, без записи.
        store
            .admit_proof(&key, &chain.user_id(), &chain.proof())
            .unwrap();
    }

    #[test]
    fn foreign_user_id_and_foreign_key_are_refused() {
        let store = store();
        let alice = TestChain::new(1);
        let bob = TestChain::new(2);
        // Доказательство Боба под ключом Алисы: корень genesis — не её ключ.
        let err = store
            .admit_proof(&key_of(&alice), &bob.user_id(), &bob.proof())
            .unwrap_err();
        assert!(
            matches!(err, AdmitError::Identity(IdentityError::WrongUser)),
            "{err}"
        );
        // Чужой user_id для своего доказательства.
        let err = store
            .admit_proof(&key_of(&alice), &bob.user_id(), &alice.proof())
            .unwrap_err();
        assert!(
            matches!(err, AdmitError::Identity(IdentityError::UserIdMismatch)),
            "{err}"
        );
        assert_eq!(store.bound_user_id(&key_of(&alice)).unwrap(), None);
    }

    #[test]
    fn key_bound_to_one_user_id_cannot_take_another() {
        let store = store();
        let chain = TestChain::new(1);
        let key = key_of(&chain);
        store
            .admit_proof(&key, &chain.user_id(), &chain.proof())
            .unwrap();
        // Тот же ключ аккаунта, другой коммитмент следующего ключа — другой ID.
        let mut record = chain.record();
        record.next_commit = [5; 32];
        let other = IdentityProof {
            root_record: record.to_bytes(),
            rotations: Vec::new(),
        };
        let err = store
            .admit_proof(&key, &record.user_id(), &other)
            .unwrap_err();
        assert!(matches!(err, AdmitError::BoundToAnotherUser));
        assert!(err.is_chain_conflict());
        assert_eq!(store.key_state(&record.user_id()).unwrap(), None);
    }

    #[test]
    fn rotation_is_kept_and_rollback_or_fork_is_refused() {
        let store = store();
        let mut chain = TestChain::new(3);
        let key = key_of(&chain);
        let genesis_proof = chain.proof();
        store
            .admit_proof(&key, &chain.user_id(), &genesis_proof)
            .unwrap();
        let genesis = chain.state();
        store
            .store_revocation(&rev(&chain, 7, NOW), NOW, TTL)
            .unwrap()
            .unwrap();
        chain.rotate();
        let admission = store
            .admit_proof(&key, &chain.user_id(), &chain.proof())
            .unwrap();
        assert!(admission.advanced);
        let rotated = admission.state;
        assert_eq!(rotated.seq, 1);
        // Повтор того же доказательства корень уже не двигает.
        assert!(
            !store
                .admit_proof(&key, &chain.user_id(), &chain.proof())
                .unwrap()
                .advanced
        );
        assert_eq!(store.bound_root_seq(&key).unwrap(), Some(1));
        // Отзыв genesis-корня удалён ротацией.
        assert!(store.revocations(&chain.user_id(), 0).unwrap().is_empty());
        // Откат к genesis.
        let err = store
            .admit_proof(&key, &chain.user_id(), &genesis_proof)
            .unwrap_err();
        assert!(matches!(
            err,
            AdmitError::Identity(IdentityError::RotationOutOfOrder)
        ));
        assert!(err.is_chain_conflict());
        // Развилка на первом звене.
        let fork = IdentityProof {
            root_record: chain.record().to_bytes(),
            rotations: vec![chain.sign_rotation(&genesis, chain.root(), [1; 32])],
        };
        let err = store
            .admit_proof(&key, &chain.user_id(), &fork)
            .unwrap_err();
        assert!(matches!(
            err,
            AdmitError::Identity(IdentityError::RotationOutOfOrder)
        ));
        // Кеш не тронут.
        assert_eq!(store.key_state(&chain.user_id()).unwrap(), Some(rotated));
    }

    #[test]
    fn state_survives_reopening_the_database() {
        let dir = std::env::temp_dir().join(format!(
            "trust_message_user_identity_{}_{}",
            std::process::id(),
            NOW
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut chain = TestChain::new(4);
        chain.rotate();
        let key = key_of(&chain);
        {
            let db = sled::open(&dir).unwrap();
            let store = UserIdentityStore::open(&db).unwrap();
            store
                .admit_proof(&key, &chain.user_id(), &chain.proof())
                .unwrap();
            store
                .store_revocation(&rev(&chain, 9, NOW), NOW, TTL)
                .unwrap()
                .unwrap();
            db.flush().unwrap();
        }
        let db = sled::open(&dir).unwrap();
        let store = UserIdentityStore::open(&db).unwrap();
        assert_eq!(
            store.key_state(&chain.user_id()).unwrap(),
            Some(chain.state())
        );
        assert_eq!(store.bound_root_seq(&key).unwrap(), Some(1));
        assert!(store.is_revoked(&chain.user_id(), 1, 9, NOW - 1).unwrap());
        drop(store);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn revocations_keep_the_maximum_per_device_and_cover_all() {
        let store = store();
        let chain = TestChain::new(5);
        let id = chain.user_id();
        store
            .store_revocation(&rev(&chain, 7, NOW), NOW, TTL)
            .unwrap()
            .unwrap();
        store
            .store_revocation(&rev(&chain, 7, NOW - 10), NOW, TTL)
            .unwrap()
            .unwrap();
        assert!(store.is_revoked(&id, 0, 7, NOW - 1).unwrap());
        assert!(!store.is_revoked(&id, 0, 7, NOW).unwrap());
        assert!(!store.is_revoked(&id, 0, 8, NOW - 1).unwrap());
        assert!(!store.is_revoked(&id, 1, 7, NOW - 1).unwrap());
        store
            .store_revocation(&rev(&chain, REVOKE_ALL_DEVICES, NOW + 5), NOW, TTL)
            .unwrap()
            .unwrap();
        assert!(store.is_revoked(&id, 0, 8, NOW).unwrap());
        let listed = store.revocations(&id, 0).unwrap();
        assert_eq!(listed.len(), 2);
        assert!(
            listed
                .iter()
                .any(|r| r.device_id == 7 && r.issued_before == NOW)
        );
        assert_eq!(
            store
                .store_revocation(&rev(&chain, 3, 0), NOW, TTL)
                .unwrap(),
            Err(RevocationError::Invalid)
        );
        // Устаревший отзыв уходит при следующей записи.
        let later = NOW + revocation_horizon(TTL) + NOW;
        store
            .store_revocation(&rev(&chain, 1, later), later, TTL)
            .unwrap()
            .unwrap();
        assert_eq!(store.revocations(&id, 0).unwrap().len(), 1);
    }

    #[test]
    fn revocations_are_capped_per_user() {
        let store = store();
        let chain = TestChain::new(6);
        let state = chain.state();
        // Подпись Ed25519 дешёвая: потолок набирается настоящими отзывами.
        for device in 0..MAX_DEVICE_CERT_REVOCATIONS_PER_USER as u32 {
            let rev = Revocation::verify(&chain.revocation(device, NOW), &state).unwrap();
            store.store_revocation(&rev, NOW, TTL).unwrap().unwrap();
        }
        let extra = Revocation::verify(&chain.revocation(100_000, NOW), &state).unwrap();
        assert_eq!(
            store.store_revocation(&extra, NOW, TTL).unwrap(),
            Err(RevocationError::Limit)
        );
        // Поднять отзыв уже известного устройства можно и на потолке.
        let raise = Revocation::verify(&chain.revocation(3, NOW + 1), &state).unwrap();
        store.store_revocation(&raise, NOW, TTL).unwrap().unwrap();
    }
}
