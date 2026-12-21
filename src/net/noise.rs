//! Noise-транспорт ноды: Noise_IK (и Noise_XX для первого контакта) поверх
//! TCP.
//!
//! # Аутентификация клиента
//!
//! Identity клиента доказывается самим транспортом: статический ключ Noise
//! связан с адресом сессии либо детерминированно, либо подписью. Внешнего
//! issuer'а токенов нет — в permissionless-сети он был бы единой точкой
//! доверия и отказа.
//!
//! # Ключевой материал
//!
//! Адрес сессии (`user_id`: ключи sled, реестр сессий, subject'ы
//! JetStream, push-токены) — непрозрачные 32 байта:
//!
//! - у клиента 10.0 — идентификатор пользователя (хэш записи корня,
//!   `docs/user-id.md`), он переживает ротацию корня;
//! - у клиента без идентичности 10.0 — его Ed25519-ключ аккаунта, как раньше.
//!
//! Noise работает на X25519, поэтому статик входа ключом аккаунта выводится
//! birational-отображением Ed25519 → Montgomery — та же операция, что
//! `crypto_sign_ed25519_pk_to_curve25519` в libsodium. Клиент кладёт свой
//! Ed25519 pk в payload хендшейка, нода сверяет его конверсию с
//! аутентифицированным `remote_static`: подменить чужой ключ нельзя, не
//! владея его секретом. Делегированный вход берёт статик из сертификата
//! устройства, подписанного ключом аккаунта (v1) или корнем ID (v2).
//!
//! # Формат на проводе
//!
//! ```text
//! MAGIC(4) || protoVersion(u16 LE) || pattern(u8) || [u16 LE len || noise message]...
//! ```
//!
//! Магию нельзя принять за правдоподобный length-prefix (её little-endian
//! прочтение много больше любого `MAX_FRAME_LEN`), поэтому peer с
//! length-prefixed кадрированием без Noise отвергается по первым байтам, без
//! эвристик. `protoVersion` и `pattern` идут открытым текстом, но входят в
//! **prologue** хендшейка: MITM, подменивший любой из них, получает
//! расхождение transcript'а, и хендшейк не сходится — это и есть
//! anti-downgrade.
//!
//! Noise-сообщение ограничено 65535 байтами, а логический кадр протокола —
//! `max_frame_len` (по умолчанию 8 MiB), поэтому поверх шифрованного потока
//! живёт собственное кадрирование: `u32 LE` длина логического кадра, затем
//! его байты, нарезанные на чанки по `NOISE_MAX_PAYLOAD_LEN`.

use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use bytes::{Bytes, BytesMut};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use futures_util::{SinkExt, StreamExt};
use prost::Message;
use snow::{Builder, HandshakeState, TransportState};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use tracing::{debug, info, warn};
use zeroize::Zeroize;

use crate::identity::device_cert::CLOCK_SKEW_SECS;
use crate::identity::{DeviceCertV2, IdentityError, IdentityProof, RootKey, USER_ID_LEN};
use crate::net::device_cert::{self, SessionScope};
use crate::net::framing::PROTO_VERSION;
use crate::net::rate_limit::unix_now_secs;
use crate::observability;
use crate::state::registry::{DeviceId, UserId};
use crate::state::user_identity::{AdmitError, PendingProof, UserIdentityStore};
use crate::wire::NoiseClientHello;

/// Магия в начале соединения; входит в prologue хендшейка. В little-endian
/// это 0x314E4D54 ≈ 827 MB — заведомо больше любого `MAX_FRAME_LEN`, поэтому
/// её нельзя спутать с length-prefix кадра, а нода без Noise такой «кадр»
/// отвергает.
pub const NOISE_MAGIC: [u8; 4] = *b"TMN1";

/// Паттерн для клиента, который уже знает статик ноды.
pub const NOISE_PARAMS_IK: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";

/// Паттерн для первого контакта: клиент узнаёт статик ноды в ходе
/// хендшейка и решает, доверять ли ему (TOFU).
pub const NOISE_PARAMS_XX: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";

/// Какой паттерн Noise использует соединение.
///
/// Байт паттерна едет открытым текстом, но входит в **prologue**
/// хендшейка — поэтому MITM не может подменить IK на XX и заставить
/// клиента с пином принять чужой ключ: у сторон разойдутся transcript'ы, и
/// хендшейк не сойдётся.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoisePattern {
    /// Клиент знает статик ноды заранее. Нода не раскрывает свой ключ тому,
    /// кто его и так не знает.
    Ik,
    /// Первый контакт: клиент узнаёт статик ноды в msg2 и решает, доверять
    /// ли ему, до того как раскроет собственную identity в msg3.
    Xx,
}

impl NoisePattern {
    fn from_wire(byte: u8) -> Result<Self> {
        match byte {
            1 => Ok(Self::Ik),
            2 => Ok(Self::Xx),
            other => bail!("unknown noise pattern {other}"),
        }
    }

    fn to_wire(self) -> u8 {
        match self {
            Self::Ik => 1,
            Self::Xx => 2,
        }
    }

    fn params(self) -> &'static str {
        match self {
            Self::Ik => NOISE_PARAMS_IK,
            Self::Xx => NOISE_PARAMS_XX,
        }
    }

    pub fn as_metric_label(self) -> &'static str {
        match self {
            Self::Ik => "ik",
            Self::Xx => "xx",
        }
    }
}

/// Условия, на которых нода принимает хендшейк.
#[derive(Clone, Copy, Debug)]
pub struct HandshakePolicy {
    /// Потолок времени на весь хендшейк.
    pub timeout: Duration,
    /// Потолок логического кадра установленной сессии.
    pub max_frame_len: usize,
    /// Принимать ли XX — путь первого контакта. Выключение оставляет только
    /// клиентов с пином: активный MITM на первом контакте перестаёт быть
    /// возможен ценой того, что новый клиент не может подключиться, не
    /// получив ключ вне полосы.
    pub allow_tofu: bool,
    /// Потолок срока жизни сертификата устройства в секундах. Ноль —
    /// делегированный вход выключен, хендшейк с сертификатом отвергается.
    pub device_cert_max_ttl_secs: u64,
}

/// Потолок одного Noise-сообщения, зафиксированный спецификацией.
const NOISE_MAX_MESSAGE_LEN: usize = 65535;
/// Длина AEAD-тега ChaChaPoly.
const NOISE_TAG_LEN: usize = 16;
/// Сколько открытого текста влезает в одно Noise-сообщение.
const NOISE_MAX_PAYLOAD_LEN: usize = NOISE_MAX_MESSAGE_LEN - NOISE_TAG_LEN;
/// Заголовок логического кадра внутри шифрованного потока (u32 LE длина).
const LOGICAL_HEADER_LEN: usize = 4;
/// Имя файла с identity-ключом ноды внутри каталога хранилища.
pub const NODE_KEY_FILE: &str = "node_identity_key";

/// Человекочитаемый отпечаток статика ноды.
///
/// Сравнивать нужно строку целиком: отпечаток — это сам ключ, а не его
/// хеш, поэтому совпадение начала ничего не доказывает. Группировка
/// существует ради глаз, разделители при сравнении игнорируются.
pub fn fingerprint(node_static: &[u8; 32]) -> String {
    hex::encode_upper(node_static)
        .as_bytes()
        .chunks(4)
        .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
        .collect::<Vec<_>>()
        .join("-")
}

/// Домен подписи снапшота конфигурации. Префикс отделяет эти подписи от
/// любых других, которые ключ ноды когда-либо сделает: без него подпись,
/// снятая в одном контексте, могла бы быть предъявлена в другом.
pub const SERVER_CONFIG_SIGNING_DOMAIN: &[u8] = b"trustmessage/server-config/v1";

/// Домен подписи запросов к внешнему push-шлюзу. Отделён от
/// конфигурационного: подпись запроса к шлюзу не должна предъявляться как
/// подпись конфигурации, и наоборот.
pub const PUSH_GATEWAY_SIGNING_DOMAIN: &[u8] = b"trustmessage/push-gateway/v1";

/// Умеет ли нода заявленную клиентом версию протокола.
///
/// Версия определяет кодек кадров: приняв соединение с чужой версией, нода
/// получила бы успешный хендшейк и мусор в кадрах вместо внятного отказа.
/// Поддерживается ровно одна версия.
fn supports_proto_version(version: u16) -> bool {
    version == PROTO_VERSION
}

/// Откуда взялся ключ ноды на этом старте. Различать источники важно
/// эксплуатационно: `Generated` на живой ноде означает, что прежний ключ
/// потерян вместе с томом, и все клиенты отрезаны до перепиннинга.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeKeySource {
    /// Пин из `NODE_IDENTITY_KEY`.
    Configured,
    /// Прочитан из `storage_path/node_identity_key`.
    File,
    /// Сгенерирован на этом старте (файла не было).
    Generated,
}

impl NodeKeySource {
    pub fn as_metric_label(self) -> &'static str {
        match self {
            Self::Configured => "configured",
            Self::File => "file",
            Self::Generated => "generated",
        }
    }
}

/// Ключ ноды. Хранится один секрет — **Ed25519 seed**, из которого
/// выводится всё остальное:
///
/// * X25519-статик для Noise — birational-отображением, ровно тем же,
///   каким клиент выводит свой статик из `user_id`;
/// * Ed25519-подписи (снапшот конфигурации, запросы к push-шлюзу) — напрямую.
///
/// Один ключ вместо двух: клиент, пиннящий X25519-статик, получает
/// проверяемую связь «подписал тот, с кем я говорю» — конверсия
/// identity-ключа обязана дать пин. С отдельным подписывающим ключом
/// пиннить пришлось бы два ключа.
///
/// Публичная часть X25519 — то, что клиент обязан знать заранее, чтобы
/// вообще начать IK-хендшейк: pre-auth plaintext-канала для bootstrap'а
/// нет, ключ раздаётся оператором вне полосы (конфиг приложения, QR,
/// ручной пин).
#[derive(Clone)]
pub struct NodeIdentity {
    signing: SigningKey,
    identity_public: [u8; 32],
    secret: [u8; 32],
    public: [u8; 32],
    source: NodeKeySource,
}

impl NodeIdentity {
    /// Загрузить ключ из `storage_path/node_identity_key`, а при
    /// отсутствии — сгенерировать и записать (0600). `configured`
    /// перекрывает файл: это путь для операторов, которые держат ключ в
    /// секрет-менеджере и хотят пин, переживающий пересоздание тома.
    pub fn load_or_generate(storage_path: &str, configured: Option<&str>) -> Result<Self> {
        if let Some(raw) = configured {
            let seed = parse_hex_secret(raw).context("NODE_IDENTITY_KEY is not valid hex")?;
            let identity = Self::from_seed(seed, NodeKeySource::Configured);
            observability::observe_node_key(identity.source.as_metric_label());
            info!(
                node_key = %identity.public_hex(),
                node_identity_key = %identity.identity_public_hex(),
                "node key pinned from NODE_IDENTITY_KEY"
            );
            return Ok(identity);
        }

        let path = node_key_path(storage_path);
        if path.exists() {
            warn_on_loose_permissions(&path);
            let raw = std::fs::read_to_string(&path)
                .with_context(|| format!("failed to read node key at {}", path.display()))?;
            let seed = parse_hex_secret(raw.trim())
                .with_context(|| format!("node key at {} is malformed", path.display()))?;
            let identity = Self::from_seed(seed, NodeKeySource::File);
            observability::observe_node_key(identity.source.as_metric_label());
            return Ok(identity);
        }

        let seed = random_seed()?;

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("failed to create node key directory {}", parent.display())
            })?;
        }
        write_new_secret_file(&path, hex::encode(seed).as_bytes())?;

        let identity = Self::from_seed(seed, NodeKeySource::Generated);
        observability::observe_node_key(identity.source.as_metric_label());
        // WARN, а не INFO: на первом старте это норма, но на живой ноде —
        // авария: прежний ключ потерян вместе с томом, и каждый клиент
        // отрезан до перепиннинга.
        warn!(
            path = %path.display(),
            node_key = %identity.public_hex(),
            node_identity_key = %identity.identity_public_hex(),
            "generated a NEW node key; clients pinned to the previous key \
             can no longer connect — expected only on a fresh node"
        );
        Ok(identity)
    }

    /// Собрать identity из hex-записи секрета — формы, в которой он лежит в
    /// файле и в `NODE_IDENTITY_KEY`. В отличие от `load_or_generate`, ничего
    /// не создаёт и не пишет: этим путём внешняя проверка (`tmnode`) сверяет
    /// пин, не рискуя подменить ключ ноды.
    pub fn from_secret_hex(raw: &str, source: NodeKeySource) -> Result<Self> {
        let mut seed = parse_hex_secret(raw)?;
        let identity = Self::from_seed(seed, source);
        seed.zeroize();
        Ok(identity)
    }

    /// Собрать identity из Ed25519 seed. X25519-статик выводится тем же
    /// birational-отображением, которым нода проверяет статик клиента, —
    /// поэтому связь между подписывающим ключом и пином клиента
    /// арифметическая, а не «мы обещаем, что это один и тот же оператор».
    pub fn from_seed(seed: [u8; 32], source: NodeKeySource) -> Self {
        let signing = SigningKey::from_bytes(&seed);
        let identity_public = signing.verifying_key().to_bytes();
        let secret = signing.to_scalar_bytes();
        let public = signing.verifying_key().to_montgomery().to_bytes();
        Self {
            signing,
            identity_public,
            secret,
            public,
            source,
        }
    }

    /// Ed25519 public key — им проверяется подпись снапшота конфигурации.
    pub fn identity_public(&self) -> [u8; 32] {
        self.identity_public
    }

    pub fn identity_public_hex(&self) -> String {
        hex::encode(self.identity_public)
    }

    /// Подписать снапшот конфигурации. Домен подписи прибивается здесь, а
    /// не у вызывающего: ключ ноды не должен уметь подписать что-то, что
    /// потом предъявят как конфиг.
    pub fn sign_server_config(&self, config_bytes: &[u8]) -> [u8; 64] {
        let mut message =
            Vec::with_capacity(SERVER_CONFIG_SIGNING_DOMAIN.len() + config_bytes.len());
        message.extend_from_slice(SERVER_CONFIG_SIGNING_DOMAIN);
        message.extend_from_slice(config_bytes);
        self.signing.sign(&message).to_bytes()
    }

    /// Подписать запрос к push-шлюзу. Домен, как и у конфигурации,
    /// прибивается здесь: наружу `SigningKey` не выдаётся, поэтому вызывающий
    /// физически не может подписать этим ключом произвольные байты.
    ///
    /// Что доказывает эта подпись — см. `schemas/trustmessage/push/v1`:
    /// не право будить устройство (его даёт знание токена), а лишь
    /// самосогласованность запроса и стабильный ключ для rate-limit'а.
    pub fn sign_push_gateway(&self, payload: &[u8]) -> [u8; 64] {
        let mut message = Vec::with_capacity(PUSH_GATEWAY_SIGNING_DOMAIN.len() + payload.len());
        message.extend_from_slice(PUSH_GATEWAY_SIGNING_DOMAIN);
        message.extend_from_slice(payload);
        self.signing.sign(&message).to_bytes()
    }

    /// Откуда ключ взялся на этом старте — для логов и метрики.
    pub fn source(&self) -> NodeKeySource {
        self.source
    }

    pub fn public(&self) -> [u8; 32] {
        self.public
    }

    pub fn public_hex(&self) -> String {
        hex::encode(self.public)
    }

    fn secret(&self) -> &[u8; 32] {
        &self.secret
    }
}

/// Роль сессии (`NoiseClientHello.role`, server-contract.md §6.11).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SessionRole {
    /// Сообщения: доставка, отправка, очереди, push-токены.
    #[default]
    Messages,
    /// Передача файлов: только кадры хранилища, `Ping`, `GetServerConfig`.
    /// Для доставки не регистрируется.
    Blob,
}

impl SessionRole {
    /// Незнакомая роль — отказ хендшейка: обслужить её нода не может, а
    /// молча принять за сессию сообщений значило бы отдать мегабайтному
    /// потоку канал, по которому идут сообщения.
    pub fn from_wire(raw: i32) -> Result<Self> {
        match crate::wire::SessionRole::try_from(raw) {
            Ok(crate::wire::SessionRole::Unspecified) => Ok(Self::Messages),
            Ok(crate::wire::SessionRole::Blob) => Ok(Self::Blob),
            Err(_) => bail!("unknown session role {raw}"),
        }
    }

    pub fn to_wire(self) -> i32 {
        (match self {
            Self::Messages => crate::wire::SessionRole::Unspecified,
            Self::Blob => crate::wire::SessionRole::Blob,
        }) as i32
    }

    pub fn as_metric_label(self) -> &'static str {
        match self {
            Self::Messages => "messages",
            Self::Blob => "blob",
        }
    }
}

/// Что нода узнала о клиенте из хендшейка. `user_id` уже сверен с
/// аутентифицированным статиком — это не заявка, а доказанная identity.
#[derive(Clone, Copy, Debug)]
pub struct NoiseSessionIdentity {
    /// Адрес сессии: `user_id` 10.0, если клиент предъявил идентичность,
    /// иначе ключ аккаунта (`identity_key`).
    pub user_id: UserId,
    /// `identity_key` hello: ключ аккаунта, а после ротации корня — ключ
    /// подписи устройства из сертификата v2. Адресом не служит у клиента
    /// 10.0; нужен логам.
    pub identity_key: [u8; 32],
    pub device_id: Option<DeviceId>,
    pub protocol_version: u16,
    /// Каким паттерном пришёл клиент. Различие видно в логах и метриках:
    /// доля XX — это доля подключений, доверие в которых установлено на
    /// первом контакте, а не проверено пином.
    pub pattern: NoisePattern,
    /// Права сессии. `FULL` — вход ключом аккаунта; иначе — биты
    /// сертификата устройства.
    pub scope: SessionScope,
    /// Когда истекает сертификат, которым открыта сессия (unix-секунды).
    /// Сессия не должна пережить своё основание, даже если отзыва так и не
    /// попросили.
    pub cert_not_after: Option<u64>,
    /// Когда выписан сертификат сессии (unix-секунды). По нему
    /// `handle_conn` сверяет сессию с отзывами (`RevokeDeviceCerts`).
    pub cert_not_before: Option<u64>,
    /// Роль сессии из hello.
    pub role: SessionRole,
    /// Идентификатор пользователя 10.0, если клиент его предъявил и цепочка
    /// проверена; тогда он же и адрес `user_id` выше.
    pub user_identity: Option<AdmittedUserIdentity>,
}

/// Проверенная идентичность 10.0 сессии.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmittedUserIdentity {
    /// `user_id` 10.0.
    pub user_id: [u8; USER_ID_LEN],
    /// Номер текущего корня на момент входа.
    pub root_seq: u32,
    /// Вход по сертификату устройства v2: его `device_id` (u32 формата v2).
    /// По нему, `root_seq` и `cert_not_before` сессия сверяется с
    /// подписанными отзывами.
    pub cert_v2_device_id: Option<u32>,
    /// Этот вход продвинул корень ID дальше известного ноде (ротация):
    /// живые сессии этого ID открыты прежним корнем.
    pub root_advanced: bool,
    /// Корень genesis цепочки (Ed25519-ключ аккаунта, из которого выведен
    /// ID). При ротации закрываются и сессии без ID 10.0 этого ключа, если
    /// он связан с ID.
    pub genesis_key: [u8; 32],
}

/// Кадровый транспорт поверх установленной Noise-сессии: «прочитать кадр /
/// отправить кадр». Внутри — шифрование и сборка логических кадров из
/// Noise-сообщений (до 64 KiB каждое).
pub struct NoiseFramed<S> {
    inner: Framed<S, LengthDelimitedCodec>,
    transport: TransportState,
    /// Расшифрованный, но ещё не разобранный на кадры поток.
    assembler: FrameAssembler,
    /// Буфер под одно расшифрованное/зашифрованное Noise-сообщение.
    scratch: Vec<u8>,
}

/// Сборка логических кадров из расшифрованного потока.
///
/// Живёт отдельным типом, потому что это единственный самописный парсер в
/// транспорте — всё остальное делают snow и `LengthDelimitedCodec`. В
/// отрыве от крипты его можно гонять фаззером (`fuzz/fuzz_targets/
/// chunk_framing.rs`) и тестами, не поднимая сессию.
///
/// Инвариант: сколько бы мусора ни прислал пир, буфер ограничен одним
/// кадром (плюс одно Noise-сообщение) — заявленная длина больше
/// `max_frame_len` отвергается до накопления байт.
pub struct FrameAssembler {
    pending: BytesMut,
    budget: Option<ReadBudget>,
    max_frame_len: usize,
}

/// Состояние живёт между отменяемыми вызовами next_frame. Повторный
/// опрос select! и получение очередного фрагмента не продлевают срок.
struct ReadBudget {
    pool: std::sync::Arc<tokio::sync::Semaphore>,
    reserved: Option<tokio::sync::OwnedSemaphorePermit>,
    deadline: tokio::time::Instant,
}

impl ReadBudget {
    const IDLE: Duration = Duration::from_secs(300);
    const FRAME: Duration = Duration::from_secs(60);

    fn reserve(&mut self, len: usize, first: bool) -> io::Result<()> {
        let bytes = self
            .pool
            .clone()
            .try_acquire_many_owned(len as u32)
            .map_err(|_| io::Error::other("node receive budget full"))?;
        match &mut self.reserved {
            Some(held) => held.merge(bytes),
            None => self.reserved = Some(bytes),
        }
        if first && len != 0 {
            self.deadline = tokio::time::Instant::now() + Self::FRAME;
        }
        Ok(())
    }

    fn consumed(&mut self, size: usize, empty: bool) {
        if let Some(held) = &mut self.reserved {
            drop(held.split(size));
        }
        self.deadline = tokio::time::Instant::now() + if empty { Self::IDLE } else { Self::FRAME };
    }
}

impl FrameAssembler {
    pub fn new(max_frame_len: usize) -> Self {
        Self {
            pending: BytesMut::new(),
            budget: None,
            max_frame_len,
        }
    }

    /// Добавить расшифрованный чанк в поток.
    pub fn push(&mut self, chunk: &[u8]) {
        self.pending.extend_from_slice(chunk);
    }

    /// Сколько байт сейчас накоплено и ещё не отдано кадром.
    pub fn buffered(&self) -> usize {
        self.pending.len()
    }

    /// Потолок логического кадра этой сессии.
    pub fn max_frame_len(&self) -> usize {
        self.max_frame_len
    }

    /// Отдать следующий полный кадр, если он уже собрался.
    ///
    /// `Ok(None)` — данных пока мало; `Err` — заявленная длина больше
    /// потолка, и это конец соединения: договориться о меньшем размере
    /// внутри установленной сессии нечем.
    pub fn take_frame(&mut self) -> io::Result<Option<BytesMut>> {
        if self.pending.len() < LOGICAL_HEADER_LEN {
            return Ok(None);
        }

        let mut header = [0u8; LOGICAL_HEADER_LEN];
        header.copy_from_slice(&self.pending[..LOGICAL_HEADER_LEN]);
        let frame_len = u32::from_le_bytes(header) as usize;
        if frame_len > self.max_frame_len {
            return Err(io::Error::other(format!(
                "incoming frame of {frame_len} bytes exceeds max_frame_len {}",
                self.max_frame_len
            )));
        }

        if self.pending.len() < LOGICAL_HEADER_LEN + frame_len {
            return Ok(None);
        }

        let _ = self.pending.split_to(LOGICAL_HEADER_LEN);
        let frame = self.pending.split_to(frame_len);
        if let Some(budget) = &mut self.budget {
            budget.consumed(frame_len + LOGICAL_HEADER_LEN, self.pending.is_empty());
            // Малый остаток не должен удерживать большую аллокацию предыдущего кадра.
            if frame_len > NOISE_MAX_MESSAGE_LEN {
                self.pending = BytesMut::from(&self.pending[..]);
            }
        }
        Ok(Some(frame))
    }
}

impl<S> NoiseFramed<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Серверная сторона: прочитать пролог, отработать IK или XX и вернуть
    /// готовый транспорт вместе с доказанной identity клиента.
    ///
    /// Весь хендшейк укладывается в `handshake_timeout`: без него повисшее
    /// на первом байте соединение держало бы слот бесплатно.
    pub async fn accept(
        stream: S,
        node: &NodeIdentity,
        policy: HandshakePolicy,
    ) -> Result<(Self, NoiseSessionIdentity)> {
        Self::accept_with_user_identities(stream, node, policy, None).await
    }

    /// [`Self::accept`] с хранилищем идентификаторов пользователя 10.0:
    /// доказательство из hello сверяется с кешем состояния ключей (откат и
    /// развилка — отказ), а продолжение цепочки сохраняется
    /// (`docs/user-id.md`). Без хранилища (`None`) цепочка проверяется
    /// целиком, но без кеша и связок — так работают тесты транспорта.
    pub async fn accept_with_user_identities(
        mut stream: S,
        node: &NodeIdentity,
        policy: HandshakePolicy,
        identities: Option<&UserIdentityStore>,
    ) -> Result<(Self, NoiseSessionIdentity)> {
        timeout(
            policy.timeout,
            Self::accept_inner(&mut stream, node, policy, identities),
        )
        .await
        .map_err(|_| anyhow::anyhow!("noise handshake timed out"))?
        .map(|(transport, identity)| {
            (
                Self {
                    inner: framed_codec(stream),
                    transport,
                    assembler: FrameAssembler::new(policy.max_frame_len),
                    scratch: vec![0u8; NOISE_MAX_MESSAGE_LEN],
                },
                identity,
            )
        })
    }

    async fn accept_inner(
        stream: &mut S,
        node: &NodeIdentity,
        policy: HandshakePolicy,
        identities: Option<&UserIdentityStore>,
    ) -> Result<(TransportState, NoiseSessionIdentity)> {
        let mut magic = [0u8; 4];
        stream
            .read_exact(&mut magic)
            .await
            .context("failed to read noise magic")?;
        if magic != NOISE_MAGIC {
            bail!("unexpected transport magic {magic:?}: this node speaks noise only");
        }

        let mut version_bytes = [0u8; 2];
        stream
            .read_exact(&mut version_bytes)
            .await
            .context("failed to read client protocol version")?;
        let protocol_version = u16::from_le_bytes(version_bytes);

        // Отказ по версии — до крипты: хендшейк стоит нескольких
        // DH-операций, и платить их за соединение, кадры которого мы всё
        // равно не прочитаем, незачем.
        if !supports_proto_version(protocol_version) {
            bail!(
                "unsupported protocol version {protocol_version}; this node speaks {PROTO_VERSION}"
            );
        }

        let mut pattern_byte = [0u8; 1];
        stream
            .read_exact(&mut pattern_byte)
            .await
            .context("failed to read noise pattern")?;
        let pattern = NoisePattern::from_wire(pattern_byte[0])?;

        if matches!(pattern, NoisePattern::Xx) && !policy.allow_tofu {
            bail!("tofu handshake is disabled on this node");
        }

        // protoVersion и паттерн в prologue: подмена любого из них на
        // проводе ломает transcript, и хендшейк не сходится. Для паттерна
        // это важнее, чем для версии: без такой привязки MITM переключал бы
        // клиента с пином на TOFU-путь, где чужой ключ принимается.
        let prologue = build_prologue(protocol_version, pattern);
        let mut handshake = Builder::new(pattern.params().parse()?)
            .prologue(&prologue)
            .map_err(|err| anyhow::anyhow!("failed to set noise prologue: {err}"))?
            .local_private_key(node.secret())
            .map_err(|err| anyhow::anyhow!("failed to load node static key: {err}"))?
            .build_responder()
            .map_err(|err| anyhow::anyhow!("failed to build noise responder: {err}"))?;

        let mut payload = vec![0u8; NOISE_MAX_MESSAGE_LEN];
        let mut response = vec![0u8; NOISE_MAX_MESSAGE_LEN];

        // IK: клиент представляется в первом же сообщении. XX: первое
        // сообщение — только эфемерал, статик клиента приезжает третьим,
        // после того как он увидел статик ноды и решил ему доверять.
        let hello = match pattern {
            NoisePattern::Ik => {
                let message = read_handshake_message(stream).await?;
                let payload_len = handshake
                    .read_message(&message, &mut payload)
                    .map_err(|err| anyhow::anyhow!("noise handshake message 1 rejected: {err}"))?;
                let hello = decode_client_hello(&payload[..payload_len])?;

                let response_len = handshake.write_message(&[], &mut response).map_err(|err| {
                    anyhow::anyhow!("failed to build noise handshake response: {err}")
                })?;
                write_handshake_message(stream, &response[..response_len]).await?;
                hello
            }
            NoisePattern::Xx => {
                let message = read_handshake_message(stream).await?;
                handshake
                    .read_message(&message, &mut payload)
                    .map_err(|err| anyhow::anyhow!("noise handshake message 1 rejected: {err}"))?;

                let response_len = handshake.write_message(&[], &mut response).map_err(|err| {
                    anyhow::anyhow!("failed to build noise handshake response: {err}")
                })?;
                write_handshake_message(stream, &response[..response_len]).await?;

                let message = read_handshake_message(stream).await?;
                let payload_len = handshake
                    .read_message(&message, &mut payload)
                    .map_err(|err| anyhow::anyhow!("noise handshake message 3 rejected: {err}"))?;
                decode_client_hello(&payload[..payload_len])?
            }
        };

        let identity = verify_client_identity(
            &handshake,
            hello,
            protocol_version,
            pattern,
            unix_now_secs(),
            policy.device_cert_max_ttl_secs,
            identities,
        )?;
        let transport = handshake
            .into_transport_mode()
            .map_err(|err| anyhow::anyhow!("noise handshake did not complete: {err}"))?;

        debug!(
            user = %hex::encode(identity.user_id),
            device_id = ?identity.device_id,
            protocol_version,
            pattern = pattern.as_metric_label(),
            delegated = identity.scope.is_delegated(),
            "noise handshake completed"
        );

        Ok((transport, identity))
    }

    /// Клиентская сторона (IK, ключ аккаунта). Эталонный инициатор для
    /// тестов и `examples/`.
    pub async fn connect(
        stream: S,
        node_public: &[u8; 32],
        identity: &SigningKey,
        device_id: Option<DeviceId>,
        handshake_timeout: Duration,
        max_frame_len: usize,
    ) -> Result<Self> {
        Self::connect_with_role(
            stream,
            node_public,
            identity,
            device_id,
            SessionRole::Messages,
            handshake_timeout,
            max_frame_len,
        )
        .await
    }

    /// То же с явной ролью сессии (server-contract.md §6.11).
    pub async fn connect_with_role(
        mut stream: S,
        node_public: &[u8; 32],
        identity: &SigningKey,
        device_id: Option<DeviceId>,
        role: SessionRole,
        handshake_timeout: Duration,
        max_frame_len: usize,
    ) -> Result<Self> {
        let transport = timeout(
            handshake_timeout,
            Self::connect_inner(&mut stream, node_public, identity, device_id, role),
        )
        .await
        .map_err(|_| anyhow::anyhow!("noise handshake timed out"))??;

        Ok(Self {
            inner: framed_codec(stream),
            transport,
            assembler: FrameAssembler::new(max_frame_len),
            scratch: vec![0u8; NOISE_MAX_MESSAGE_LEN],
        })
    }

    /// Делегированный вход: статик — ключ устройства, право говорить от
    /// имени `identity_key` доказывает сертификат. Секрет ключа аккаунта
    /// здесь не нужен.
    ///
    /// Инициатор использует только IK: сертификат выписывается устройству,
    /// которое ноду уже знает, а первый контакт (XX) — дело
    /// разблокированного клиента. Респондер сертификат в XX не запрещает.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_delegated(
        stream: S,
        node_public: &[u8; 32],
        device_static_secret: &[u8; 32],
        identity_key: &[u8; 32],
        device_id: DeviceId,
        device_cert: crate::wire::DeviceCertificate,
        handshake_timeout: Duration,
        max_frame_len: usize,
    ) -> Result<Self> {
        Self::connect_delegated_with_role(
            stream,
            node_public,
            device_static_secret,
            identity_key,
            device_id,
            device_cert,
            SessionRole::Messages,
            handshake_timeout,
            max_frame_len,
        )
        .await
    }

    /// Делегированный вход с явной ролью сессии.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_delegated_with_role(
        mut stream: S,
        node_public: &[u8; 32],
        device_static_secret: &[u8; 32],
        identity_key: &[u8; 32],
        device_id: DeviceId,
        device_cert: crate::wire::DeviceCertificate,
        role: SessionRole,
        handshake_timeout: Duration,
        max_frame_len: usize,
    ) -> Result<Self> {
        let transport = timeout(
            handshake_timeout,
            Self::connect_ik(
                &mut stream,
                node_public,
                device_static_secret,
                identity_key,
                Some(device_id),
                Some(device_cert),
                role,
            ),
        )
        .await
        .map_err(|_| anyhow::anyhow!("noise handshake timed out"))??;

        Ok(Self {
            inner: framed_codec(stream),
            transport,
            assembler: FrameAssembler::new(max_frame_len),
            scratch: vec![0u8; NOISE_MAX_MESSAGE_LEN],
        })
    }

    /// Первый контакт с незнакомой нодой (TOFU).
    ///
    /// Ключ ноды приезжает в ходе хендшейка, и решение доверять ему
    /// принимает `accept_key`, а не эта функция: узнать ключ и принять его —
    /// разные решения.
    ///
    /// Колбэк вызывается после msg2 и до msg3. В XX клиент раскрывает свой
    /// статик именно в msg3, поэтому при отказе сторона, которой не
    /// доверяют, не получает и identity клиента.
    ///
    /// Возвращает статик ноды — его и нужно запинить, чтобы следующие
    /// подключения шли по IK.
    pub async fn connect_unpinned(
        mut stream: S,
        identity: &SigningKey,
        device_id: Option<DeviceId>,
        handshake_timeout: Duration,
        max_frame_len: usize,
        accept_key: impl FnOnce(&[u8; 32]) -> bool,
    ) -> Result<(Self, [u8; 32])> {
        let (transport, node_public) = timeout(
            handshake_timeout,
            Self::connect_tofu_inner(&mut stream, identity, device_id, accept_key),
        )
        .await
        .map_err(|_| anyhow::anyhow!("noise handshake timed out"))??;

        Ok((
            Self {
                inner: framed_codec(stream),
                transport,
                assembler: FrameAssembler::new(max_frame_len),
                scratch: vec![0u8; NOISE_MAX_MESSAGE_LEN],
            },
            node_public,
        ))
    }

    async fn connect_inner(
        stream: &mut S,
        node_public: &[u8; 32],
        identity: &SigningKey,
        device_id: Option<DeviceId>,
        role: SessionRole,
    ) -> Result<TransportState> {
        Self::connect_ik(
            stream,
            node_public,
            &identity.to_scalar_bytes(),
            &identity.verifying_key().to_bytes(),
            device_id,
            None,
            role,
        )
        .await
    }

    /// IK-хендшейк с явным статиком: либо выведенным из ключа аккаунта
    /// (`device_cert = None`), либо ключом устройства с сертификатом.
    async fn connect_ik(
        stream: &mut S,
        node_public: &[u8; 32],
        static_secret: &[u8; 32],
        identity_key: &[u8; 32],
        device_id: Option<DeviceId>,
        device_cert: Option<crate::wire::DeviceCertificate>,
        role: SessionRole,
    ) -> Result<TransportState> {
        let hello = encode_client_hello(identity_key, device_id, device_cert, role)?;
        Self::connect_ik_payload(stream, node_public, static_secret, &hello).await
    }

    /// IK-хендшейк с готовым hello (любыми полями, в том числе
    /// идентификатора пользователя 10.0). Эталонный инициатор для тестов:
    /// статик — `static_secret`, hello уходит как есть.
    pub async fn connect_with_hello(
        mut stream: S,
        node_public: &[u8; 32],
        static_secret: &[u8; 32],
        hello: &NoiseClientHello,
        handshake_timeout: Duration,
        max_frame_len: usize,
    ) -> Result<Self> {
        let payload = hello.encode_to_vec();
        let transport = timeout(
            handshake_timeout,
            Self::connect_ik_payload(&mut stream, node_public, static_secret, &payload),
        )
        .await
        .map_err(|_| anyhow::anyhow!("noise handshake timed out"))??;
        Ok(Self {
            inner: framed_codec(stream),
            transport,
            assembler: FrameAssembler::new(max_frame_len),
            scratch: vec![0u8; NOISE_MAX_MESSAGE_LEN],
        })
    }

    async fn connect_ik_payload(
        stream: &mut S,
        node_public: &[u8; 32],
        static_secret: &[u8; 32],
        hello: &[u8],
    ) -> Result<TransportState> {
        // Пин малого порядка — не ключ ноды: DH с такой точкой не зависит
        // от секрета, и хендшейк с клиентом прошёл бы кто угодно. snow
        // нулевой DH-выход не отвергает, поэтому отказ здесь — до первого
        // байта, пока клиент ещё ничего о себе не сказал.
        if is_small_order_x25519(node_public) {
            bail!("node static key has small order");
        }

        write_client_prologue(stream, NoisePattern::Ik).await?;

        let prologue = build_prologue(PROTO_VERSION, NoisePattern::Ik);
        let mut handshake = Builder::new(NOISE_PARAMS_IK.parse()?)
            .prologue(&prologue)
            .map_err(|err| anyhow::anyhow!("failed to set noise prologue: {err}"))?
            .local_private_key(static_secret)
            .map_err(|err| anyhow::anyhow!("failed to load client static key: {err}"))?
            .remote_public_key(node_public)
            .map_err(|err| anyhow::anyhow!("failed to load node public key: {err}"))?
            .build_initiator()
            .map_err(|err| anyhow::anyhow!("failed to build noise initiator: {err}"))?;

        let mut message = vec![0u8; NOISE_MAX_MESSAGE_LEN];
        let len = handshake
            .write_message(hello, &mut message)
            .map_err(|err| anyhow::anyhow!("failed to build noise handshake message 1: {err}"))?;
        write_handshake_message(stream, &message[..len]).await?;

        let response = read_handshake_message(stream).await?;
        let mut payload = vec![0u8; NOISE_MAX_MESSAGE_LEN];
        handshake
            .read_message(&response, &mut payload)
            .map_err(|err| anyhow::anyhow!("noise handshake response rejected: {err}"))?;

        handshake
            .into_transport_mode()
            .map_err(|err| anyhow::anyhow!("noise handshake did not complete: {err}"))
    }

    async fn connect_tofu_inner(
        stream: &mut S,
        identity: &SigningKey,
        device_id: Option<DeviceId>,
        accept_key: impl FnOnce(&[u8; 32]) -> bool,
    ) -> Result<(TransportState, [u8; 32])> {
        write_client_prologue(stream, NoisePattern::Xx).await?;

        let prologue = build_prologue(PROTO_VERSION, NoisePattern::Xx);
        let mut handshake = Builder::new(NOISE_PARAMS_XX.parse()?)
            .prologue(&prologue)
            .map_err(|err| anyhow::anyhow!("failed to set noise prologue: {err}"))?
            .local_private_key(&identity.to_scalar_bytes())
            .map_err(|err| anyhow::anyhow!("failed to load client static key: {err}"))?
            .build_initiator()
            .map_err(|err| anyhow::anyhow!("failed to build noise initiator: {err}"))?;

        let mut message = vec![0u8; NOISE_MAX_MESSAGE_LEN];
        let mut payload = vec![0u8; NOISE_MAX_MESSAGE_LEN];

        let len = handshake
            .write_message(&[], &mut message)
            .map_err(|err| anyhow::anyhow!("failed to build noise handshake message 1: {err}"))?;
        write_handshake_message(stream, &message[..len]).await?;

        let response = read_handshake_message(stream).await?;
        handshake
            .read_message(&response, &mut payload)
            .map_err(|err| anyhow::anyhow!("noise handshake response rejected: {err}"))?;

        let node_public = handshake
            .get_remote_static()
            .ok_or_else(|| anyhow::anyhow!("noise handshake produced no node static key"))?;
        let node_public = to_fixed_32(node_public, "node static key")?;

        // Статик малого порядка до решения о доверии не доходит: такой
        // «ключ» ничего не аутентифицирует, а запиненный, он пускал бы к
        // клиенту любого при каждом следующем подключении. Отказ — до msg3,
        // identity клиента не раскрыта.
        if is_small_order_x25519(&node_public) {
            bail!("node static key has small order");
        }

        // Точка решения. Дальше клиент раскроет свой статик, поэтому отказ
        // здесь оставляет собеседника без identity клиента.
        if !accept_key(&node_public) {
            bail!("node key {} was not accepted", fingerprint(&node_public));
        }

        let hello = encode_client_hello(
            &identity.verifying_key().to_bytes(),
            device_id,
            None,
            SessionRole::Messages,
        )?;
        let len = handshake
            .write_message(&hello, &mut message)
            .map_err(|err| anyhow::anyhow!("failed to build noise handshake message 3: {err}"))?;
        write_handshake_message(stream, &message[..len]).await?;

        let transport = handshake
            .into_transport_mode()
            .map_err(|err| anyhow::anyhow!("noise handshake did not complete: {err}"))?;
        Ok((transport, node_public))
    }

    /// Потолок логического кадра этой сессии — и на приём, и на отправку.
    pub fn max_frame_len(&self) -> usize {
        self.assembler.max_frame_len()
    }

    pub(crate) fn limit_reads(&mut self, pool: std::sync::Arc<tokio::sync::Semaphore>) {
        self.assembler.budget = Some(ReadBudget {
            pool,
            reserved: None,
            deadline: tokio::time::Instant::now() + ReadBudget::IDLE,
        });
    }

    /// Прочитать следующий логический кадр.
    ///
    /// Cancel-safe: единственная точка ожидания — чтение очередного
    /// Noise-сообщения из `Framed` (сам по себе cancel-safe), а расшифровка
    /// и накопление происходят синхронно и оседают в `self`. Это условие
    /// обязательное: метод вызывается из ветки `select!`.
    pub async fn next_frame(&mut self) -> io::Result<Option<BytesMut>> {
        loop {
            if let Some(frame) = self.assembler.take_frame()? {
                return Ok(Some(frame));
            }

            let next = match &self.assembler.budget {
                None => self.inner.next().await,
                Some(budget) => {
                    if budget.deadline <= tokio::time::Instant::now() {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    tokio::time::timeout_at(budget.deadline, self.inner.next())
                        .await
                        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
                }
            };
            let Some(message) = next.transpose()? else {
                return Ok(None);
            };

            let len = self
                .transport
                .read_message(&message, &mut self.scratch)
                .map_err(|err| io::Error::other(format!("noise decrypt failed: {err}")))?;
            if let Some(budget) = &mut self.assembler.budget {
                budget.reserve(len, self.assembler.pending.is_empty())?;
            }
            self.assembler.push(&self.scratch[..len]);
        }
    }

    /// Отправить логический кадр: длина + тело, нарезанные на Noise-чанки.
    ///
    /// Отмена посередине рвёт кадр, поэтому вызывать метод можно только из
    /// тела ветки `select!`, а не как саму ветку.
    pub async fn send_frame(&mut self, payload: &[u8]) -> io::Result<()> {
        if payload.len() > self.assembler.max_frame_len() {
            return Err(io::Error::other(format!(
                "outgoing frame of {} bytes exceeds max_frame_len {}",
                payload.len(),
                self.assembler.max_frame_len()
            )));
        }

        let mut header = [0u8; LOGICAL_HEADER_LEN];
        header.copy_from_slice(&(payload.len() as u32).to_le_bytes());

        // Заголовок и тело — один непрерывный поток: чанк может нести хвост
        // заголовка и начало тела.
        let mut chunk = Vec::with_capacity(NOISE_MAX_PAYLOAD_LEN);
        let mut source = header.iter().chain(payload.iter()).copied();
        loop {
            chunk.clear();
            chunk.extend(source.by_ref().take(NOISE_MAX_PAYLOAD_LEN));
            if chunk.is_empty() {
                return Ok(());
            }

            let len = self
                .transport
                .write_message(&chunk, &mut self.scratch)
                .map_err(|err| io::Error::other(format!("noise encrypt failed: {err}")))?;
            self.inner
                .send(Bytes::copy_from_slice(&self.scratch[..len]))
                .await?;
        }
    }
}

/// Кодек Noise-сообщений: префикс длины u16 LE; потолок сообщения — 65535
/// байт, как требует спецификация Noise.
fn framed_codec<S>(stream: S) -> Framed<S, LengthDelimitedCodec>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let codec = LengthDelimitedCodec::builder()
        .little_endian()
        .length_field_length(2)
        .max_frame_length(NOISE_MAX_MESSAGE_LEN)
        .new_codec();
    Framed::new(stream, codec)
}

fn build_prologue(protocol_version: u16, pattern: NoisePattern) -> Vec<u8> {
    let mut prologue = Vec::with_capacity(NOISE_MAGIC.len() + 3);
    prologue.extend_from_slice(&NOISE_MAGIC);
    prologue.extend_from_slice(&protocol_version.to_le_bytes());
    prologue.push(pattern.to_wire());
    prologue
}

/// Пролог клиента: магия, версия, паттерн. Все три входят в prologue
/// хендшейка, поэтому правка любого байта на проводе разводит transcript'ы.
async fn write_client_prologue<S>(stream: &mut S, pattern: NoisePattern) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    stream
        .write_all(&NOISE_MAGIC)
        .await
        .context("failed to write noise magic")?;
    stream
        .write_all(&PROTO_VERSION.to_le_bytes())
        .await
        .context("failed to write protocol version")?;
    stream
        .write_all(&[pattern.to_wire()])
        .await
        .context("failed to write noise pattern")?;
    Ok(())
}

async fn read_handshake_message<S>(stream: &mut S) -> Result<Vec<u8>>
where
    S: AsyncRead + Unpin,
{
    let mut len_bytes = [0u8; 2];
    stream
        .read_exact(&mut len_bytes)
        .await
        .context("failed to read noise message length")?;
    let len = u16::from_le_bytes(len_bytes) as usize;
    let mut message = vec![0u8; len];
    stream
        .read_exact(&mut message)
        .await
        .context("failed to read noise message body")?;
    Ok(message)
}

async fn write_handshake_message<S>(stream: &mut S, message: &[u8]) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let len = u16::try_from(message.len()).context("noise message longer than 65535 bytes")?;
    stream
        .write_all(&len.to_le_bytes())
        .await
        .context("failed to write noise message length")?;
    stream
        .write_all(message)
        .await
        .context("failed to write noise message body")?;
    stream
        .flush()
        .await
        .context("failed to flush noise message")?;
    Ok(())
}

/// Сверить заявку клиента с аутентифицированным статиком и вывести адрес
/// сессии.
///
/// Именно здесь identity перестаёт быть заявкой: `remote_static` доказан
/// DH-операцией хендшейка, а всё, что связывает его с адресом, — либо
/// детерминированная конверсия ключа аккаунта, либо подпись.
///
/// Два вида входа (`docs/user-id.md`):
///
/// - **с идентичностью 10.0** (поля 5–6 hello): адрес — `user_id` (фаза 2).
///   Цепочка `user_id → корень → сертификат v2 → статик` либо, без
///   сертификата v2, `user_id → корень genesis = identity_key → статик`
///   (или сертификат v1 этого ключа) — только пока корень не повёрнут;
/// - **без неё** (клиент 9.x): адрес — `identity_key`, как до 10.0. Ключ,
///   связанный с уже повёрнутым ID, так не войдёт: иначе старый корень
///   обходил бы ротацию.
///
/// Пути не комбинируются: если сертификат есть, он проверяется целиком, и
/// отката к прямой сверке при неудаче нет — иначе это был бы оракул.
fn verify_client_identity(
    handshake: &HandshakeState,
    hello: ClientHello,
    protocol_version: u16,
    pattern: NoisePattern,
    now_secs: u64,
    device_cert_max_ttl_secs: u64,
    identities: Option<&UserIdentityStore>,
) -> Result<NoiseSessionIdentity> {
    let remote_static = handshake
        .get_remote_static()
        .ok_or_else(|| anyhow::anyhow!("noise handshake produced no remote static key"))?;
    let remote_static = to_fixed_32(remote_static, "remote static key")?;

    let (user_id, grant) = match &hello.user_identity {
        None => {
            let (scope, cert_not_before, cert_not_after) =
                verify_account_key(&hello, &remote_static, now_secs, device_cert_max_ttl_secs)?;
            refuse_legacy_login_after_rotation(&hello.identity_key, identities)?;
            (
                hello.identity_key,
                (scope, cert_not_before, cert_not_after, None),
            )
        }
        Some(claim) => {
            let proof =
                IdentityProof::from_bytes(&claim.identity_proof).map_err(identity_rejected)?;
            // Корень genesis в 10.0 — всегда Ed25519 (разбор записи иначе
            // отказывает); это ключ аккаунта, из которого выведен ID.
            let genesis = proof.genesis(&claim.user_id).map_err(identity_rejected)?;
            let RootKey::Ed25519(genesis_key) = genesis.root else {
                return Err(identity_rejected(IdentityError::WrongUser));
            };
            let grant = match claim.device_cert_v2.as_deref() {
                Some(cert_bytes) => verify_device_cert_v2(
                    &hello,
                    claim,
                    &proof,
                    &genesis_key,
                    cert_bytes,
                    &remote_static,
                    now_secs,
                    device_cert_max_ttl_secs,
                    identities,
                )?,
                None => verify_genesis_login(
                    &hello,
                    claim,
                    &proof,
                    &genesis_key,
                    &remote_static,
                    now_secs,
                    device_cert_max_ttl_secs,
                    identities,
                )?,
            };
            (claim.user_id, grant)
        }
    };
    let (scope, cert_not_before, cert_not_after, user_identity) = grant;

    Ok(NoiseSessionIdentity {
        user_id,
        identity_key: hello.identity_key,
        device_id: hello.device_id,
        protocol_version,
        pattern,
        scope,
        cert_not_after,
        cert_not_before,
        role: hello.role,
        user_identity,
    })
}

/// Вход ключом аккаунта `identity_key`: статик — его X25519-образ, либо
/// сертификат v1, подписанный им. Возвращает права и окно сессии.
fn verify_account_key(
    hello: &ClientHello,
    remote_static: &[u8; 32],
    now_secs: u64,
    device_cert_max_ttl_secs: u64,
) -> Result<(SessionScope, Option<u64>, Option<u64>)> {
    match &hello.device_cert {
        None => {
            let verifying = VerifyingKey::from_bytes(&hello.identity_key)
                .context("client identity key is not a valid ed25519 public key")?;
            // Ключ малого порядка конвертируется в X25519-точку малого
            // порядка, и DH с ней даёт константу, которую посчитает кто
            // угодно: snow нулевой DH-выход не отвергает, поэтому без этой
            // проверки сессию от имени такого ключа открыл бы любой, не
            // владея ни одним секретом.
            if verifying.is_weak() {
                bail!("client identity key has small order");
            }
            let derived = verifying.to_montgomery().to_bytes();
            if &derived != remote_static {
                bail!("client identity key does not match the authenticated noise static key");
            }
            Ok((SessionScope::FULL, None, None))
        }
        Some(cert) => {
            let verified = device_cert::verify(
                &hello.identity_key,
                hello.device_id,
                cert,
                now_secs,
                device_cert_max_ttl_secs,
            )?;
            if &verified.transport_key != remote_static {
                bail!("device certificate does not match the authenticated noise static key");
            }
            Ok((
                verified.scope,
                Some(verified.not_before),
                Some(verified.not_after),
            ))
        }
    }
}

/// Права, окно и идентичность 10.0 проверенной сессии.
type SessionGrant = (
    SessionScope,
    Option<u64>,
    Option<u64>,
    Option<AdmittedUserIdentity>,
);

/// Вход 10.0 без сертификата v2: `identity_key` — корень genesis цепочки,
/// владение им доказано статиком (или сертификатом v1), корень не повёрнут.
/// Ключ аккаунта связывается с ID: после ротации вход этим ключом без ID
/// закрыт.
#[allow(clippy::too_many_arguments)]
fn verify_genesis_login(
    hello: &ClientHello,
    claim: &HelloUserIdentity,
    proof: &IdentityProof,
    genesis_key: &UserId,
    remote_static: &[u8; 32],
    now_secs: u64,
    device_cert_max_ttl_secs: u64,
    identities: Option<&UserIdentityStore>,
) -> Result<SessionGrant> {
    if &hello.identity_key != genesis_key {
        return Err(identity_rejected(IdentityError::WrongUser));
    }
    let (scope, cert_not_before, cert_not_after) =
        verify_account_key(hello, remote_static, now_secs, device_cert_max_ttl_secs)?;
    refuse_foreign_binding(claim, genesis_key, identities)?;
    let pending = check_identity_chain(claim, proof, identities)?;
    let seq = pending.state().seq;
    if seq != 0 {
        observability::observe_user_identity("rejected");
        bail!(
            "user identity rejected: root was rotated (seq {seq}), login requires a device \
             certificate v2"
        );
    }
    let root_advanced = commit_identity_chain(claim, proof, pending, identities)?;
    bind_genesis_key(claim, genesis_key, identities)?;
    Ok((
        scope,
        cert_not_before,
        cert_not_after,
        Some(AdmittedUserIdentity {
            user_id: claim.user_id,
            root_seq: 0,
            cert_v2_device_id: None,
            root_advanced,
            genesis_key: *genesis_key,
        }),
    ))
}

/// Делегированный вход по сертификату v2 (`docs/user-id.md`): сертификат
/// выписан этому устройству и этому статику, цепочка ID проверена и
/// продолжает кеш, сертификат подписан текущим корнем, действует и не
/// отозван. Дешёвые сверки — до проверки цепочки и подписей; кеш
/// сохраняется только после проверки сертификата.
///
/// `identity_key` hello — ключ подписи устройства из сертификата; на корне
/// genesis допустим и сам ключ аккаунта (`USER_ID_10.md` §11, шаг 4).
#[allow(clippy::too_many_arguments)]
fn verify_device_cert_v2(
    hello: &ClientHello,
    claim: &HelloUserIdentity,
    proof: &IdentityProof,
    genesis_key: &UserId,
    cert_bytes: &[u8],
    remote_static: &[u8; 32],
    now_secs: u64,
    max_ttl_secs: u64,
    identities: Option<&UserIdentityStore>,
) -> Result<SessionGrant> {
    if max_ttl_secs == 0 {
        bail!("device certificates are disabled on this node");
    }
    let device_id = hello
        .device_id
        .context("device certificate v2 requires a device id")?;
    let cert = DeviceCertV2::from_bytes(cert_bytes).map_err(identity_rejected)?;
    if cert.fields.device_id != u32::from(device_id) {
        bail!("device certificate v2 was issued to another device");
    }
    if &cert.fields.transport_key != remote_static {
        bail!("device certificate v2 does not match the authenticated noise static key");
    }
    let pending = check_identity_chain(claim, proof, identities)?;
    let state = pending.state();
    let revocations = match identities {
        Some(store) => store.revocations(&claim.user_id, state.seq)?,
        None => Vec::new(),
    };
    let fields = cert
        .verify(state, &revocations, now_secs, Some(max_ttl_secs))
        .map_err(identity_rejected)?;
    let seq = state.seq;
    if hello.identity_key != fields.signing_key && !(seq == 0 && &hello.identity_key == genesis_key)
    {
        observability::observe_user_identity("rejected");
        bail!(
            "user identity rejected: identity key is neither the device signing key of the \
             certificate v2 nor the unrotated genesis root"
        );
    }
    // На корне genesis сертификат подписан ключом аккаунта: владение им
    // доказано, и ключ связывается с ID так же, как при входе ключом.
    if seq == 0 {
        refuse_foreign_binding(claim, genesis_key, identities)?;
    }
    let root_advanced = commit_identity_chain(claim, proof, pending, identities)?;
    if seq == 0 {
        bind_genesis_key(claim, genesis_key, identities)?;
    }
    Ok((
        SessionScope::from_cert_bits(fields.scope),
        Some(fields.not_before),
        // Окно v2 принимается с допуском часов на обе границы; сессия живёт
        // до той же границы, по которой её пустили.
        Some(fields.not_after.saturating_add(CLOCK_SKEW_SECS)),
        Some(AdmittedUserIdentity {
            user_id: claim.user_id,
            root_seq: seq,
            cert_v2_device_id: Some(fields.device_id),
            root_advanced,
            genesis_key: *genesis_key,
        }),
    ))
}

/// Цепочка `user_id → корень`: доказательство хэшируется в `user_id` и
/// продолжает кеш ноды. Ничего не записывает.
fn check_identity_chain(
    claim: &HelloUserIdentity,
    proof: &IdentityProof,
    identities: Option<&UserIdentityStore>,
) -> Result<PendingProof> {
    let checked = match identities {
        Some(store) => store.check_proof(&claim.user_id, proof),
        None => proof
            .verify(&claim.user_id)
            .map(PendingProof::unstored)
            .map_err(AdmitError::from),
    };
    checked.map_err(|err| admission_error(claim, err))
}

/// Сохранить проверенную цепочку. Возвращает признак «вход продвинул
/// корень».
fn commit_identity_chain(
    claim: &HelloUserIdentity,
    proof: &IdentityProof,
    pending: PendingProof,
    identities: Option<&UserIdentityStore>,
) -> Result<bool> {
    let seq = pending.state().seq;
    let advanced = match identities {
        Some(store) => {
            store
                .commit_proof(proof, pending)
                .map_err(|err| admission_error(claim, err))?
                .advanced
        }
        None => false,
    };
    observability::observe_user_identity(if seq == 0 { "admitted" } else { "rotated" });
    Ok(advanced)
}

/// Ключ аккаунта, связанный с другим ID, — отказ до записи состояния:
/// состояние чужой (возможно, воровской) цепочки незачем хранить. Гонку
/// двух входов закрывает сама запись связки ([`bind_genesis_key`]).
fn refuse_foreign_binding(
    claim: &HelloUserIdentity,
    genesis_key: &UserId,
    identities: Option<&UserIdentityStore>,
) -> Result<()> {
    if let Some(store) = identities
        && store
            .bound_user_id(genesis_key)?
            .is_some_and(|bound| bound != claim.user_id)
    {
        return Err(admission_error(claim, AdmitError::BoundToAnotherUser));
    }
    Ok(())
}

/// Связать корень genesis с ID (владение им вход уже доказал).
fn bind_genesis_key(
    claim: &HelloUserIdentity,
    genesis_key: &UserId,
    identities: Option<&UserIdentityStore>,
) -> Result<()> {
    match identities {
        Some(store) => store
            .bind_account_key(genesis_key, &claim.user_id)
            .map_err(|err| admission_error(claim, err)),
        None => Ok(()),
    }
}

/// Отказ проверки идентичности 10.0: метрика, лог и текст для класса
/// хендшейка.
fn admission_error(claim: &HelloUserIdentity, err: AdmitError) -> anyhow::Error {
    if let AdmitError::Storage(storage) = &err {
        observability::observe_user_identity("storage");
        return anyhow::anyhow!("user identity storage unavailable: {storage:#}");
    }
    if err.is_chain_conflict() {
        // Откат, развилка или чужая связка: так выглядит предъявление
        // старого (возможно, украденного) корня после ротации.
        warn!(
            user_identity = %hex::encode(claim.user_id),
            error = %err,
            "user identity chain conflict: possible use of a rotated-out root"
        );
        observability::observe_user_identity("conflict");
        anyhow::anyhow!("user identity chain conflict: {err}")
    } else {
        observability::observe_user_identity("rejected");
        anyhow::anyhow!("user identity rejected: {err}")
    }
}

/// Клиент без полей 10.0, чей ключ аккаунта связан с уже повёрнутым ID:
/// иначе украденный старый корень входил бы, просто не предъявив цепочку.
fn refuse_legacy_login_after_rotation(
    identity_key: &UserId,
    identities: Option<&UserIdentityStore>,
) -> Result<()> {
    let Some(store) = identities else {
        return Ok(());
    };
    if let Some(seq) = store.bound_root_seq(identity_key)?
        && seq != 0
    {
        warn!(
            user = %hex::encode(identity_key),
            seq,
            "login without the 10.0 identity refused: the account root was rotated"
        );
        observability::observe_user_identity("conflict");
        bail!(
            "user identity chain conflict: root was rotated, the 10.0 identity proof is required"
        );
    }
    Ok(())
}

fn identity_rejected(err: IdentityError) -> anyhow::Error {
    observability::observe_user_identity("rejected");
    anyhow::anyhow!("user identity rejected: {err}")
}

/// Разобранный payload хендшейка с identity клиента (msg1 в IK, msg3 в XX).
/// Публичен ради фаззера: это второй (после сборки кадров) самописный разбор
/// недоверенных байт в транспорте.
#[derive(Clone, Debug)]
pub struct ClientHello {
    pub identity_key: [u8; 32],
    pub device_id: Option<DeviceId>,
    /// Сертификат устройства как приехал: длины полей и подпись проверяет
    /// `device_cert::verify`, а не разбор.
    pub device_cert: Option<crate::wire::DeviceCertificate>,
    pub role: SessionRole,
    /// Поля 5–7 (идентификатор пользователя 10.0) как приехали; `None` —
    /// клиент их не прислал.
    pub user_identity: Option<HelloUserIdentity>,
}

/// Идентичность 10.0 из hello: заявка, которую проверяет
/// `verify_client_identity`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelloUserIdentity {
    pub user_id: [u8; USER_ID_LEN],
    pub identity_proof: Vec<u8>,
    pub device_cert_v2: Option<Vec<u8>>,
}

fn encode_client_hello(
    identity_key: &[u8; 32],
    device_id: Option<DeviceId>,
    device_cert: Option<crate::wire::DeviceCertificate>,
    role: SessionRole,
) -> Result<Vec<u8>> {
    Ok(NoiseClientHello {
        identity_key: identity_key.to_vec(),
        device_id: crate::net::framing::encode_device_id(device_id),
        device_cert,
        role: role.to_wire(),
        ..Default::default()
    }
    .encode_to_vec())
}

pub fn decode_client_hello(bytes: &[u8]) -> Result<ClientHello> {
    let hello = NoiseClientHello::decode(bytes).context("failed to decode noise client hello")?;
    let identity_key = to_fixed_32(&hello.identity_key, "client identity key")?;
    let device_id = crate::net::framing::decode_device_id(hello.device_id)?;
    let role = SessionRole::from_wire(hello.role)?;
    let user_identity =
        decode_user_identity(hello.user_id, hello.identity_proof, hello.device_cert_v2)?;
    Ok(ClientHello {
        identity_key,
        device_id,
        device_cert: hello.device_cert,
        role,
        user_identity,
    })
}

/// Поля 5–7 hello. Пустой `user_id` — клиент без идентичности 10.0; тогда
/// и остальные поля обязаны быть пустыми: доказательство или сертификат v2
/// без ID — не тот клиент, за которого себя выдаёт, а не старый.
fn decode_user_identity(
    user_id: Vec<u8>,
    identity_proof: Vec<u8>,
    device_cert_v2: Vec<u8>,
) -> Result<Option<HelloUserIdentity>> {
    if user_id.is_empty() {
        if !identity_proof.is_empty() || !device_cert_v2.is_empty() {
            bail!("user identity rejected: identity fields without a user id");
        }
        return Ok(None);
    }
    let user_id = to_fixed_32(&user_id, "user identity rejected: user id")?;
    if identity_proof.is_empty() {
        bail!("user identity rejected: user id without an identity proof");
    }
    Ok(Some(HelloUserIdentity {
        user_id,
        identity_proof,
        device_cert_v2: (!device_cert_v2.is_empty()).then_some(device_cert_v2),
    }))
}

fn parse_hex_secret(raw: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(raw.trim()).context("expected 64 hex characters")?;
    to_fixed_32(&bytes, "node static key")
}

fn to_fixed_32(bytes: &[u8], what: &str) -> Result<[u8; 32]> {
    if bytes.len() != 32 {
        bail!("{what} must contain 32 bytes (got {})", bytes.len());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes);
    Ok(out)
}

/// Лежит ли X25519-ключ (u-координата) в подгруппе малого порядка — на
/// кривой или на её twist'е, в том числе в неканонической записи (`u ≥ p`,
/// старший бит).
///
/// DH с такой точкой даёт результат, не зависящий от секрета собеседника,
/// поэтому статик малого порядка ничего не аутентифицирует. Проверка
/// умножением на кофактор, а не по списку известных значений: список легко
/// составить неполным, а `[8]P = O` верно ровно для точек малого порядка —
/// порядки групп кривой и twist'а равны `8·ℓ` и `4·ℓ'`, и точка порядка 16,
/// чей `[8]P` дал бы ту же нулевую u-координату, не существует.
pub(crate) fn is_small_order_x25519(public: &[u8; 32]) -> bool {
    let multiplied =
        curve25519_dalek::MontgomeryPoint(*public) * curve25519_dalek::Scalar::from(8u8);
    multiplied.to_bytes() == [0u8; 32]
}

/// 32 байта из системного CSPRNG под Ed25519 seed.
fn random_seed() -> Result<[u8; 32]> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).context("failed to read random bytes for the node key")?;
    Ok(seed)
}

fn node_key_path(storage_path: &str) -> PathBuf {
    Path::new(storage_path).join(NODE_KEY_FILE)
}

/// Ключ, доступный не только владельцу, — это утечка identity ноды: кто
/// его прочитал, тот может выдавать себя за неё. Не падаем (нода в
/// контейнере может лежать на томе с чужой umask), но говорим громко.
#[cfg(unix)]
fn warn_on_loose_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let Ok(metadata) = std::fs::metadata(path) else {
        return;
    };
    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        observability::observe_node_key_permissions(false);
        tracing::warn!(
            path = %path.display(),
            mode = format!("{mode:o}"),
            "node static key is readable beyond its owner; fix with chmod 600"
        );
    } else {
        observability::observe_node_key_permissions(true);
    }
}

#[cfg(not(unix))]
fn warn_on_loose_permissions(_path: &Path) {}

/// Записать секрет в НОВЫЙ файл, доступный только владельцу.
///
/// Права выставляются при создании, а не следующим `chmod`: между `write`
/// с umask и `chmod` файл с ключом успевал бы полежать с 0644, и прочитать
/// его в этот момент значило бы унести identity ноды. `create_new` не даёт
/// перезаписать ключ, появившийся после проверки существования (второй
/// процесс на том же томе), — такой старт падает, а не подменяет ключ, к
/// которому уже могли запиниться клиенты.
///
/// Недописанный файл удаляется: следующий старт иначе упал бы на битом
/// ключе, хотя этот ключ ещё никто не видел и потерять его не жалко.
fn write_new_secret_file(path: &Path, contents: &[u8]) -> Result<()> {
    use std::io::Write;

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let mut file = options
        .open(path)
        .with_context(|| format!("failed to create node key file at {}", path.display()))?;
    // `sync_all` до того, как ключ напечатан и роздан клиентам: ключ,
    // потерянный при сбое питания сразу после старта, отрезал бы всех, кто
    // успел его запинить.
    let written = file.write_all(contents).and_then(|()| file.sync_all());
    if let Err(err) = written {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(err)
            .with_context(|| format!("failed to persist node key at {}", path.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn receipt_budget_releases_consumed_and_abandoned_bytes() {
        let pool = std::sync::Arc::new(tokio::sync::Semaphore::new(10));
        let mut b = ReadBudget {
            pool: pool.clone(),
            reserved: None,
            deadline: tokio::time::Instant::now() + ReadBudget::IDLE,
        };
        b.reserve(6, true).unwrap();
        let limit = b.deadline;
        b.reserve(4, false).unwrap();
        assert_eq!(b.deadline, limit);
        assert!(b.reserve(1, false).is_err());
        b.consumed(7, false);
        assert_eq!(pool.available_permits(), 7);
        drop(b);
        assert_eq!(pool.available_permits(), 10);
    }

    use super::*;
    use tokio::net::{TcpListener, TcpStream};

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);
    const TEST_FRAME_MAX: usize = 8 * 1024 * 1024;

    fn client_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn node() -> NodeIdentity {
        NodeIdentity::from_seed([7u8; 32], NodeKeySource::Configured)
    }

    fn test_policy() -> HandshakePolicy {
        HandshakePolicy {
            timeout: TEST_TIMEOUT,
            max_frame_len: TEST_FRAME_MAX,
            allow_tofu: true,
            device_cert_max_ttl_secs: 30 * 24 * 3600,
        }
    }

    /// Инвариант, на котором держится вся схема identity: X25519-статик,
    /// выведенный клиентом из секрета Ed25519, совпадает с конверсией его
    /// публичного Ed25519 — иначе нода не смогла бы сверить `user_id`.
    #[test]
    fn ed25519_and_x25519_derivations_agree() {
        for seed in [1u8, 42, 200] {
            let signing = client_key(seed);
            let from_secret =
                curve25519_dalek::MontgomeryPoint::mul_base_clamped(signing.to_scalar_bytes())
                    .to_bytes();
            let from_public = signing.verifying_key().to_montgomery().to_bytes();
            assert_eq!(from_secret, from_public);
        }
    }

    /// Фиксированный вектор для identity и её X25519-статика. Ключ и
    /// подпись — тест 1 из RFC 8032; X25519 — результат конверсии, который
    /// клиенты закрепляют за нодой. Сменит его обновление ed25519-dalek —
    /// закреплённый ключ перестанет совпадать, и клиенты не войдут.
    #[test]
    fn identity_and_static_key_match_fixed_vector() {
        let seed = hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .unwrap();
        let signing = SigningKey::from_bytes(&seed.try_into().unwrap());

        assert_eq!(
            hex::encode(signing.verifying_key().to_bytes()),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        assert_eq!(
            hex::encode(signing.sign(b"").to_bytes()),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065\
             224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );
        assert_eq!(
            hex::encode(signing.to_scalar_bytes()),
            "357c83864f2833cb427a2ef1c00a013cfdff2768d980c0a3a520f006904de90f"
        );
        assert_eq!(
            hex::encode(signing.verifying_key().to_montgomery().to_bytes()),
            "d85e07ec22b0ad881537c2f44d662d1a143cf830c57aca4305d85c7a90f6b62e"
        );
    }

    /// Роль из hello доезжает до доказанной identity; по умолчанию —
    /// сессия сообщений.
    #[tokio::test]
    async fn session_role_reaches_the_identity() {
        for role in [SessionRole::Messages, SessionRole::Blob] {
            let node = node();
            let node_public = node.public();
            let client = client_key(41);
            let (server_stream, client_stream) = loopback().await;
            let server = tokio::spawn(async move {
                NoiseFramed::accept(server_stream, &node, test_policy()).await
            });
            NoiseFramed::connect_with_role(
                client_stream,
                &node_public,
                &client,
                Some(3),
                role,
                TEST_TIMEOUT,
                TEST_FRAME_MAX,
            )
            .await
            .unwrap();
            let (_conn, identity) = server.await.unwrap().unwrap();
            assert_eq!(identity.role, role);
        }
    }

    /// Незнакомая роль — отказ разбора hello, а не тихая сессия сообщений.
    #[test]
    fn unknown_session_role_is_refused() {
        let mut hello = NoiseClientHello {
            identity_key: vec![1u8; 32],
            device_id: None,
            device_cert: None,
            role: 7,
            ..Default::default()
        };
        let err = decode_client_hello(&hello.encode_to_vec()).unwrap_err();
        assert!(err.to_string().contains("unknown session role"), "{err}");
        hello.role = SessionRole::Blob.to_wire();
        assert_eq!(
            decode_client_hello(&hello.encode_to_vec()).unwrap().role,
            SessionRole::Blob
        );
        assert_eq!(SessionRole::Blob.as_metric_label(), "blob");
        assert_eq!(SessionRole::Messages.as_metric_label(), "messages");
    }

    /// Первый контакт: клиент не знает ключа ноды, узнаёт его в ходе
    /// хендшейка и получает рабочую сессию.
    #[tokio::test]
    async fn tofu_handshake_learns_the_node_key() {
        let node = node();
        let expected = node.public();
        let client = client_key(31);

        let (server_stream, client_stream) = loopback().await;
        let server =
            tokio::spawn(
                async move { NoiseFramed::accept(server_stream, &node, test_policy()).await },
            );

        let (_conn, learned) = NoiseFramed::connect_unpinned(
            client_stream,
            &client,
            Some(4),
            TEST_TIMEOUT,
            TEST_FRAME_MAX,
            |_key| true,
        )
        .await
        .unwrap();

        let (_server_conn, identity) = server.await.unwrap().unwrap();
        assert_eq!(learned, expected, "клиент обязан узнать статик ноды");
        assert_eq!(identity.user_id, client.verifying_key().to_bytes());
        assert_eq!(identity.device_id, Some(4));
        assert_eq!(identity.pattern, NoisePattern::Xx);
    }

    /// Отказ доверять ключу происходит до того, как клиент раскрыл свою
    /// identity: в XX статик клиента едет третьим сообщением, поэтому
    /// сторона, которой не доверяют, не узнаёт, кто с ней говорил.
    #[tokio::test]
    async fn tofu_rejection_leaves_the_client_anonymous() {
        let node = node();
        let client = client_key(32);

        let (server_stream, client_stream) = loopback().await;
        let server =
            tokio::spawn(
                async move { NoiseFramed::accept(server_stream, &node, test_policy()).await },
            );

        let err = NoiseFramed::connect_unpinned(
            client_stream,
            &client,
            None,
            TEST_TIMEOUT,
            TEST_FRAME_MAX,
            |_key| false,
        )
        .await
        .map(|_| ())
        .unwrap_err()
        .to_string();
        assert!(err.contains("was not accepted"), "unexpected error: {err}");

        // Нода не дождалась msg3 и осталась без identity клиента.
        let server_result = server.await.unwrap();
        assert!(
            server_result.map(|_| ()).is_err(),
            "нода не должна получить сессию, если клиент отказался доверять её ключу"
        );
    }

    /// Нода, которой TOFU выключен, не отвечает на XX вовсе — остаются
    /// только клиенты с пином.
    #[tokio::test]
    async fn tofu_is_refused_when_disabled() {
        let node = node();
        let client = client_key(33);

        let (server_stream, client_stream) = loopback().await;
        let server = tokio::spawn(async move {
            NoiseFramed::accept(
                server_stream,
                &node,
                HandshakePolicy {
                    allow_tofu: false,
                    device_cert_max_ttl_secs: 30 * 24 * 3600,
                    ..test_policy()
                },
            )
            .await
        });

        let _ = NoiseFramed::connect_unpinned(
            client_stream,
            &client,
            None,
            Duration::from_millis(200),
            TEST_FRAME_MAX,
            |_key| true,
        )
        .await;

        let err = server.await.unwrap().map(|_| ()).unwrap_err().to_string();
        assert!(
            err.contains("tofu handshake is disabled"),
            "unexpected error: {err}"
        );
    }

    /// Паттерн входит в prologue, поэтому подмена байта на проводе не
    /// переключает клиента с пином на TOFU-путь: transcript'ы расходятся, и
    /// хендшейк не сходится. Без этой привязки MITM выбирал бы за клиента
    /// режим, в котором принимается чужой ключ.
    #[tokio::test]
    async fn pattern_downgrade_breaks_the_handshake() {
        let node = node();
        let node_public = node.public();
        let client = client_key(34);

        let (server_stream, mut client_stream) = loopback().await;
        let server =
            tokio::spawn(
                async move { NoiseFramed::accept(server_stream, &node, test_policy()).await },
            );

        // На проводе — XX (его и увидит нода), а клиент играет IK: ровно то,
        // что делает MITM, правя байт паттерна на лету.
        client_stream.write_all(&NOISE_MAGIC).await.unwrap();
        client_stream
            .write_all(&PROTO_VERSION.to_le_bytes())
            .await
            .unwrap();
        client_stream
            .write_all(&[NoisePattern::Xx.to_wire()])
            .await
            .unwrap();

        let mut handshake = Builder::new(NOISE_PARAMS_IK.parse().unwrap())
            .prologue(&build_prologue(PROTO_VERSION, NoisePattern::Ik))
            .unwrap()
            .local_private_key(&client.to_scalar_bytes())
            .unwrap()
            .remote_public_key(&node_public)
            .unwrap()
            .build_initiator()
            .unwrap();
        let hello = encode_client_hello(
            &client.verifying_key().to_bytes(),
            None,
            None,
            SessionRole::Messages,
        )
        .unwrap();
        let mut message = vec![0u8; NOISE_MAX_MESSAGE_LEN];
        let len = handshake.write_message(&hello, &mut message).unwrap();
        write_handshake_message(&mut client_stream, &message[..len])
            .await
            .unwrap();

        let result = server.await.unwrap();
        assert!(
            result.map(|_| ()).is_err(),
            "подмена паттерна обязана ломать хендшейк"
        );
    }

    /// Отпечаток — это сам ключ, а не его хеш: сравнение начала строки
    /// ничего не доказывает, поэтому в нём обязаны быть все байты.
    #[test]
    fn fingerprint_carries_the_whole_key() {
        let key = [0xABu8; 32];
        let printed = fingerprint(&key);

        assert_eq!(printed.replace('-', "").len(), 64);
        assert_eq!(printed.replace('-', ""), hex::encode_upper(key));
        assert_ne!(printed, fingerprint(&[0xACu8; 32]));

        // Группировка существует ради глаз и не должна ломать сравнение
        // без разделителей.
        assert!(printed.starts_with("ABAB-"));
    }

    /// Магия не должна читаться как правдоподобный length-prefix, иначе
    /// length-prefixed кадр можно было бы спутать с началом
    /// Noise-соединения.
    #[test]
    fn magic_is_not_a_plausible_length_prefix() {
        let as_length = u32::from_le_bytes(NOISE_MAGIC) as usize;
        assert!(as_length > 64 * 1024 * 1024);
    }

    async fn loopback() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connect = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
        let (server, _) = listener.accept().await.unwrap();
        (server, connect.await.unwrap())
    }

    #[tokio::test]
    async fn handshake_establishes_identity_and_moves_frames() {
        let node = node();
        let client = client_key(3);
        let expected_user = client.verifying_key().to_bytes();
        let node_public = node.public();

        let (server_stream, client_stream) = loopback().await;
        let server =
            tokio::spawn(
                async move { NoiseFramed::accept(server_stream, &node, test_policy()).await },
            );

        let mut client_conn = NoiseFramed::connect(
            client_stream,
            &node_public,
            &client,
            Some(9),
            TEST_TIMEOUT,
            TEST_FRAME_MAX,
        )
        .await
        .unwrap();

        let (mut server_conn, identity) = server.await.unwrap().unwrap();
        assert_eq!(identity.user_id, expected_user);
        assert_eq!(identity.device_id, Some(9));
        assert_eq!(identity.protocol_version, PROTO_VERSION);

        client_conn.send_frame(b"hello node").await.unwrap();
        let received = server_conn.next_frame().await.unwrap().unwrap();
        assert_eq!(received.as_ref(), b"hello node");

        server_conn.send_frame(b"hello client").await.unwrap();
        let echoed = client_conn.next_frame().await.unwrap().unwrap();
        assert_eq!(echoed.as_ref(), b"hello client");
    }

    /// Поля 5–7 hello: пустой `user_id` — старый клиент; доказательство или
    /// сертификат v2 без ID и ID без доказательства — отказ разбора.
    #[test]
    fn user_identity_fields_are_parsed_strictly() {
        let base = NoiseClientHello {
            identity_key: vec![1u8; 32],
            ..Default::default()
        };
        assert!(
            decode_client_hello(&base.encode_to_vec())
                .unwrap()
                .user_identity
                .is_none()
        );
        let full = NoiseClientHello {
            user_id: vec![2; 32],
            identity_proof: vec![3; 4],
            device_cert_v2: vec![4; 5],
            ..base.clone()
        };
        assert_eq!(
            decode_client_hello(&full.encode_to_vec())
                .unwrap()
                .user_identity,
            Some(HelloUserIdentity {
                user_id: [2; 32],
                identity_proof: vec![3; 4],
                device_cert_v2: Some(vec![4; 5]),
            })
        );
        for (label, hello) in [
            (
                "proof without a user id",
                NoiseClientHello {
                    identity_proof: vec![3],
                    ..base.clone()
                },
            ),
            (
                "certificate without a user id",
                NoiseClientHello {
                    device_cert_v2: vec![4],
                    ..base.clone()
                },
            ),
            (
                "user id without a proof",
                NoiseClientHello {
                    user_id: vec![2; 32],
                    ..base.clone()
                },
            ),
            (
                "short user id",
                NoiseClientHello {
                    user_id: vec![2; 31],
                    identity_proof: vec![3],
                    ..base.clone()
                },
            ),
        ] {
            let err = decode_client_hello(&hello.encode_to_vec()).unwrap_err();
            assert!(err.to_string().contains("user identity"), "{label}: {err}");
        }
    }

    /// Hello клиента 10.0: ключ аккаунта, поля 5–7.
    fn hello_v10(
        chain: &crate::identity::test_support::TestChain,
        device_id: Option<u32>,
        device_cert_v2: Vec<u8>,
    ) -> NoiseClientHello {
        NoiseClientHello {
            identity_key: chain.account().verifying_key().to_bytes().to_vec(),
            device_id,
            user_id: chain.user_id().to_vec(),
            identity_proof: chain.proof_bytes(),
            device_cert_v2,
            ..Default::default()
        }
    }

    /// Хендшейк с готовым hello против ноды без хранилища: что нода узнала,
    /// или почему отказала.
    async fn handshake_v10(
        static_secret: [u8; 32],
        hello: NoiseClientHello,
    ) -> Result<NoiseSessionIdentity> {
        let node = node();
        let node_public = node.public();
        let (server_stream, client_stream) = loopback().await;
        let server = tokio::spawn(async move {
            NoiseFramed::accept_with_user_identities(server_stream, &node, test_policy(), None)
                .await
        });
        let _client = NoiseFramed::connect_with_hello(
            client_stream,
            &node_public,
            &static_secret,
            &hello,
            TEST_TIMEOUT,
            TEST_FRAME_MAX,
        )
        .await;
        server.await.unwrap().map(|(_, identity)| identity)
    }

    #[tokio::test]
    async fn user_id_chain_admits_the_account_key() {
        use crate::identity::test_support::TestChain;
        let chain = TestChain::new(21);
        let static_secret = chain.account().to_scalar_bytes();
        let identity = handshake_v10(static_secret, hello_v10(&chain, Some(1), Vec::new()))
            .await
            .unwrap();
        // Фаза 2: адрес сессии — user_id, а не ключ аккаунта.
        assert_eq!(identity.user_id, chain.user_id());
        assert_eq!(
            identity.identity_key,
            chain.account().verifying_key().to_bytes()
        );
        assert_eq!(identity.scope, SessionScope::FULL);
        assert_eq!(
            identity.user_identity,
            Some(AdmittedUserIdentity {
                user_id: chain.user_id(),
                root_seq: 0,
                cert_v2_device_id: None,
                root_advanced: false,
                genesis_key: chain.account().verifying_key().to_bytes(),
            })
        );

        // Доказательство чужого аккаунта под своим ключом.
        let stranger = TestChain::new(22);
        let mut foreign = hello_v10(&stranger, Some(1), Vec::new());
        foreign.identity_key = chain.account().verifying_key().to_bytes().to_vec();
        let err = handshake_v10(static_secret, foreign).await.unwrap_err();
        assert!(err.to_string().contains("wrong_user"), "{err}");

        // После ротации без сертификата v2 не войти.
        let mut rotated = TestChain::new(23);
        rotated.rotate();
        let err = handshake_v10(
            rotated.account().to_scalar_bytes(),
            hello_v10(&rotated, Some(1), Vec::new()),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("device certificate v2"), "{err}");
    }

    #[tokio::test]
    async fn device_cert_v2_binds_the_session_static() {
        use crate::identity::test_support::{CertSpec, TestChain};
        let mut chain = TestChain::new(24);
        chain.rotate();
        let device_secret = [0x42; 32];
        let device_public =
            curve25519_dalek::MontgomeryPoint::mul_base_clamped(device_secret).to_bytes();
        let now = unix_now_secs();
        let cert = chain.cert(CertSpec {
            scope: 1,
            ..CertSpec::new(5, device_public, now, 3600)
        });
        // После ротации identity_key hello — ключ подписи устройства из
        // сертификата v2.
        let device_hello = |device_id: Option<u32>, cert: Vec<u8>| {
            let mut hello = hello_v10(&chain, device_id, cert);
            hello.identity_key = vec![0x33; 32];
            hello
        };
        let identity = handshake_v10(device_secret, device_hello(Some(5), cert.clone()))
            .await
            .unwrap();
        assert_eq!(identity.user_id, chain.user_id());
        assert_eq!(identity.identity_key, [0x33; 32]);
        assert_eq!(identity.scope, SessionScope::from_cert_bits(1));
        assert_eq!(identity.cert_not_before, Some(now));
        assert_eq!(identity.cert_not_after, Some(now + 3600 + CLOCK_SKEW_SECS));
        assert_eq!(
            identity
                .user_identity
                .map(|admitted| (admitted.root_seq, admitted.cert_v2_device_id)),
            Some((1, Some(5)))
        );

        for (label, static_secret, device_id, expected) in [
            (
                "another static",
                [0x43; 32],
                Some(5),
                "authenticated noise static",
            ),
            ("another device", device_secret, Some(6), "another device"),
            ("no device id", device_secret, None, "requires a device id"),
        ] {
            let err = handshake_v10(static_secret, device_hello(device_id, cert.clone()))
                .await
                .unwrap_err();
            assert!(err.to_string().contains(expected), "{label}: {err}");
        }
        // Повёрнутый корень genesis в identity_key больше не принимается.
        let err = handshake_v10(device_secret, hello_v10(&chain, Some(5), cert.clone()))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("neither the device signing key"),
            "{err}"
        );
        // Сертификат v2 при выключенном делегированном входе.
        let node = node();
        let node_public = node.public();
        let (server_stream, client_stream) = loopback().await;
        let server = tokio::spawn(async move {
            let policy = HandshakePolicy {
                device_cert_max_ttl_secs: 0,
                ..test_policy()
            };
            NoiseFramed::accept_with_user_identities(server_stream, &node, policy, None).await
        });
        let _client = NoiseFramed::connect_with_hello(
            client_stream,
            &node_public,
            &device_secret,
            &device_hello(Some(5), cert),
            TEST_TIMEOUT,
            TEST_FRAME_MAX,
        )
        .await;
        let err = server.await.unwrap().err().expect("refused");
        assert!(err.to_string().contains("disabled"), "{err}");
    }

    /// Кадр крупнее одного Noise-сообщения обязан пережить нарезку и
    /// сборку: логическое кадрирование живёт поверх 64 KiB-чанков.
    #[tokio::test]
    async fn frames_larger_than_one_noise_message_roundtrip() {
        let node = node();
        let client = client_key(4);
        let node_public = node.public();

        let (server_stream, client_stream) = loopback().await;
        let server =
            tokio::spawn(
                async move { NoiseFramed::accept(server_stream, &node, test_policy()).await },
            );
        let mut client_conn = NoiseFramed::connect(
            client_stream,
            &node_public,
            &client,
            None,
            TEST_TIMEOUT,
            TEST_FRAME_MAX,
        )
        .await
        .unwrap();
        let (mut server_conn, _) = server.await.unwrap().unwrap();

        let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        client_conn.send_frame(&payload).await.unwrap();
        let received = server_conn.next_frame().await.unwrap().unwrap();
        assert_eq!(received.len(), payload.len());
        assert_eq!(received.as_ref(), payload.as_slice());
    }

    /// IK с неверным статиком ноды не сходится: сессию не получает ни нода,
    /// ни клиент.
    #[tokio::test]
    async fn handshake_fails_for_wrong_node_key() {
        let node = node();
        let client = client_key(5);
        let wrong_public = NodeIdentity::from_seed([9u8; 32], NodeKeySource::Configured).public();

        let (server_stream, client_stream) = loopback().await;
        let server =
            tokio::spawn(
                async move { NoiseFramed::accept(server_stream, &node, test_policy()).await },
            );

        let client_result = NoiseFramed::connect(
            client_stream,
            &wrong_public,
            &client,
            None,
            TEST_TIMEOUT,
            TEST_FRAME_MAX,
        )
        .await;

        assert!(
            server.await.unwrap().is_err(),
            "node must reject the handshake"
        );
        assert!(
            client_result.is_err(),
            "client must not reach transport mode"
        );
    }

    /// Соединение, начатое не с магии (например, plaintext-клиент с
    /// length-prefix кадрированием), отвергается сразу, без эвристик.
    #[tokio::test]
    async fn non_noise_prologue_is_rejected() {
        let node = node();
        let (server_stream, mut client_stream) = loopback().await;
        let server =
            tokio::spawn(
                async move { NoiseFramed::accept(server_stream, &node, test_policy()).await },
            );

        // Первые байты length-prefixed кадрирования — little-endian длина кадра.
        client_stream.write_all(&64u32.to_le_bytes()).await.unwrap();
        client_stream.write_all(&[0u8; 64]).await.unwrap();

        let err = server.await.unwrap().map(|_| ()).unwrap_err().to_string();
        assert!(err.contains("magic"), "unexpected error: {err}");
    }

    /// Хендшейк не должен держать слот бесконечно: клиент, открывший TCP и
    /// замолчавший, отваливается по таймауту.
    #[tokio::test]
    async fn handshake_times_out_on_silent_client() {
        let node = node();
        let (server_stream, _client_stream) = loopback().await;

        let result = NoiseFramed::accept(
            server_stream,
            &node,
            HandshakePolicy {
                timeout: Duration::from_millis(50),
                ..test_policy()
            },
        )
        .await;

        let err = result.map(|_| ()).unwrap_err().to_string();
        assert!(err.contains("timed out"), "unexpected error: {err}");
    }

    /// Версия определяет кодек кадров, поэтому неподдерживаемая отвергается
    /// до крипты: успешный хендшейк с чужой версией дал бы установленную
    /// сессию, в которой ни одна сторона не понимает кадры другой.
    #[tokio::test]
    async fn unsupported_proto_version_is_rejected_before_crypto() {
        let node = node();
        let (server_stream, mut client_stream) = loopback().await;
        let server =
            tokio::spawn(
                async move { NoiseFramed::accept(server_stream, &node, test_policy()).await },
            );

        client_stream.write_all(&NOISE_MAGIC).await.unwrap();
        // Версия, которую нода не поддерживает.
        client_stream.write_all(&2u16.to_le_bytes()).await.unwrap();

        let err = server.await.unwrap().map(|_| ()).unwrap_err().to_string();
        assert!(
            err.contains("unsupported protocol version 2"),
            "unexpected error: {err}"
        );
    }

    /// Anti-downgrade: `protoVersion` едет открытым текстом, но входит в
    /// prologue. Сторона, у которой в prologue не то, что она написала на
    /// провод, — это и есть MITM, правящий байты версии на лету: transcript'ы
    /// расходятся, и хендшейк не сходится.
    #[tokio::test]
    async fn tampered_proto_version_breaks_the_handshake() {
        let node = node();
        let client = client_key(6);
        let node_public = node.public();

        let (server_stream, mut client_stream) = loopback().await;
        let server =
            tokio::spawn(
                async move { NoiseFramed::accept(server_stream, &node, test_policy()).await },
            );

        // На проводе — версия, которую нода поддерживает (её она и
        // прочитает), а в собственный prologue инициатор кладёт другую:
        // ровно то, что видит нода, когда версию правят на лету.
        client_stream.write_all(&NOISE_MAGIC).await.unwrap();
        client_stream
            .write_all(&PROTO_VERSION.to_le_bytes())
            .await
            .unwrap();
        client_stream
            .write_all(&[NoisePattern::Ik.to_wire()])
            .await
            .unwrap();

        let mut handshake = Builder::new(NOISE_PARAMS_IK.parse().unwrap())
            .prologue(&build_prologue(PROTO_VERSION + 1, NoisePattern::Ik))
            .unwrap()
            .local_private_key(&client.to_scalar_bytes())
            .unwrap()
            .remote_public_key(&node_public)
            .unwrap()
            .build_initiator()
            .unwrap();
        let hello = encode_client_hello(
            &client.verifying_key().to_bytes(),
            None,
            None,
            SessionRole::Messages,
        )
        .unwrap();
        let mut message = vec![0u8; NOISE_MAX_MESSAGE_LEN];
        let len = handshake.write_message(&hello, &mut message).unwrap();
        write_handshake_message(&mut client_stream, &message[..len])
            .await
            .unwrap();

        let err = server.await.unwrap().map(|_| ()).unwrap_err().to_string();
        assert!(
            err.contains("message 1 rejected"),
            "downgrade must break the handshake, got: {err}"
        );
    }

    /// Replay: подслушанный трафик не воспроизводится. Нода отвечает на
    /// переигранный msg1 (в IK responder не может отличить его в одиночку),
    /// но её эфемерал каждый раз новый, поэтому транспортные ключи той
    /// сессии не совпадают с записанными — первый же переигранный кадр
    /// данных отвергается.
    ///
    /// Ресурсная сторона реплея (бесполезная сессия занимает слот)
    /// ограничена лимитом одновременных сессий на пользователя.
    #[tokio::test]
    async fn replayed_handshake_cannot_replay_data() {
        let node = node();
        let client = client_key(7);
        let node_public = node.public();

        // 1. Честная сессия: записываем и msg1, и кадр данных.
        let (server_stream, mut client_stream) = loopback().await;
        let honest_node = node.clone();
        let server = tokio::spawn(async move {
            NoiseFramed::accept(server_stream, &honest_node, test_policy()).await
        });

        client_stream.write_all(&NOISE_MAGIC).await.unwrap();
        client_stream
            .write_all(&PROTO_VERSION.to_le_bytes())
            .await
            .unwrap();
        client_stream
            .write_all(&[NoisePattern::Ik.to_wire()])
            .await
            .unwrap();
        let mut handshake = Builder::new(NOISE_PARAMS_IK.parse().unwrap())
            .prologue(&build_prologue(PROTO_VERSION, NoisePattern::Ik))
            .unwrap()
            .local_private_key(&client.to_scalar_bytes())
            .unwrap()
            .remote_public_key(&node_public)
            .unwrap()
            .build_initiator()
            .unwrap();
        let hello = encode_client_hello(
            &client.verifying_key().to_bytes(),
            None,
            None,
            SessionRole::Messages,
        )
        .unwrap();
        let mut buffer = vec![0u8; NOISE_MAX_MESSAGE_LEN];
        let len = handshake.write_message(&hello, &mut buffer).unwrap();
        let recorded_msg1 = buffer[..len].to_vec();
        write_handshake_message(&mut client_stream, &recorded_msg1)
            .await
            .unwrap();

        let response = read_handshake_message(&mut client_stream).await.unwrap();
        let mut scratch = vec![0u8; NOISE_MAX_MESSAGE_LEN];
        handshake.read_message(&response, &mut scratch).unwrap();
        let mut client_transport = handshake.into_transport_mode().unwrap();
        let (_server_conn, _identity) = server.await.unwrap().unwrap();

        // Кадр данных честной сессии, как его увидел бы наблюдатель.
        let mut payload = Vec::new();
        payload.extend_from_slice(&4u32.to_le_bytes());
        payload.extend_from_slice(b"ping");
        let len = client_transport
            .write_message(&payload, &mut scratch)
            .unwrap();
        let recorded_data = scratch[..len].to_vec();

        // 2. Реплей на свежее соединение: те же байты хендшейка и данных.
        let (replay_server_stream, mut attacker_stream) = loopback().await;
        let replay_node = node.clone();
        let replay_server = tokio::spawn(async move {
            let (mut conn, _) =
                NoiseFramed::accept(replay_server_stream, &replay_node, test_policy()).await?;
            // Единственный интересный вопрос: примет ли нода переигранные
            // данные.
            conn.next_frame().await.map_err(anyhow::Error::from)
        });

        attacker_stream.write_all(&NOISE_MAGIC).await.unwrap();
        attacker_stream
            .write_all(&PROTO_VERSION.to_le_bytes())
            .await
            .unwrap();
        attacker_stream
            .write_all(&[NoisePattern::Ik.to_wire()])
            .await
            .unwrap();
        write_handshake_message(&mut attacker_stream, &recorded_msg1)
            .await
            .unwrap();
        let _replayed_response = read_handshake_message(&mut attacker_stream).await.unwrap();
        write_handshake_message(&mut attacker_stream, &recorded_data)
            .await
            .unwrap();

        let err = replay_server
            .await
            .unwrap()
            .map(|_| ())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("decrypt"),
            "replayed data must not decrypt, got: {err}"
        );
    }

    /// Источник ключа — наблюдаемая величина: пин, файл и «сгенерирован»
    /// должны различаться, потому что третий случай на живой ноде авария.
    #[test]
    fn node_key_source_is_reported() {
        let dir = std::env::temp_dir().join(format!(
            "trust_message_tcp_nodekey_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = dir.to_string_lossy().into_owned();

        // Файла нет — ключ рождается здесь.
        let generated = NodeIdentity::load_or_generate(&path, None).unwrap();
        assert_eq!(generated.source(), NodeKeySource::Generated);

        // Второй старт на том же томе обязан взять тот же ключ: иначе
        // рестарт отрезал бы всех клиентов.
        let reloaded = NodeIdentity::load_or_generate(&path, None).unwrap();
        assert_eq!(reloaded.source(), NodeKeySource::File);
        assert_eq!(reloaded.public(), generated.public());

        // Пин перекрывает файл.
        let pinned = NodeIdentity::load_or_generate(&path, Some(&hex::encode([3u8; 32]))).unwrap();
        assert_eq!(pinned.source(), NodeKeySource::Configured);
        assert_ne!(pinned.public(), generated.public());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Секрет из hex даёт ту же identity, что и seed, и ничего не пишет на
    /// диск: этим путём пин сверяется снаружи.
    #[test]
    fn secret_hex_yields_the_same_identity() {
        let seed = [5u8; 32];
        let from_hex = NodeIdentity::from_secret_hex(
            &format!(" {}\n", hex::encode(seed)),
            NodeKeySource::File,
        )
        .unwrap();
        let from_seed = NodeIdentity::from_seed(seed, NodeKeySource::File);
        assert_eq!(from_hex.public(), from_seed.public());
        assert_eq!(from_hex.identity_public(), from_seed.identity_public());
        assert_eq!(from_hex.source(), NodeKeySource::File);

        assert!(NodeIdentity::from_secret_hex("zz", NodeKeySource::File).is_err());
        assert!(
            NodeIdentity::from_secret_hex(&hex::encode([1u8; 16]), NodeKeySource::File).is_err()
        );
    }

    /// Сгенерированный ключ ложится на диск с правами 0600: файл, который
    /// может прочитать кто-то ещё, позволяет выдавать себя за ноду.
    #[cfg(unix)]
    #[test]
    fn generated_node_key_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "trust_message_tcp_nodekey_perm_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = dir.to_string_lossy().into_owned();
        let _identity = NodeIdentity::load_or_generate(&path, None).unwrap();

        let mode = std::fs::metadata(dir.join("node_identity_key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "node key must not be readable by others");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Битый файл — это отказ старта, а не тихая генерация нового ключа:
    /// молчаливая подмена отрезала бы всех клиентов без единого сигнала.
    #[test]
    fn malformed_node_key_file_fails_startup() {
        let dir = std::env::temp_dir().join(format!(
            "trust_message_tcp_nodekey_bad_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("node_identity_key"), "not-a-key").unwrap();

        let result = NodeIdentity::load_or_generate(&dir.to_string_lossy(), None);
        assert!(
            result.map(|_| ()).is_err(),
            "malformed key must not be ignored"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Подпись снапшота проверяется тем же ключом, что виден клиенту, и
    /// домен подписи прибит к содержимому: та же строка без домена не
    /// проверяется.
    #[test]
    fn server_config_signature_is_domain_separated() {
        use ed25519_dalek::{Signature, Verifier};

        let node = NodeIdentity::from_seed([21u8; 32], NodeKeySource::Configured);
        let payload = b"snapshot-bytes";
        let signature = Signature::from_bytes(&node.sign_server_config(payload));
        let verifying = VerifyingKey::from_bytes(&node.identity_public()).unwrap();

        let mut domained = SERVER_CONFIG_SIGNING_DOMAIN.to_vec();
        domained.extend_from_slice(payload);
        assert!(verifying.verify(&domained, &signature).is_ok());
        assert!(
            verifying.verify(payload, &signature).is_err(),
            "подпись без домена не должна проверяться — иначе её можно предъявить в другом контексте"
        );
    }

    /// Кодировки точек малого порядка — на кривой, на twist'е и в
    /// неканонической записи.
    const LOW_ORDER_HEX: [&str; 8] = [
        // u = 0 (сюда же конвертируется нейтральный элемент Ed25519)
        "0000000000000000000000000000000000000000000000000000000000000000",
        // u = 1
        "0100000000000000000000000000000000000000000000000000000000000000",
        // точки порядка 8
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        // u = p − 1
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        // u = p и u = p + 1 — неканонические 0 и 1
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        // u = 0 с выставленным старшим битом: X25519 его игнорирует
        "0000000000000000000000000000000000000000000000000000000000000080",
    ];

    fn low_order_points() -> Vec<[u8; 32]> {
        LOW_ORDER_HEX
            .iter()
            .map(|encoded| hex::decode(encoded).unwrap().try_into().unwrap())
            .collect()
    }

    /// Точки малого порядка распознаются во всех кодировках. Нормальные
    /// ключи проверку проходят.
    #[test]
    fn small_order_x25519_points_are_detected() {
        for (point, encoded) in low_order_points().iter().zip(LOW_ORDER_HEX) {
            assert!(is_small_order_x25519(point), "{encoded} has small order");
        }

        assert!(!is_small_order_x25519(&node().public()));
        for seed in [1u8, 42, 200] {
            let honest = client_key(seed).verifying_key().to_montgomery().to_bytes();
            assert!(!is_small_order_x25519(&honest));
        }
    }

    /// Нейтральный элемент Ed25519 (`01 00…00`) — валидная кодировка точки,
    /// и `VerifyingKey::from_bytes` его принимает. Его X25519-образ u = 0,
    /// DH с ним — нули при любом секрете, а snow нулевой выход не отвергает.
    /// Поэтому «войти» таким `user_id` может кто угодно без единого секрета:
    /// инициатор ниже не знает никакого секретного ключа своего статика.
    #[tokio::test]
    async fn small_order_identity_cannot_open_a_session() {
        let node = node();
        let node_public = node.public();
        let mut identity_element = [0u8; 32];
        identity_element[0] = 1;
        assert!(
            VerifyingKey::from_bytes(&identity_element).is_ok(),
            "ключ малого порядка обязан проходить разбор, иначе тест ничего не проверяет"
        );

        let (server_stream, mut client_stream) = loopback().await;
        let server =
            tokio::spawn(
                async move { NoiseFramed::accept(server_stream, &node, test_policy()).await },
            );

        write_client_prologue(&mut client_stream, NoisePattern::Ik)
            .await
            .unwrap();
        let mut handshake = Builder::with_resolver(
            NOISE_PARAMS_IK.parse().unwrap(),
            Box::new(forged_static::Resolver),
        )
        .prologue(&build_prologue(PROTO_VERSION, NoisePattern::Ik))
        .unwrap()
        .local_private_key(&forged_static::MARKER)
        .unwrap()
        .remote_public_key(&node_public)
        .unwrap()
        .build_initiator()
        .unwrap();
        let hello =
            encode_client_hello(&identity_element, None, None, SessionRole::Messages).unwrap();
        let mut message = vec![0u8; NOISE_MAX_MESSAGE_LEN];
        let len = handshake.write_message(&hello, &mut message).unwrap();
        write_handshake_message(&mut client_stream, &message[..len])
            .await
            .unwrap();

        // Именно этот отказ, а не любой: ошибка расшифровки значила бы, что
        // подделка статика не сработала и тест ничего не доказывает.
        let err = server.await.unwrap().map(|_| ()).unwrap_err().to_string();
        assert!(
            err.contains("small order"),
            "weak identity must be refused, got: {err}"
        );
    }

    /// Центральная сверка identity, путь IK: клиент проходит хендшейк своим
    /// статиком, а в hello заявляет чужой `user_id`. Статик доказан DH, а
    /// заявка — нет, и нода обязана отказать именно по несовпадению: без
    /// этой сверки сессию от имени любого пользователя открыл бы кто угодно.
    #[tokio::test]
    async fn ik_login_under_a_foreign_identity_is_refused() {
        let node = node();
        let node_public = node.public();
        let attacker = client_key(21);
        let victim_id = client_key(22).verifying_key().to_bytes();

        let (server_stream, mut client_stream) = loopback().await;
        let server =
            tokio::spawn(
                async move { NoiseFramed::accept(server_stream, &node, test_policy()).await },
            );

        // msg2 нода пишет до сверки, поэтому сам хендшейк у клиента
        // сходится; отказ виден только на стороне ноды.
        NoiseFramed::<TcpStream>::connect_ik(
            &mut client_stream,
            &node_public,
            &attacker.to_scalar_bytes(),
            &victim_id,
            None,
            None,
            SessionRole::Messages,
        )
        .await
        .expect("handshake itself completes on the client side");

        let err = server.await.unwrap().map(|_| ()).unwrap_err().to_string();
        assert!(
            err.contains("client identity key does not match the authenticated noise static key"),
            "foreign identity must be refused as a mismatch, got: {err}"
        );
    }

    /// Та же сверка на пути XX: статик и заявка едут в msg3, и чужой
    /// `user_id` в ней отвергается так же, как в IK.
    #[tokio::test]
    async fn xx_login_under_a_foreign_identity_is_refused() {
        let node = node();
        let attacker = client_key(23);
        let victim_id = client_key(24).verifying_key().to_bytes();

        let (server_stream, mut client_stream) = loopback().await;
        let server =
            tokio::spawn(
                async move { NoiseFramed::accept(server_stream, &node, test_policy()).await },
            );

        write_client_prologue(&mut client_stream, NoisePattern::Xx)
            .await
            .unwrap();
        let mut handshake = Builder::new(NOISE_PARAMS_XX.parse().unwrap())
            .prologue(&build_prologue(PROTO_VERSION, NoisePattern::Xx))
            .unwrap()
            .local_private_key(&attacker.to_scalar_bytes())
            .unwrap()
            .build_initiator()
            .unwrap();
        let mut message = vec![0u8; NOISE_MAX_MESSAGE_LEN];
        let mut payload = vec![0u8; NOISE_MAX_MESSAGE_LEN];

        let len = handshake.write_message(&[], &mut message).unwrap();
        write_handshake_message(&mut client_stream, &message[..len])
            .await
            .unwrap();
        let response = read_handshake_message(&mut client_stream).await.unwrap();
        handshake.read_message(&response, &mut payload).unwrap();

        let hello = encode_client_hello(&victim_id, None, None, SessionRole::Messages).unwrap();
        let len = handshake.write_message(&hello, &mut message).unwrap();
        write_handshake_message(&mut client_stream, &message[..len])
            .await
            .unwrap();

        let err = server.await.unwrap().map(|_| ()).unwrap_err().to_string();
        assert!(
            err.contains("client identity key does not match the authenticated noise static key"),
            "foreign identity must be refused as a mismatch, got: {err}"
        );
    }

    /// Делегированный вход: сертификат настоящий и действующий, но выписан
    /// на другой транспортный ключ, чем тот, которым пройден хендшейк.
    /// Сертификат — не предъявительский токен: без секрета его
    /// `transport_key` сессию он не открывает.
    #[tokio::test]
    async fn certificate_for_another_transport_key_is_refused() {
        const DEVICE: DeviceId = 7;
        let node = node();
        let node_public = node.public();
        let account = client_key(25);
        let account_id = account.verifying_key().to_bytes();
        // Ключ устройства, которому выписан сертификат, и ключ того, кто
        // сертификат предъявляет: оба настоящие X25519-пары, но разные.
        let device_public = client_key(26).verifying_key().to_montgomery().to_bytes();
        let bearer = client_key(27);

        let now = unix_now_secs();
        let (not_before, not_after) = (now - 10, now + 3600);
        let signing_key = [0x33u8; 32];
        let scope = crate::wire::DeviceCertScope::Send as u32;
        let signed = device_cert::signed_bytes(
            &account_id,
            DEVICE,
            &device_public,
            &signing_key,
            scope,
            not_before,
            not_after,
        );
        let cert = crate::wire::DeviceCertificate {
            transport_key: device_public.to_vec(),
            signing_key: signing_key.to_vec(),
            scope,
            not_before,
            not_after,
            signature: account.sign(&signed).to_bytes().to_vec(),
            device_id: u32::from(DEVICE),
        };

        let (server_stream, mut client_stream) = loopback().await;
        let server =
            tokio::spawn(
                async move { NoiseFramed::accept(server_stream, &node, test_policy()).await },
            );

        NoiseFramed::<TcpStream>::connect_ik(
            &mut client_stream,
            &node_public,
            &bearer.to_scalar_bytes(),
            &account_id,
            Some(DEVICE),
            Some(cert),
            SessionRole::Messages,
        )
        .await
        .expect("handshake itself completes on the client side");

        let err = server.await.unwrap().map(|_| ()).unwrap_err().to_string();
        assert!(
            err.contains("device certificate does not match the authenticated noise static key"),
            "a certificate presented with a foreign static must be refused, got: {err}"
        );
    }

    /// Подставная нода без единого секрета: её статик — точка u = 0, и DH с
    /// ним даёт нули у обеих сторон. Отрабатывает роль респондера и
    /// возвращает hello клиента, если тот его прислал.
    async fn forged_node(mut stream: TcpStream) -> Result<Vec<u8>> {
        let mut prologue = [0u8; NOISE_MAGIC.len() + 3];
        stream.read_exact(&mut prologue).await?;
        let pattern = NoisePattern::from_wire(prologue[prologue.len() - 1])?;

        let mut handshake =
            Builder::with_resolver(pattern.params().parse()?, Box::new(forged_static::Resolver))
                .prologue(&prologue)
                .map_err(|err| anyhow::anyhow!("prologue: {err}"))?
                .local_private_key(&forged_static::MARKER)
                .map_err(|err| anyhow::anyhow!("static: {err}"))?
                .build_responder()
                .map_err(|err| anyhow::anyhow!("responder: {err}"))?;
        let mut payload = vec![0u8; NOISE_MAX_MESSAGE_LEN];
        let mut response = vec![0u8; NOISE_MAX_MESSAGE_LEN];

        let message = read_handshake_message(&mut stream).await?;
        let mut hello_len = handshake
            .read_message(&message, &mut payload)
            .map_err(|err| anyhow::anyhow!("message 1: {err}"))?;
        let len = handshake
            .write_message(&[], &mut response)
            .map_err(|err| anyhow::anyhow!("message 2: {err}"))?;
        write_handshake_message(&mut stream, &response[..len]).await?;

        if matches!(pattern, NoisePattern::Xx) {
            let message = read_handshake_message(&mut stream).await?;
            hello_len = handshake
                .read_message(&message, &mut payload)
                .map_err(|err| anyhow::anyhow!("message 3: {err}"))?;
        }
        Ok(payload[..hello_len].to_vec())
    }

    /// Клиент с пином обязан отвергнуть статик ноды малого порядка до
    /// первого байта. DH с такой точкой не зависит ни от чьего секрета,
    /// поэтому «нодой» для такого пина становится кто угодно: подставной
    /// респондер ниже не знает ни одного секрета, и без проверки клиент
    /// отдал бы ему свой `user_id` и открыл с ним сессию.
    #[tokio::test]
    async fn pinned_small_order_node_key_is_refused_by_the_client() {
        for node_public in low_order_points() {
            let (server_stream, client_stream) = loopback().await;
            let forged = tokio::spawn(forged_node(server_stream));

            let err = NoiseFramed::connect(
                client_stream,
                &node_public,
                &client_key(31),
                Some(1),
                TEST_TIMEOUT,
                TEST_FRAME_MAX,
            )
            .await
            .map(|_| ())
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("small order"),
                "pin {} must be refused, got: {err}",
                hex::encode(node_public)
            );
            assert!(
                forged.await.unwrap().is_err(),
                "client must not send anything to a node pinned by {}",
                hex::encode(node_public)
            );
        }
    }

    /// Первый контакт: нода предъявляет статик малого порядка. Клиент
    /// обязан отказаться сам, до колбэка: вопрос «доверять ли этому
    /// ключу» к такому ключу неприменим, а принятый однажды, он пускал бы
    /// к клиенту кого угодно при каждом следующем подключении. msg3 с
    /// identity клиента при этом не уходит.
    #[tokio::test]
    async fn tofu_small_order_node_key_is_refused_before_the_decision() {
        let (server_stream, client_stream) = loopback().await;
        let forged = tokio::spawn(forged_node(server_stream));

        let mut asked = false;
        let err = NoiseFramed::connect_unpinned(
            client_stream,
            &client_key(32),
            Some(1),
            TEST_TIMEOUT,
            TEST_FRAME_MAX,
            |_| {
                asked = true;
                true
            },
        )
        .await
        .map(|_| ())
        .unwrap_err()
        .to_string();

        assert!(
            err.contains("small order"),
            "node key must be refused, got: {err}"
        );
        assert!(!asked, "the trust decision must not be offered such a key");
        assert!(
            forged.await.unwrap().is_err(),
            "client identity must not reach a node with a small-order static"
        );
    }

    /// Инициатор, чей статик — точка u = 0 без секрета: DH со статиком
    /// возвращает нули (ровно то, что получит и нода), эфемерал — честный.
    mod forged_static {
        use snow::params::{CipherChoice, DHChoice, HashChoice};
        use snow::resolvers::{CryptoResolver, DefaultResolver};
        use snow::types::{Cipher, Dh, Hash, Random};

        /// «Секрет», по которому подделка узнаёт статик.
        pub const MARKER: [u8; 32] = [0xA5; 32];
        const LOW_ORDER_PUBLIC: [u8; 32] = [0u8; 32];

        pub struct Resolver;

        impl CryptoResolver for Resolver {
            fn resolve_rng(&self) -> Option<Box<dyn Random>> {
                DefaultResolver.resolve_rng()
            }

            fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
                Some(Box::new(ForgedDh {
                    inner: DefaultResolver.resolve_dh(choice)?,
                    forged: false,
                }))
            }

            fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn Hash>> {
                DefaultResolver.resolve_hash(choice)
            }

            fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
                DefaultResolver.resolve_cipher(choice)
            }
        }

        struct ForgedDh {
            inner: Box<dyn Dh>,
            forged: bool,
        }

        impl Dh for ForgedDh {
            fn name(&self) -> &'static str {
                self.inner.name()
            }

            fn pub_len(&self) -> usize {
                self.inner.pub_len()
            }

            fn priv_len(&self) -> usize {
                self.inner.priv_len()
            }

            fn set(&mut self, privkey: &[u8]) {
                self.forged = privkey == MARKER;
                if !self.forged {
                    self.inner.set(privkey);
                }
            }

            fn generate(&mut self, rng: &mut dyn Random) -> Result<(), snow::Error> {
                self.forged = false;
                self.inner.generate(rng)
            }

            fn pubkey(&self) -> &[u8] {
                if self.forged {
                    &LOW_ORDER_PUBLIC
                } else {
                    self.inner.pubkey()
                }
            }

            fn privkey(&self) -> &[u8] {
                if self.forged {
                    &MARKER
                } else {
                    self.inner.privkey()
                }
            }

            fn dh(&self, pubkey: &[u8], out: &mut [u8]) -> Result<(), snow::Error> {
                if self.forged {
                    out[..32].fill(0);
                    Ok(())
                } else {
                    self.inner.dh(pubkey, out)
                }
            }
        }
    }

    /// Ключ ноды создаётся сразу с 0600 и никогда не перезаписывается:
    /// файл, появившийся после проверки существования, — отказ старта, а не
    /// подмена ключа, к которому уже могли запиниться клиенты.
    #[test]
    fn secret_file_is_created_owner_only_and_never_overwritten() {
        let dir = std::env::temp_dir().join(format!(
            "trust_message_tcp_secret_file_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("node_identity_key");

        write_new_secret_file(&path, b"first").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "secret must be owner-only from creation");
        }

        let err = write_new_secret_file(&path, b"second").unwrap_err();
        assert!(
            err.root_cause()
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::AlreadyExists),
            "unexpected error: {err:#}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"first");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
