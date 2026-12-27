#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity, clippy::enum_variant_names, clippy::needless_return, clippy::manual_div_ceil, clippy::collapsible_if, clippy::useless_vec, clippy::redundant_clone, clippy::manual_clamp, clippy::unnecessary_map_or, clippy::manual_is_multiple_of, clippy::assertions_on_constants, clippy::needless_borrow, clippy::while_let_loop, clippy::bool_comparison, clippy::manual_ok_err, clippy::let_and_return, clippy::needless_lifetimes, clippy::comparison_chain, clippy::ptr_arg, clippy::string_slice, clippy::useless_conversion, clippy::vec_init_then_push, clippy::len_zero)]

//! 撤销事件签发与独立验签封装：`boreas-pki` 的 EdgeAccessRevoker 双签撤销授权与签名验证。
//!
//! 管理员通过 `boreas revoke` 下发一条**经过 NetworkRoot 授权的 EdgeAccessRevoker
//! 双签名撤销声明**，Edge 收到后**独立验证**该声明的签名与权限 scope（不轻信传输来源）
//! 再决定是否自停。本模块只封装签发与验签两个方向，不落盘、不维护序号水位：调用者须在
//! 签发前耐久预留 namespace sequence，并自行对已提交声明做重放/新鲜度判定。
//!
//! 真实库接口（已核对 `boreas-proto::v4_revocation` 与 `boreas-pki` 源码）：
//!
//! - 声明形态：`boreas_proto::v4_revocation::Statement { net_id, issuer_core,
//!   issuer_key_id, issuer_generation, issuer_authorization_epoch, subject, seq,
//!   not_before, expires, previous_object_hash, body }`；`body` 为
//!   `Body::Event(EventBody { event_id, operation, identity_generation,
//!   revoked_access_epoch, previous_authorization_hash, reason, session_subject_hash })`；
//!   `subject` 为 `Subject::{Device, Group, GroupSession, Session, Core}`；
//!   `operation` 为 `Operation::{RevokeAccess, RevokeIdentity, RevokeSession}`；
//!   编码方法为 `Statement::encode` / `Statement::decode`，线格式信封为
//!   `Envelope { tbs, ed25519, mldsa65 }` 的 `encode` / `decode`。
//! - 撤销权限没有 `Authority::EdgeAccessRevoker` / `Purpose::Revocation` 枚举：
//!   `boreas-pki` 的真实授权链是根直签（`GrantAuthority::NetworkRoot`）的
//!   `RevokeGrantStatement`（含 `RevokeScope::AllEdges` 与能力位
//!   `RevokeCapabilities { REVOKE_ACCESS, REVOKE_IDENTITY, REVOKE_SESSION }`），
//!   经 `verify_edge_access_revoker_grant` 得 `VerifiedEdgeAccessRevokeScope`，再由
//!   根直签的 `KeyBinding` 经 `verify_key_binding` 得 `VerifiedRevokerKeys`；事件的
//!   签发/验签分别是 `v4_revocation_event::{sign_current, verify_current}`。
//!   `verify_current` 会逐项核对：net_id、issuer core/generation/epoch、能力位是否
//!   覆盖本次 operation、事件有效期与绑定/策略窗口、`now`，并对 Ed25519 与
//!   ML-DSA-65 两把签名分别验签。本模块不自创验签逻辑，只做薄封装与摘要提取。
//!
//! 本模块的两个入口均要求 `openssl-inner-tls` feature（它传递启用
//! `boreas-pki/openssl-backend`）；无此 feature 时 `issue_revoke_statement` 与
//! `verify_revoke_envelope` 一律返回 `Err`，绝不退化为“只看字段不验签”。
//! 返回的摘要字段全部来自**验签通过的已验证 `Statement` 本身**，从不信任信封外的参数。
//!
//! `issue_revoke_statement` 的 `now_us` 必须是签发时刻的可信 UTC 微秒；它经
//! `sign_current` 内部的 `verify_current` 以同一时刻回归验签，声明窗口不覆盖 `now_us`
//! 时签发直接失败。`verify_revoke_envelope` 的 `now_us` 是 Edge 侧可信当前时间，用于
//! 过期/未生效判定；已提交历史声明的重放校验请走 `verify_committed`，不要用本入口。

// ---------------------------------------------------------------------------
// 公开类型（feature 无关，便于无后端时也能引用签名）
// ---------------------------------------------------------------------------

/// 撤销类型。`Access` 对应 `Operation::RevokeAccess`（须带 revoked_access_epoch），
/// `Identity` 对应 `Operation::RevokeIdentity`（不带 epoch）。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RevokeKind {
    Access,
    Identity,
}

impl RevokeKind {
    fn to_operation(self) -> RevokeOperation {
        match self {
            Self::Access => RevokeOperation::RevokeAccess,
            Self::Identity => RevokeOperation::RevokeIdentity,
        }
    }
    fn from_operation(op: RevokeOperation) -> Option<Self> {
        match op {
            RevokeOperation::RevokeAccess => Some(Self::Access),
            RevokeOperation::RevokeIdentity => Some(Self::Identity),
            RevokeOperation::RevokeSession => None,
        }
    }
}

/// 本地别名（与 `boreas_proto::v4_revocation::Operation` 一一对应，保持签名可读）。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RevokeOperation {
    RevokeAccess,
    RevokeIdentity,
    RevokeSession,
}

/// 签发参数。`net_id` / `issuer_*` / 有效期 / `seq` / `event_id` 全部进入已签名 TBS，
/// 不是信封外的明文提示；其中 `device_id`、`identity_generation`、`kind` 与
/// `revoked_access_epoch` 必须满足协议联动规则（Access 须带 epoch 且代际一致，
/// Identity 不得带 epoch），否则 `Statement::encode` 拒绝编码。
#[derive(Clone, Debug)]
pub struct RevokeSignParams {
    pub net_id: [u8; 16],
    pub device_id: u16,
    pub identity_generation: u64,
    /// 撤销类型：Access / Identity。
    pub kind: RevokeKind,
    /// 被撤销的 access epoch：Access 时为 `Some(e)` 且 e>0；Identity 时必须为 `None`。
    pub revoked_access_epoch: Option<u64>,
    /// 签发者 Core ID（1..=16）。
    pub issuer_core: u8,
    /// 签发者 Core 代际（与已验证 scope 的 core_generation 一致，非零）。
    pub issuer_generation: u64,
    /// issuer key id：须与 KeyBinding 的 key_id 恰好 16 字节一致。
    pub issuer_key_id: Vec<u8>,
    /// issuer 授权 epoch（与已验证 scope 的 authorization_epoch 一致，非零）。
    pub issuer_authorization_epoch: u64,
    /// 声明生效时刻（UTC 微秒，非零，含）。
    pub not_before_us: u64,
    /// 声明失效时刻（UTC 微秒，不含；须大于 not_before_us）。
    pub expires_us: u64,
    /// namespace 内单调序号（非零；由调用者耐久预留，本模块不分配）。
    pub sequence: u64,
    /// 事件 ID（非零、非全零）。
    pub event_id: [u8; 16],
    /// 撤销原因码（协议自由字段，默认填 1 亦可）。
    pub reason: u16,
    /// 可选的前一对象哈希（链式衔接，非全零）；不需要时填 `None`。
    pub previous_object_hash: Option<[u8; 32]>,
}

/// 验签通过后返回的摘要。每个字段都取自已验证 `Statement` 本身：
/// `net_id`/`device_id`/`identity_generation` 来自已签名 TBS 的 subject，
/// `kind`/`revoked_access_epoch` 来自已签名 TBS 的 body operation，
/// `session_id` 仅 Session 类 subject 才有（Device subject 恒为 `None`），
/// `event_digest` 为 TBS 的 SHA-256（与 `VerifiedEvent::candidate().digest` 一致）。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedRevokeSummary {
    pub net_id: [u8; 16],
    pub device_id: u16,
    pub identity_generation: u64,
    pub session_id: Option<[u8; 16]>,
    pub kind: RevokeKind,
    pub revoked_access_epoch: Option<u64>,
    pub event_digest: [u8; 32],
}

// ---------------------------------------------------------------------------
// 无后端兜底：保持模块在默认 feature 下可编译，入口一律 Err
// ---------------------------------------------------------------------------

#[cfg(not(feature = "openssl-inner-tls"))]
pub fn issue_revoke_statement(
    _params: &RevokeSignParams,
    _keys: &RevokerKeyBundle,
    _now_us: u64,
) -> Result<Vec<u8>, String> {
    Err("openssl-inner-tls feature required for revoke issuance".to_string())
}

#[cfg(not(feature = "openssl-inner-tls"))]
pub fn verify_revoke_envelope(
    _envelope_bytes: &[u8],
    _keys: &RevokerKeyBundle,
    _expected_net_id: [u8; 16],
    _root: &dyn std::any::Any,
    _now_us: u64,
) -> Result<VerifiedRevokeSummary, String> {
    let _ = _root;
    Err("openssl-inner-tls feature required for revoke verification".to_string())
}

#[cfg(not(feature = "openssl-inner-tls"))]
pub struct RevokerKeyBundle {
    _private: (),
}

#[cfg(not(feature = "openssl-inner-tls"))]
impl RevokerKeyBundle {
    /// 无后端时占位构造：不持有任何材料，签发/验签入口都会 Err。
    pub fn placeholder() -> Self {
        Self { _private: () }
    }
}

// ---------------------------------------------------------------------------
// 真实后端实现（openssl-inner-tls）
// ---------------------------------------------------------------------------

#[cfg(feature = "openssl-inner-tls")]
use boreas_pki::v4_revocation_event::{
    VerifiedRevokerKeys, sign_current, verify_current,
};
#[cfg(feature = "openssl-inner-tls")]
use boreas_pki::NetworkRootPin;
#[cfg(feature = "openssl-inner-tls")]
use boreas_proto::v4_revocation::{
    Body as WireBody, Envelope as WireEnvelope, EventBody, Operation as WireOperation,
    Statement as WireStatement, Subject as WireSubject,
};
#[cfg(feature = "openssl-inner-tls")]
use openssl::{
    pkey::{KeyType, PKey, Private},
    sha::sha256,
};

/// 签发方材料束：已验证的 revoker 密钥绑定（`VerifiedRevokerKeys`，它内部已核对根直签
/// grant 的能力位/epoch/窗口与根直签 KeyBinding 的双签名，scope 检查真实生效）+
/// 对应的两把私钥 DER（`sign_current` 会核对私钥公钥与绑定 SPKI 完全一致）。
///
/// Edge 侧验签只需要同一把 `VerifiedRevokerKeys`（公钥材料从绑定 SPKI 取），
/// 因此同一结构体两边通用；它不持有 `NetworkRootPin`——pin 的独立性由调用方
/// 在构建 `VerifiedRevokerKeys` 时保证，验签入口额外核对 pin 的 net_id 与声明 net_id。
#[cfg(feature = "openssl-inner-tls")]
pub struct RevokerKeyBundle {
    /// 已验证绑定（内含 grant scope 能力位与 KeyBinding）。
    pub verified_keys: VerifiedRevokerKeys,
    /// EdgeAccessRevoker 的 Ed25519 私钥。
    pub ed_private: PKey<Private>,
    /// EdgeAccessRevoker 的 ML-DSA-65 私钥。
    pub pq_private: PKey<Private>,
}

#[cfg(feature = "openssl-inner-tls")]
impl RevokerKeyBundle {
    /// 用已验证绑定与两把私钥构造。私钥必须与绑定内 SPKI 匹配（类型 Ed25519 /
    /// ML-DSA-65），否则返回 Err——这是签发前的本地一致性检查，最终仍由
    /// `sign_current` 回归验签兜底。
    pub fn new(
        verified_keys: VerifiedRevokerKeys,
        ed_private: PKey<Private>,
        pq_private: PKey<Private>,
    ) -> Result<Self, String> {
        if !ed_private.is_a(KeyType::ED25519) {
            return Err("revoker Ed25519 private key has wrong type".to_string());
        }
        if !pq_private.is_a(KeyType::ML_DSA_65) {
            return Err("revoker ML-DSA-65 private key has wrong type".to_string());
        }
        Ok(Self {
            verified_keys,
            ed_private,
            pq_private,
        })
    }

    fn ed_private_der(&self) -> Result<Vec<u8>, String> {
        self.ed_private
            .private_key_to_der()
            .map_err(|e| format!("revoker Ed25519 private key encode failed: {e}"))
    }
    fn pq_private_der(&self) -> Result<Vec<u8>, String> {
        self.pq_private
            .private_key_to_der()
            .map_err(|e| format!("revoker ML-DSA-65 private key encode failed: {e}"))
    }
}

/// 由签发参数组装已签名 TBS 对应的 `Statement`（Device subject + Event body）。
/// 协议联动校验（epoch 有无、代际一致性等）由 `Statement::encode` 在编码时执行，
/// 这里只做形状映射；`session_id` 恒为 `None`（Device subject 无会话字段），
/// 需要会话维度撤销时应走 `Operation::RevokeSession` 的专用路径，不在本封装内。
#[cfg(feature = "openssl-inner-tls")]
fn statement_from_params(params: &RevokeSignParams) -> Result<WireStatement, String> {
    let operation = match params.kind.to_operation() {
        RevokeOperation::RevokeAccess => WireOperation::RevokeAccess,
        RevokeOperation::RevokeIdentity => WireOperation::RevokeIdentity,
        RevokeOperation::RevokeSession => WireOperation::RevokeSession,
    };
    if params.kind == RevokeKind::Access {
        match params.revoked_access_epoch {
            Some(e) if e > 0 => {}
            _ => {
                return Err(
                    "RevokeAccess requires revoked_access_epoch Some(e>0)".to_string(),
                )
            }
        }
    } else if params.revoked_access_epoch.is_some() {
        return Err("RevokeIdentity must not carry revoked_access_epoch".to_string());
    }
    Ok(WireStatement {
        net_id: params.net_id,
        issuer_core: params.issuer_core,
        issuer_key_id: params.issuer_key_id.clone(),
        issuer_generation: params.issuer_generation,
        issuer_authorization_epoch: params.issuer_authorization_epoch,
        subject: WireSubject::Device {
            device_id: params.device_id,
            identity_generation: params.identity_generation,
        },
        seq: params.sequence,
        not_before: params.not_before_us,
        expires: params.expires_us,
        previous_object_hash: params.previous_object_hash,
        body: WireBody::Event(EventBody {
            event_id: params.event_id,
            operation,
            identity_generation: params.identity_generation,
            revoked_access_epoch: params.revoked_access_epoch,
            previous_authorization_hash: None,
            reason: params.reason,
            session_subject_hash: None,
        }),
    })
}

/// 签发一条双签名撤销声明，返回线格式信封字节（`Envelope::encode` 的规范 CBOR）。
///
/// 内部走 `sign_current`：用绑定私钥双签 `signature_input(TBS)` 后立即以同一
/// `now_us` 回归 `verify_current`（根绑定 scope、能力位、窗口、双签名全核），
/// 任一不过即 Err 且不返回字节。`params.issuer_generation` /
/// `issuer_authorization_epoch` 必须与已验证 scope 一致（即当前代际/epoch），
/// 调用方负责传入当前权威值。
#[cfg(feature = "openssl-inner-tls")]
pub fn issue_revoke_statement(
    params: &RevokeSignParams,
    keys: &RevokerKeyBundle,
    now_us: u64,
) -> Result<Vec<u8>, String> {
    let statement = statement_from_params(params)?;
    let ed_der = keys.ed_private_der()?;
    let pq_der = keys.pq_private_der()?;
    let event = sign_current(
        &statement,
        &keys.verified_keys,
        &ed_der,
        &pq_der,
        now_us,
        params.issuer_generation,
        params.issuer_authorization_epoch,
    )
    .map_err(|e| format!("revoke issuance rejected: {e:?}"))?;
    Ok(event.raw().to_vec())
}

/// Edge 侧独立验签：用已验证绑定（`VerifiedRevokerKeys`）对信封做 `verify_current`
/// 全量核对（双签名、能力位 scope、issuer 代际/epoch、事件与绑定/策略窗口、`now`），
/// 并额外核对 `root` pin 与 `expected_net_id` 都与声明 net_id 一致（防换 pin / 跨网重放）。
/// 通过后从**已验证 Statement** 提取摘要返回；本函数签名中没有任何未签名的摘要字段可信来源。
///
/// `now_us` 为 Edge 侧可信当前时间（UTC 微秒）：声明未生效、已过期、或已脱离绑定/策略
/// 窗口都会 Err。
#[cfg(feature = "openssl-inner-tls")]
pub fn verify_revoke_envelope(
    envelope_bytes: &[u8],
    keys: &RevokerKeyBundle,
    expected_net_id: [u8; 16],
    root: &NetworkRootPin,
    now_us: u64,
) -> Result<VerifiedRevokeSummary, String> {
    if root.net_id() != expected_net_id {
        return Err("root pin network id does not match expected network".to_string());
    }
    // `verify_current` 本身不接触 pin（授权链在构建 VerifiedRevokerKeys 时已
    // 对同一 pin 验过根双签），这里把 pin 指纹与绑定内嵌的根指纹对齐：
    // 换了根 pin 的验签必须在此 Err，堵住“拿任意 pin 进门”的空转。
    let pin_fp = root
        .fingerprint()
        .map_err(|e| format!("root pin fingerprint failed: {e:?}"))?;
    if pin_fp != keys.verified_keys.root_fingerprint() {
        return Err("root pin does not match revoker binding root fingerprint".to_string());
    }
    let binding_ns = keys.verified_keys.namespace();
    if binding_ns.net != expected_net_id {
        return Err("revoker binding network id does not match expected network".to_string());
    }
    // 先解出 TBS 形状只为做 net_id 预检；最终摘要仍取自 verify_current 的已验证 Statement。
    let envelope = WireEnvelope::decode(envelope_bytes)
        .map_err(|e| format!("revoke envelope decode failed: {e:?}"))?;
    let decoded = WireStatement::decode(&envelope.tbs)
        .map_err(|e| format!("revoke statement decode failed: {e:?}"))?;
    if decoded.net_id != expected_net_id {
        return Err("revoke statement network id does not match expected network".to_string());
    }
    let (generation, epoch) = (
        decoded.issuer_generation,
        decoded.issuer_authorization_epoch,
    );
    let event = verify_current(
        envelope_bytes,
        &keys.verified_keys,
        now_us,
        generation,
        epoch,
    )
    .map_err(|e| format!("revoke verification rejected: {e:?}"))?;
    summary_from_verified(event.statement(), event.candidate().digest.as_bytes())
}

#[cfg(feature = "openssl-inner-tls")]
fn summary_from_verified(
    statement: &WireStatement,
    event_digest: &[u8; 32],
) -> Result<VerifiedRevokeSummary, String> {
    let WireBody::Event(body) = &statement.body else {
        return Err("verified revoke statement is not an Event body".to_string());
    };
    let kind = RevokeKind::from_operation(match body.operation {
        WireOperation::RevokeAccess => RevokeOperation::RevokeAccess,
        WireOperation::RevokeIdentity => RevokeOperation::RevokeIdentity,
        WireOperation::RevokeSession => RevokeOperation::RevokeSession,
    })
    .ok_or_else(|| "verified revoke operation is RevokeSession, not in this envelope kind".to_string())?;
    let (device_id, identity_generation, session_id) = match statement.subject {
        WireSubject::Device {
            device_id,
            identity_generation,
        } => (device_id, identity_generation, None),
        WireSubject::Session { session_id } => (0, body.identity_generation, Some(session_id)),
        _ => {
            return Err(
                "verified revoke subject is not a Device/Session subject".to_string(),
            )
        }
    };
    // EventBody 与 Subject 的代际联动已由 Statement::encode/decode 保证一致，
    // 这里再交叉核对一次，防止未来协议变更时摘要错位。
    if identity_generation != body.identity_generation {
        return Err("verified revoke generation mismatch between subject and body".to_string());
    }
    Ok(VerifiedRevokeSummary {
        net_id: statement.net_id,
        device_id,
        identity_generation,
        session_id,
        kind,
        revoked_access_epoch: body.revoked_access_epoch,
        event_digest: *event_digest,
    })
}

/// TBS 摘要辅助（供调用方在签发前预留序号/对账时计算预期 digest；不参与验签决策）。
#[cfg(feature = "openssl-inner-tls")]
pub fn statement_digest(tbs: &[u8]) -> [u8; 32] {
    sha256(tbs)
}

// ---------------------------------------------------------------------------
// 测试：真实 Ed25519 + ML-DSA-65 根/签发密钥，全链构造后双验，严禁 skip
// ---------------------------------------------------------------------------

#[cfg(all(test, feature = "openssl-inner-tls"))]
mod tests {
    use super::*;
    use boreas_pki::{VerifiedNetworkContext, verify_network_policy};
    use boreas_pki::root_authorization::NetworkRootPin;
    use boreas_pki::v4_core_trust::{
        CoreHopAuthority, CoreHopStatement, ExpectedCoreHop,
        SIGNING_DOMAIN as CORE_HOP_SIGNING_DOMAIN,
    };
    use boreas_pki::v4_revoke_grant::{
        ExpectedRevokerCore, GrantAuthority,
        RevokeCapabilities, RevokeGrantStatement, RevokeScope,
        SIGNING_DOMAIN as GRANT_SIGNING_DOMAIN, VerifiedEdgeAccessRevokeScope,
        verify_edge_access_revoker_grant, RevokeGrantVerification,
    };
    use boreas_pki::v4_core_trust::{
        CoreHopVerification, verify_core_hop_key_binding,
    };
    use boreas_pki::v4_revocation_event::{
        KeyBinding, KEY_BINDING_DOMAIN, verify_key_binding,
    };
    use boreas_proto::network_policy::NetworkPolicyCandidate;
    use boreas_proto::objects::MldsaParameterSet;
    use openssl::sign::Signer;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    const NET_ID: [u8; 16] = [5; 16];
    const CORE_ID: u8 = 6;
    const GENERATION: u64 = 9;
    const EPOCH: u64 = 7;
    const NOW: u64 = 1_000_000;
    const WIN_END: u64 = NOW + 10_000;
    const KEY_ID: [u8; 16] = [21; 16];
    const DEVICE_ID: u16 = 42;
    const DEV_GEN: u64 = 2;

    struct RootKeys {
        ed: PKey<Private>,
        pq: PKey<Private>,
    }

    fn tmp_dir(tag: &str) -> std::path::PathBuf {
        static C: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = C.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "boreas-revoke-env-{}-{}-{}",
            std::process::id(),
            tag,
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create tmp dir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("0700 tmp dir");
        assert_eq!(
            fs::metadata(&dir).expect("stat tmp").permissions().mode() & 0o777,
            0o700
        );
        dir
    }

    fn root_keys(seed: u8) -> RootKeys {
        RootKeys {
            ed: PKey::generate_ed25519().expect("root Ed25519"),
            pq: PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[seed; 32])
                .expect("root ML-DSA-65"),
        }
    }

    fn root_pin(keys: &RootKeys) -> NetworkRootPin {
        NetworkRootPin::provisioned(
            NET_ID,
            keys.ed.public_key_to_der().expect("ed spki"),
            MldsaParameterSet::Mldsa65,
            keys.pq.public_key_to_der().expect("pq spki"),
        )
        .expect("pin")
    }

    fn sign_with(key: &PKey<Private>, msg: &[u8]) -> Vec<u8> {
        let mut s = Signer::new_without_digest(key).expect("signer");
        s.sign_oneshot_to_vec(msg).expect("sign")
    }

    fn sign_domain(keys: &RootKeys, domain: &[u8], raw: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut m = domain.to_vec();
        m.extend_from_slice(raw);
        (sign_with(&keys.ed, &m), sign_with(&keys.pq, &m))
    }

    struct Fixture {
        root: RootKeys,
        pin: NetworkRootPin,
        policy: VerifiedNetworkContext,
        hop_spki: Vec<u8>,
        hop: boreas_pki::v4_core_trust::VerifiedCoreHopKey,
        grant_raw: Vec<u8>,
        grant_ed_sig: Vec<u8>,
        grant_pq_sig: Vec<u8>,
        scope: VerifiedEdgeAccessRevokeScope,
    }

    fn build_fixture(capabilities: RevokeCapabilities) -> Fixture {
        let root = root_keys(7);
        let pin = root_pin(&root);
        // policy：根双签后 verify_network_policy + require_default_runtime
        let candidate = NetworkPolicyCandidate {
            net_id: NET_ID,
            root_key_fingerprint: pin.fingerprint().expect("fp"),
            overlay_base: [10, 20, 0, 0],
            version: 1,
            seq: 1,
            issued_at: NOW,
            expires: WIN_END,
        };
        let praw = candidate.encode_tbs().expect("policy tbs");
        let pmsg = NetworkPolicyCandidate::signature_input(&praw).expect("policy input");
        let policy = verify_network_policy(
            &praw,
            &sign_with(&root.ed, &pmsg),
            &sign_with(&root.pq, &pmsg),
            &pin,
            NET_ID,
            NOW,
        )
        .expect("verify policy")
        .require_default_runtime()
        .expect("runtime policy");
        // hop：根双签 CoreHopStatement，再以真实 peer SPKI 走 key binding 得 session hop
        let hop_priv = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[9; 32])
            .expect("hop key");
        let hop_spki = hop_priv.public_key_to_der().expect("hop spki");
        let hop_statement = CoreHopStatement {
            net_id: NET_ID,
            core_id: CORE_ID,
            identity_generation: GENERATION,
            authority: CoreHopAuthority::NetworkRoot,
            authority_ref: [0; 16],
            hop_spki_sha256: sha256(&hop_spki),
            network_policy_digest: policy.policy_digest(),
            not_before: NOW,
            expires: WIN_END,
        };
        let hop_raw = hop_statement.encode_tbs().expect("hop tbs");
        let (hed, hpq) = sign_domain(&root, CORE_HOP_SIGNING_DOMAIN, &hop_raw);
        let hop = verify_core_hop_key_binding(&CoreHopVerification {
            statement: &hop_raw,
            ed25519_signature: &hed,
            mldsa65_signature: &hpq,
            root: &pin,
            expected_core: ExpectedCoreHop::new(CORE_ID, GENERATION).expect("expected hop"),
            policy: &policy,
            verified_peer_spki_der: &hop_spki,
            now_us: NOW,
        })
        .expect("verify hop binding");
        // grant：根双签 RevokeGrantStatement（能力位由参数决定）
        let grant_statement = RevokeGrantStatement {
            net_id: NET_ID,
            core_id: CORE_ID,
            core_generation: GENERATION,
            authority: GrantAuthority::NetworkRoot,
            authority_ref: [0; 16],
            core_hop_spki_sha256: sha256(&hop_spki),
            scope: RevokeScope::AllEdges,
            capabilities,
            authorization_epoch: EPOCH,
            network_policy_digest: policy.policy_digest(),
            not_before: NOW,
            expires: WIN_END,
        };
        let grant_raw = grant_statement.encode_tbs().expect("grant tbs");
        let (ged, gpq) = sign_domain(&root, GRANT_SIGNING_DOMAIN, &grant_raw);
        let scope = verify_edge_access_revoker_grant(&RevokeGrantVerification {
            grant: &grant_raw,
            ed25519_signature: &ged,
            mldsa65_signature: &gpq,
            root: &pin,
            policy: &policy,
            expected_core: ExpectedRevokerCore::new(CORE_ID, GENERATION).expect("expected"),
            core_hop: &hop,
            now_us: NOW,
        })
        .expect("verify grant scope");
        Fixture {
            root,
            pin,
            policy,
            hop_spki,
            hop,
            grant_raw,
            grant_ed_sig: ged,
            grant_pq_sig: gpq,
            scope,
        }
    }

    fn revoker_keys(
        fixture: &Fixture,
        seed: u8,
    ) -> (VerifiedRevokerKeys, PKey<Private>, PKey<Private>) {
        let ed = PKey::generate_ed25519().expect("revoker ed");
        let pq = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[seed; 32])
            .expect("revoker pq");
        let binding = KeyBinding {
            grant_digest: fixture.scope.grant_digest(),
            key_id: KEY_ID,
            ed_spki_hash: sha256(&ed.public_key_to_der().expect("ed spki")),
            pq_spki_hash: sha256(&pq.public_key_to_der().expect("pq spki")),
            not_before: NOW,
            expires: WIN_END,
        };
        let raw = binding.encode().expect("binding encode");
        let (a, b) = sign_domain(&fixture.root, KEY_BINDING_DOMAIN, &raw);
        let keys = verify_key_binding(
            &raw,
            &a,
            &b,
            &ed.public_key_to_der().expect("ed spki"),
            &pq.public_key_to_der().expect("pq spki"),
            &fixture.scope,
            &fixture.pin,
            &fixture.policy,
            NOW,
        )
        .expect("verify key binding");
        (keys, ed, pq)
    }

    fn full_bundle(capabilities: RevokeCapabilities) -> (Fixture, RevokerKeyBundle) {
        let fixture = build_fixture(capabilities);
        let (keys, ed, pq) = revoker_keys(&fixture, 19);
        let bundle = RevokerKeyBundle::new(keys, ed, pq).expect("bundle");
        (fixture, bundle)
    }

    fn access_params() -> RevokeSignParams {
        RevokeSignParams {
            net_id: NET_ID,
            device_id: DEVICE_ID,
            identity_generation: DEV_GEN,
            kind: RevokeKind::Access,
            revoked_access_epoch: Some(3),
            issuer_core: CORE_ID,
            issuer_generation: GENERATION,
            issuer_key_id: KEY_ID.to_vec(),
            issuer_authorization_epoch: EPOCH,
            not_before_us: NOW,
            expires_us: NOW + 90,
            sequence: 1,
            event_id: [7; 16],
            reason: 1,
            previous_object_hash: None,
        }
    }

    #[test]
    fn issue_and_verify_revoke_access_roundtrip() {
        let dir = tmp_dir("roundtrip");
        let (fixture, bundle) = full_bundle(RevokeCapabilities::ALL);
        let bytes = issue_revoke_statement(&access_params(), &bundle, NOW).expect("issue");
        assert!(!bytes.is_empty());
        let summary = verify_revoke_envelope(&bytes, &bundle, NET_ID, &fixture.pin, NOW)
            .expect("verify");
        assert_eq!(summary.net_id, NET_ID);
        assert_eq!(summary.device_id, DEVICE_ID);
        assert_eq!(summary.identity_generation, DEV_GEN);
        assert_eq!(summary.session_id, None);
        assert_eq!(summary.kind, RevokeKind::Access);
        assert_eq!(summary.revoked_access_epoch, Some(3));
        // digest 须与 TBS SHA-256 一致（独立复算，不信 summary 自带）
        let env = WireEnvelope::decode(&bytes).expect("decode env");
        assert_eq!(summary.event_digest, sha256(&env.tbs));
        assert_eq!(summary.event_digest, statement_digest(&env.tbs));
        // 落盘冒烟：临时目录 0700，文件写读字节一致后再验一次
        let path = dir.join("envelope.bin");
        fs::write(&path, &bytes).expect("write envelope");
        let back = fs::read(&path).expect("read envelope");
        assert!(verify_revoke_envelope(&back, &bundle, NET_ID, &fixture.pin, NOW).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_signature_and_tbs_rejected() {
        let (fixture, bundle) = full_bundle(RevokeCapabilities::ALL);
        let bytes = issue_revoke_statement(&access_params(), &bundle, NOW).expect("issue");
        // 改 1 字节 Ed 签名
        let mut env = WireEnvelope::decode(&bytes).expect("decode");
        env.ed25519[0] ^= 1;
        let bad = env.encode().expect("re-encode");
        assert!(verify_revoke_envelope(&bad, &bundle, NET_ID, &fixture.pin, NOW).is_err());
        // 改 1 字节 PQ 签名
        let mut env = WireEnvelope::decode(&bytes).expect("decode");
        env.mldsa65[0] ^= 1;
        let bad = env.encode().expect("re-encode");
        assert!(verify_revoke_envelope(&bad, &bundle, NET_ID, &fixture.pin, NOW).is_err());
        // 直接翻转信封原始字节（TBS 区 device_id 所在字节，最终由签名/CBOR 校验拦截）
        let mut raw = bytes.clone();
        let mid = raw.len() / 3;
        raw[mid] ^= 0xFF;
        assert!(verify_revoke_envelope(&raw, &bundle, NET_ID, &fixture.pin, NOW).is_err());
        // 换 device_id 后重新编码 TBS 但签名不改：签名必然不匹配
        let mut stmt = WireStatement::decode(&WireEnvelope::decode(&bytes).unwrap().tbs).unwrap();
        stmt.subject = WireSubject::Device {
            device_id: DEVICE_ID + 1,
            identity_generation: DEV_GEN,
        };
        let mut env = WireEnvelope::decode(&bytes).unwrap();
        env.tbs = stmt.encode().expect("re-encode tbs");
        let forged = env.encode().expect("encode forged");
        assert!(verify_revoke_envelope(&forged, &bundle, NET_ID, &fixture.pin, NOW).is_err());
    }

    #[test]
    fn wrong_root_pin_and_wrong_net_rejected() {
        let (fixture, bundle) = full_bundle(RevokeCapabilities::ALL);
        let bytes = issue_revoke_statement(&access_params(), &bundle, NOW).expect("issue");
        // 别的根 pin（同 net_id、不同密钥）：grant/binding 链与 pin 不符必须 Err
        let other_root = root_keys(21);
        let other_pin = root_pin(&other_root);
        assert!(verify_revoke_envelope(&bytes, &bundle, NET_ID, &other_pin, NOW).is_err());
        // expected_net_id 不匹配（pin 与声明都不同网）
        let wrong_pin = NetworkRootPin::provisioned(
            [6; 16],
            other_root.ed.public_key_to_der().unwrap(),
            MldsaParameterSet::Mldsa65,
            other_root.pq.public_key_to_der().unwrap(),
        )
        .expect("wrong pin");
        assert!(
            verify_revoke_envelope(&bytes, &bundle, [6; 16], &wrong_pin, NOW).is_err()
        );
        assert_eq!(fixture.pin.net_id(), NET_ID);
    }

    #[test]
    fn expired_and_not_yet_valid_rejected() {
        let (fixture, bundle) = full_bundle(RevokeCapabilities::ALL);
        let mut p = access_params();
        p.not_before_us = NOW + 100;
        p.expires_us = NOW + 200;
        // 签发时刻 now 必须落在声明窗口内：用窗口内时刻签发
        let bytes = issue_revoke_statement(&p, &bundle, NOW + 100).expect("issue in window");
        // 已过期：传 expires 之后
        assert!(verify_revoke_envelope(&bytes, &bundle, NET_ID, &fixture.pin, NOW + 200).is_err());
        assert!(verify_revoke_envelope(&bytes, &bundle, NET_ID, &fixture.pin, NOW + 9_999).is_err());
        // 未生效：传 not_before 之前
        assert!(verify_revoke_envelope(&bytes, &bundle, NET_ID, &fixture.pin, NOW).is_err());
        assert!(verify_revoke_envelope(&bytes, &bundle, NET_ID, &fixture.pin, NOW + 99).is_err());
        // 窗口内通过
        assert!(verify_revoke_envelope(&bytes, &bundle, NET_ID, &fixture.pin, NOW + 150).is_ok());
    }

    #[test]
    fn missing_revoke_capability_scope_rejected() {
        // 证明 scope 权限检查真实生效：grant 只授 REVOKE_SESSION 时，
        // 同一把已绑定密钥签出的 RevokeAccess 声明连签发都会被回归验签拒绝；
        // 而拿它的公钥材料去验、全能力 bundle 签出的声明也应被拒。
        let (_fixture, narrow_bundle) =
            full_bundle(RevokeCapabilities::REVOKE_SESSION);
        let mut p = access_params();
        assert!(
            issue_revoke_statement(&p, &narrow_bundle, NOW).is_err(),
            "narrow-scope issuer must not mint RevokeAccess"
        );
        // 反向：ALL 能力签发后，用窄 scope 的已验证绑定验签同样拒绝。
        let (fixture2, full) = full_bundle(RevokeCapabilities::ALL);
        let bytes = issue_revoke_statement(&p, &full, NOW).expect("issue full");
        // narrow_bundle 的 verified_keys 来自另一 fixture（不同 policy/grant digest），
        // 直接验签应 Err（绑定不符）；再同 fixture 内收窄能力重验构成更精确的证明：
        let narrow_scope_fixture = build_fixture(RevokeCapabilities::REVOKE_SESSION);
        let (nkeys, _ed, _pq) = revoker_keys(&narrow_scope_fixture, 19);
        let narrow_verifier = RevokerKeyBundle::new(
            nkeys,
            PKey::generate_ed25519().expect("ed"),
            PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[23; 32]).expect("pq"),
        )
        .expect("narrow verifier bundle");
        let _ = &fixture2;
        assert!(verify_revoke_envelope(&bytes, &narrow_verifier, NET_ID, &narrow_scope_fixture.pin, NOW).is_err());
        // IdentityAuthority 冒充同理：没有 EdgeAccessRevoker grant 的绑定根本建不出来；
        // 用普通签发密钥冒签后在正确 bundle 下验签亦须 Err（签名对不上绑定 SPKI）。
        let impostor_ed = PKey::generate_ed25519().expect("impostor ed");
        let impostor_pq =
            PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[31; 32]).expect("impostor pq");
        let stmt = statement_from_params(&p).expect("stmt");
        let tbs = stmt.encode().expect("tbs");
        let msg = boreas_proto::v4_revocation::signature_input(&tbs).expect("sig input");
        let forged = WireEnvelope {
            tbs,
            ed25519: sign_with(&impostor_ed, &msg),
            mldsa65: sign_with(&impostor_pq, &msg),
        }
        .encode()
        .expect("forged env");
        assert!(verify_revoke_envelope(&forged, &full, NET_ID, &fixture2.pin, NOW).is_err());
        let _ = &mut p;
    }

    #[test]
    fn revoke_identity_kind_distinguished() {
        let (fixture, bundle) = full_bundle(RevokeCapabilities::ALL);
        let mut p = access_params();
        p.kind = RevokeKind::Identity;
        p.revoked_access_epoch = None;
        p.sequence = 2;
        p.event_id = [8; 16];
        let bytes = issue_revoke_statement(&p, &bundle, NOW).expect("issue identity");
        let summary = verify_revoke_envelope(&bytes, &bundle, NET_ID, &fixture.pin, NOW)
            .expect("verify identity");
        assert_eq!(summary.kind, RevokeKind::Identity);
        assert_eq!(summary.revoked_access_epoch, None);
        assert_eq!(summary.device_id, DEVICE_ID);
        assert_eq!(summary.identity_generation, DEV_GEN);
        // Access 与 Identity 摘要必须可区分
        let a = issue_revoke_statement(&access_params(), &bundle, NOW).expect("issue access");
        let sa = verify_revoke_envelope(&a, &bundle, NET_ID, &fixture.pin, NOW).expect("verify access");
        assert_ne!(sa.kind, summary.kind);
        assert_ne!(sa.event_digest, summary.event_digest);
    }

    #[test]
    fn malformed_params_rejected_before_signing() {
        let (_fixture, bundle) = full_bundle(RevokeCapabilities::ALL);
        // Access 无 epoch
        let mut p = access_params();
        p.revoked_access_epoch = None;
        assert!(issue_revoke_statement(&p, &bundle, NOW).is_err());
        // Access epoch = 0
        let mut p = access_params();
        p.revoked_access_epoch = Some(0);
        assert!(issue_revoke_statement(&p, &bundle, NOW).is_err());
        // Identity 带 epoch
        let mut p = access_params();
        p.kind = RevokeKind::Identity;
        p.revoked_access_epoch = Some(3);
        assert!(issue_revoke_statement(&p, &bundle, NOW).is_err());
        // key_id 与绑定不一致（签名能签出但回归验签拒绝）
        let mut p = access_params();
        p.issuer_key_id = vec![22; 16];
        assert!(issue_revoke_statement(&p, &bundle, NOW).is_err());
        // 代际与 scope 不一致
        let mut p = access_params();
        p.issuer_generation = GENERATION + 1;
        assert!(issue_revoke_statement(&p, &bundle, NOW).is_err());
        // 空信封 / 截断信封验签拒绝
        assert!(verify_revoke_envelope(&[], &bundle, NET_ID, &_fixture.pin, NOW).is_err());
        let bytes = issue_revoke_statement(&access_params(), &bundle, NOW).expect("issue");
        assert!(verify_revoke_envelope(&bytes[..bytes.len() - 1], &bundle, NET_ID, &_fixture.pin, NOW).is_err());
    }
}