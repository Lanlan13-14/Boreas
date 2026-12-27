#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity, clippy::enum_variant_names, clippy::needless_return, clippy::manual_div_ceil, clippy::collapsible_if, clippy::useless_vec, clippy::redundant_clone, clippy::manual_clamp, clippy::unnecessary_map_or, clippy::manual_is_multiple_of, clippy::assertions_on_constants, clippy::needless_borrow, clippy::while_let_loop, clippy::bool_comparison, clippy::manual_ok_err, clippy::let_and_return, clippy::needless_lifetimes, clippy::comparison_chain, clippy::ptr_arg, clippy::string_slice, clippy::useless_conversion, clippy::vec_init_then_push, clippy::len_zero)]

//! 受限在线签发授权密钥包（offline root → online IdentityAuthority grant）。
//!
//! NetworkRoot 在离线环境生成一对全新的受限 IA 密钥，并用根私钥双签一个
//! `Purpose::Identity` / `Scope::Identity { roles: [Edge], home_cores }` 授权：
//! 只能签发 Edge 身份、限定 home Core、较短有效期、`may_delegate = false`、
//! `chain_depth = 1`（与根授权验证器 `validate()` 的硬约束一致）。
//! 授权原始候选字节 + 双签名 + 两把 IA 私钥 PEM 打包存到 Core 私有状态目录
//! （目录 `0700`、文件 `0600`、原子写）。服务端 `Lane::Enroll` 加载后必须先
//! `verify_against_pin` 严格验证（授权链、角色严格仅 Edge、时间窗、私钥与
//! 授权公钥逐字节匹配）才能用它签发——NetworkRoot 私钥永不上线，且该在线
//! 密钥**绝不能签发 Core 身份**（roles 含 Core 的授权在验证层直接拒绝）。
//!
//! 签名方式与 `boreas_pki::root_authorization::verify_raw` 消费的格式逐字节
//! 对齐：消息 = `BOREAS-ROOT-AUTHORIZATION-CANDIDATE\0` || canonical candidate
//! CBOR；Ed25519 签名 64 字节，ML-DSA-65 签名 3309 字节（无摘要 Signer）。

#[cfg(feature = "openssl-inner-tls")]
use std::io::Write as _;
#[cfg(all(unix, feature = "openssl-inner-tls"))]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

#[cfg(feature = "openssl-inner-tls")]
use boreas_pki::root_authorization::{
    MAX_CHAIN_DEPTH, NetworkRootPin, Purpose, RootAuthorizationCandidate, Scope,
    verify_raw as verify_root_authorization,
};
#[cfg(feature = "openssl-inner-tls")]
use boreas_pki::{Authority, NodeRole};
#[cfg(feature = "openssl-inner-tls")]
use boreas_proto::objects::MldsaParameterSet;
#[cfg(feature = "openssl-inner-tls")]
use openssl::{
    hash::MessageDigest,
    pkey::{KeyType, PKey},
    sign::Signer,
};

/// 与 `boreas-pki` 根授权验证器相同的签名域（逐字节对齐，禁止漂移）。
#[cfg(feature = "openssl-inner-tls")]
const ROOT_AUTH_DOMAIN: &[u8] = b"BOREAS-ROOT-AUTHORIZATION-CANDIDATE\0";
#[cfg(feature = "openssl-inner-tls")]
const ED_SIG_LEN: usize = 64;
#[cfg(feature = "openssl-inner-tls")]
const MLDSA65_SIG_LEN: usize = 3309;
/// 在线授权的最长有效期（366 天）：受限委托必须短命，拒绝离线签长效密钥。
#[cfg(feature = "openssl-inner-tls")]
const MAX_VALIDITY_HOURS: u64 = 24 * 366;
#[cfg(feature = "openssl-inner-tls")]
const BUNDLE_MAGIC: &[u8] = b"BOREAS-ONLINE-ISSUER-BUNDLE\0";
#[cfg(feature = "openssl-inner-tls")]
const BUNDLE_VERSION: u8 = 1;
#[cfg(feature = "openssl-inner-tls")]
const BUNDLE_FILENAME: &str = "online-issuer.bundle";
#[cfg(feature = "openssl-inner-tls")]
const MAX_GRANT_BYTES: usize = 16 * 1024;
#[cfg(feature = "openssl-inner-tls")]
const MAX_PEM_BYTES: usize = 16 * 1024;
#[cfg(feature = "openssl-inner-tls")]
const MAX_PQ_SIG_BYTES: usize = 8192;

#[cfg(feature = "openssl-inner-tls")]
pub struct OnlineIssuerBundle {
    /// 原始 RootAuthorization envelope（candidate 编码字节，`verify_raw` 直接消费）
    pub grant_bytes: Vec<u8>,
    pub grant_ed_sig: [u8; 64],
    pub grant_pq_sig: Vec<u8>, // ML-DSA-65 签名 3309 字节
    pub ia_ed_pkcs8_pem: Vec<u8>,
    pub ia_pq_pkcs8_pem: Vec<u8>,
    pub net_id: [u8; 16],
}

#[cfg(feature = "openssl-inner-tls")]
fn sign_oneshot(key: &PKey<openssl::pkey::Private>, msg: &[u8]) -> Result<Vec<u8>, String> {
    Signer::new_without_digest(key)
        .map_err(|e| format!("ONLINE_ISSUER_SIGNER_CREATE_FAILED: {e}"))?
        .sign_oneshot_to_vec(msg)
        .map_err(|e| format!("ONLINE_ISSUER_SIGN_FAILED: {e}"))
}

/// 双签 candidate（域 || canonical CBOR），与根授权验证器逐字节对齐。
#[cfg(feature = "openssl-inner-tls")]
fn root_sign_candidate(
    root_ed: &PKey<openssl::pkey::Private>,
    root_pq: &PKey<openssl::pkey::Private>,
    candidate: &RootAuthorizationCandidate,
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>), String> {
    let raw = candidate
        .encode_candidate()
        .map_err(|e| format!("ONLINE_ISSUER_CANDIDATE_ENCODE_FAILED: {e:?}"))?;
    let mut msg = Vec::with_capacity(ROOT_AUTH_DOMAIN.len() + raw.len());
    msg.extend_from_slice(ROOT_AUTH_DOMAIN);
    msg.extend_from_slice(&raw);
    let ed = sign_oneshot(root_ed, &msg)?;
    let pq = sign_oneshot(root_pq, &msg)?;
    if ed.len() != ED_SIG_LEN {
        return Err(format!(
            "ONLINE_ISSUER_ED_SIG_LEN_INVALID: {} bytes",
            ed.len()
        ));
    }
    if pq.len() != MLDSA65_SIG_LEN {
        return Err(format!(
            "ONLINE_ISSUER_PQ_SIG_LEN_INVALID: {} bytes, want ML-DSA-65 {MLDSA65_SIG_LEN}",
            pq.len()
        ));
    }
    Ok((raw, ed, pq))
}

/// 离线生成：输入 NetworkRoot 的两个私钥 PEM 与 NetworkID、允许在线签发的
/// home_core 列表（1..=16 的子集，非空、去重排序）、签发授权有效期小时数
/// （1..=8784），在本地生成全新受限 IA 密钥对并用根私钥双签一个
/// `Scope::Identity { roles: [Edge], home_cores }` 授权（`may_delegate = false`）。
/// 严禁把 roles 写成 Core 或包含 Core——本函数硬编码 roles = [Edge]。
#[cfg(feature = "openssl-inner-tls")]
pub fn issue_online_issuer_bundle(
    root_ed_pkcs8_pem: &[u8],
    root_pq_pkcs8_pem: &[u8],
    net_id: [u8; 16],
    home_cores: Vec<u8>,
    validity_hours: u64,
    now_us: u64,
) -> Result<OnlineIssuerBundle, String> {
    if net_id == [0u8; 16] {
        return Err("ONLINE_ISSUER_NET_ID_INVALID: all-zero network id".into());
    }
    if home_cores.is_empty() {
        return Err("ONLINE_ISSUER_HOME_CORES_EMPTY: at least one home core is required".into());
    }
    if home_cores.len() > 16 {
        return Err(format!(
            "ONLINE_ISSUER_HOME_CORES_TOO_MANY: {} entries, max 16",
            home_cores.len()
        ));
    }
    if home_cores.iter().any(|c| !(1..=16).contains(c)) {
        return Err(
            "ONLINE_ISSUER_HOME_CORE_OUT_OF_RANGE: every home core must be in 1..=16".into(),
        );
    }
    if validity_hours == 0 {
        return Err("ONLINE_ISSUER_VALIDITY_INVALID: validity_hours must be > 0".into());
    }
    if validity_hours > MAX_VALIDITY_HOURS {
        return Err(format!(
            "ONLINE_ISSUER_VALIDITY_TOO_LONG: {validity_hours}h exceeds max {MAX_VALIDITY_HOURS}h for a constrained online issuer"
        ));
    }
    let validity_us = validity_hours
        .checked_mul(3_600_000_000)
        .ok_or("ONLINE_ISSUER_VALIDITY_OVERFLOW")?;
    let expires = now_us
        .checked_add(validity_us)
        .ok_or("ONLINE_ISSUER_EXPIRY_OVERFLOW")?;

    // home_cores 规范化：去重 + 升序（根授权 validate 要求严格递增）。
    let mut cores = home_cores;
    cores.sort_unstable();
    cores.dedup();

    let root_ed = PKey::private_key_from_pem(root_ed_pkcs8_pem)
        .map_err(|e| format!("ONLINE_ISSUER_ROOT_ED_PARSE_FAILED: {e}"))?;
    let root_pq = PKey::private_key_from_pem(root_pq_pkcs8_pem)
        .map_err(|e| format!("ONLINE_ISSUER_ROOT_PQ_PARSE_FAILED: {e}"))?;
    if !root_ed.is_a(KeyType::ED25519) {
        return Err("ONLINE_ISSUER_ROOT_ED_TYPE_INVALID: root Ed25519 key required".into());
    }
    if !root_pq.is_a(KeyType::ML_DSA_65) {
        return Err(
            "ONLINE_ISSUER_ROOT_PQ_TYPE_INVALID: root ML-DSA-65 key required (3309-byte signatures)"
                .into(),
        );
    }

    // 全新受限在线 IA 密钥对（每次签发都是新钥，绝不复用根钥）。
    let ia_ed = PKey::generate_ed25519()
        .map_err(|e| format!("ONLINE_ISSUER_IA_ED_GENERATE_FAILED: {e}"))?;
    let mut ia_pq_seed = [0u8; 32];
    openssl::rand::rand_bytes(&mut ia_pq_seed)
        .map_err(|e| format!("ONLINE_ISSUER_RAND_FAILED: {e}"))?;
    let ia_pq = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &ia_pq_seed)
        .map_err(|e| format!("ONLINE_ISSUER_IA_PQ_GENERATE_FAILED: {e}"))?;

    let ia_ed_der = ia_ed
        .public_key_to_der()
        .map_err(|e| format!("ONLINE_ISSUER_IA_ED_PUBKEY_FAILED: {e}"))?;
    let ia_pq_der = ia_pq
        .public_key_to_der()
        .map_err(|e| format!("ONLINE_ISSUER_IA_PQ_PUBKEY_FAILED: {e}"))?;

    // issuer_key_id 由公钥指纹派生（net_id || ed_der || pq_der 的 SHA-256 前 8 字节）。
    let mut id_input = Vec::with_capacity(16 + ia_ed_der.len() + ia_pq_der.len());
    id_input.extend_from_slice(&net_id);
    id_input.extend_from_slice(&ia_ed_der);
    id_input.extend_from_slice(&ia_pq_der);
    let id_digest = openssl::hash::hash(MessageDigest::sha256(), &id_input)
        .map_err(|e| format!("ONLINE_ISSUER_KEY_ID_DIGEST_FAILED: {e}"))?;
    let mut issuer_key_id = b"online-ia-edge-".to_vec();
    for b in &id_digest[..8] {
        issuer_key_id.extend_from_slice(format!("{b:02x}").as_bytes());
    }

    let candidate = RootAuthorizationCandidate {
        net_id,
        issuer_key_id,
        issuer_generation: 1,
        purpose: Purpose::Identity,
        ed25519_public_key_der: ia_ed_der,
        mldsa_parameter_set: MldsaParameterSet::Mldsa65,
        mldsa_public_key_der: ia_pq_der,
        scope: Scope::Identity {
            roles: vec![NodeRole::Edge], // 硬编码：绝不包含 Core / EnrollmentService
            home_cores: cores,
        },
        not_before: now_us,
        expires,
        chain_depth: MAX_CHAIN_DEPTH,
        may_delegate: false,
    };
    let (grant_bytes, ed_sig, pq_sig) = root_sign_candidate(&root_ed, &root_pq, &candidate)?;
    let grant_ed_sig: [u8; 64] = ed_sig
        .try_into()
        .map_err(|_| "ONLINE_ISSUER_ED_SIG_LEN_INVALID".to_string())?;

    let ia_ed_pkcs8_pem = ia_ed
        .private_key_to_pem_pkcs8()
        .map_err(|e| format!("ONLINE_ISSUER_IA_ED_EXPORT_FAILED: {e}"))?;
    let ia_pq_pkcs8_pem = ia_pq
        .private_key_to_pem_pkcs8()
        .map_err(|e| format!("ONLINE_ISSUER_IA_PQ_EXPORT_FAILED: {e}"))?;

    let bundle = OnlineIssuerBundle {
        grant_bytes,
        grant_ed_sig,
        grant_pq_sig: pq_sig,
        ia_ed_pkcs8_pem,
        ia_pq_pkcs8_pem,
        net_id,
    };

    // 生成即自检：用根公钥构造 pin 全量验证（含私钥-授权匹配），不符绝不返回。
    let pin = NetworkRootPin::provisioned(
        net_id,
        root_ed
            .public_key_to_der()
            .map_err(|e| format!("ONLINE_ISSUER_ROOT_ED_PUBKEY_FAILED: {e}"))?,
        MldsaParameterSet::Mldsa65,
        root_pq
            .public_key_to_der()
            .map_err(|e| format!("ONLINE_ISSUER_ROOT_PQ_PUBKEY_FAILED: {e}"))?,
    )
    .map_err(|e| format!("ONLINE_ISSUER_ROOT_PIN_FAILED: {e:?}"))?;
    bundle.verify_against_pin(&pin, now_us)?;
    Ok(bundle)
}

#[cfg(feature = "openssl-inner-tls")]
impl OnlineIssuerBundle {
    /// 验证授权链（用 NetworkRootPin 验证 grant 双签名）、检查 roles 严格只含
    /// Edge、`may_delegate == false`、未过期未提前、授权里的公钥与本地保存的
    /// 两个私钥 PEM 逐字节匹配（导出公钥 DER 与授权中公钥 DER 相等）。
    /// 任何不符返回 Err。
    pub fn verify_against_pin(
        &self,
        pin: &NetworkRootPin,
        now_us: u64,
    ) -> Result<(), String> {
        if pin.net_id() != self.net_id {
            return Err("ONLINE_ISSUER_WRONG_NETWORK: pin net_id differs from bundle net_id".into());
        }
        if self.grant_ed_sig.len() != ED_SIG_LEN || self.grant_pq_sig.len() != MLDSA65_SIG_LEN {
            return Err(format!(
                "ONLINE_ISSUER_SIG_LEN_INVALID: ed {} bytes, pq {} bytes (want 64 / {MLDSA65_SIG_LEN})",
                self.grant_ed_sig.len(),
                self.grant_pq_sig.len()
            ));
        }

        let candidate = RootAuthorizationCandidate::decode_candidate(&self.grant_bytes)
            .map_err(|e| format!("ONLINE_ISSUER_GRANT_DECODE_FAILED: {e:?}"))?;

        if candidate.net_id != self.net_id {
            return Err("ONLINE_ISSUER_WRONG_NETWORK: grant net_id differs from bundle net_id".into());
        }
        if candidate.purpose != Purpose::Identity {
            return Err(
                "ONLINE_ISSUER_PURPOSE_INVALID: grant purpose must be Identity for an online issuer"
                    .into(),
            );
        }
        // 角色闸门（本模块存在的根本原因）：仅 Edge，绝不允许 Core。
        let (roles, home_cores) = match &candidate.scope {
            Scope::Identity { roles, home_cores } => (roles, home_cores),
            _ => {
                return Err(
                    "ONLINE_ISSUER_SCOPE_INVALID: grant scope must be Scope::Identity".into(),
                );
            }
        };
        if roles.len() != 1 || roles[0] != NodeRole::Edge {
            return Err(format!(
                "ONLINE_ISSUER_ROLE_ESCALATION_REJECTED: online issuer may sign Edge only, grant roles: {roles:?}"
            ));
        }
        if home_cores.is_empty()
            || home_cores.len() > 16
            || home_cores.iter().any(|c| !(1..=16).contains(c))
            || home_cores.windows(2).any(|w| w[0] >= w[1])
        {
            return Err("ONLINE_ISSUER_HOME_CORES_INVALID: must be a strictly increasing subset of 1..=16".into());
        }
        if candidate.may_delegate {
            return Err("ONLINE_ISSUER_DELEGATION_REJECTED: may_delegate must be false".into());
        }
        if candidate.chain_depth != MAX_CHAIN_DEPTH {
            return Err("ONLINE_ISSUER_CHAIN_DEPTH_INVALID".into());
        }
        if now_us < candidate.not_before || now_us >= candidate.expires {
            return Err(format!(
                "ONLINE_ISSUER_GRANT_TIME_INVALID: now {now_us} outside [{}, {})",
                candidate.not_before, candidate.expires
            ));
        }

        // 授权链双签名验证（根公钥 pin + 网络 + 时间窗 + 规范编码）。
        let verified = verify_root_authorization(
            &self.grant_bytes,
            &self.grant_ed_sig,
            &self.grant_pq_sig,
            pin,
            self.net_id,
            now_us,
        )
        .map_err(|e| format!("ONLINE_ISSUER_GRANT_VERIFY_FAILED: {e:?}"))?;

        if verified.authority() != Authority::IdentityAuthority {
            return Err("ONLINE_ISSUER_AUTHORITY_INVALID: verified authority is not IdentityAuthority".into());
        }
        let record = verified.issuer_record();
        if record.scope.allowed_roles.len() != 1
            || record.scope.allowed_roles[0] != NodeRole::Edge
            || record.scope.allowed_home_cores.as_slice() != home_cores.as_slice()
            || !record.scope.allowed_prefixes.is_empty()
        {
            return Err("ONLINE_ISSUER_VERIFIED_SCOPE_INVALID: verified scope is not Edge-only with the grant home cores".into());
        }
        if record.ed25519_public_key_der != candidate.ed25519_public_key_der
            || record.mldsa_public_key_der != candidate.mldsa_public_key_der
        {
            return Err("ONLINE_ISSUER_VERIFIED_KEYS_MISMATCH".into());
        }

        // 本地私钥 ↔ 授权公钥逐字节匹配：加载私钥、导出 SPKI DER 比对。
        if candidate.mldsa_parameter_set != MldsaParameterSet::Mldsa65 {
            return Err("ONLINE_ISSUER_PQ_PARAMSET_INVALID: ML-DSA-65 required".into());
        }
        let ia_ed = PKey::private_key_from_pem(&self.ia_ed_pkcs8_pem)
            .map_err(|e| format!("ONLINE_ISSUER_IA_ED_PARSE_FAILED: {e}"))?;
        if !ia_ed.is_a(KeyType::ED25519) {
            return Err("ONLINE_ISSUER_IA_ED_TYPE_INVALID".into());
        }
        let ia_ed_der = ia_ed
            .public_key_to_der()
            .map_err(|e| format!("ONLINE_ISSUER_IA_ED_PUBKEY_FAILED: {e}"))?;
        if ia_ed_der != candidate.ed25519_public_key_der {
            return Err(
                "ONLINE_ISSUER_ED_KEY_MISMATCH: stored Ed25519 private key does not match grant public key"
                    .into(),
            );
        }
        let ia_pq = PKey::private_key_from_pem(&self.ia_pq_pkcs8_pem)
            .map_err(|e| format!("ONLINE_ISSUER_IA_PQ_PARSE_FAILED: {e}"))?;
        if !ia_pq.is_a(KeyType::ML_DSA_65) {
            return Err("ONLINE_ISSUER_IA_PQ_TYPE_INVALID".into());
        }
        let ia_pq_der = ia_pq
            .public_key_to_der()
            .map_err(|e| format!("ONLINE_ISSUER_IA_PQ_PUBKEY_FAILED: {e}"))?;
        if ia_pq_der != candidate.mldsa_public_key_der {
            return Err(
                "ONLINE_ISSUER_PQ_KEY_MISMATCH: stored ML-DSA-65 private key does not match grant public key"
                    .into(),
            );
        }
        Ok(())
    }

    /// 序列化：magic || version || len-prefixed 字段 || SHA-256(payload)。
    /// 字段顺序：grant_bytes, grant_ed_sig, grant_pq_sig, ia_ed_pem, ia_pq_pem, net_id。
    pub fn to_file_bytes(&self) -> Vec<u8> {
        let fields: [&[u8]; 6] = [
            &self.grant_bytes,
            &self.grant_ed_sig,
            &self.grant_pq_sig,
            &self.ia_ed_pkcs8_pem,
            &self.ia_pq_pkcs8_pem,
            &self.net_id,
        ];
        let mut out = Vec::new();
        out.extend_from_slice(BUNDLE_MAGIC);
        out.push(BUNDLE_VERSION);
        for f in fields {
            out.extend_from_slice(&(f.len() as u64).to_be_bytes());
            out.extend_from_slice(f);
        }
        let digest = openssl::hash::hash(MessageDigest::sha256(), &out)
            .expect("SHA-256 of in-memory bundle bytes");
        out.extend_from_slice(&digest);
        out
    }

    /// 严格解析 `to_file_bytes` 产物：magic/version/长度上限/尾部 SHA-256
    /// 校验和字段定长（Ed 签名 64、net_id 16）全部通过才接受。
    pub fn from_file_bytes(bytes: &[u8]) -> Result<Self, String> {
        let err = |m: &str| format!("ONLINE_ISSUER_BUNDLE_DECODE_FAILED: {m}");
        if bytes.len() <= BUNDLE_MAGIC.len() + 1 + 32 {
            return Err(err("input too short"));
        }
        let (payload, checksum) = bytes.split_at(bytes.len() - 32);
        let digest = openssl::hash::hash(MessageDigest::sha256(), payload)
            .map_err(|e| err(&format!("checksum digest failed: {e}")))?;
        if digest.as_ref() != checksum {
            return Err(err("SHA-256 checksum mismatch"));
        }
        if !payload.starts_with(BUNDLE_MAGIC) {
            return Err(err("bad magic"));
        }
        let mut pos = BUNDLE_MAGIC.len();
        if payload.get(pos) != Some(&BUNDLE_VERSION) {
            return Err(err("unsupported version"));
        }
        pos += 1;
        let mut fields: Vec<Vec<u8>> = Vec::with_capacity(6);
        let caps = [
            MAX_GRANT_BYTES,
            ED_SIG_LEN,
            MAX_PQ_SIG_BYTES,
            MAX_PEM_BYTES,
            MAX_PEM_BYTES,
            16usize,
        ];
        for (i, cap) in caps.iter().enumerate() {
            let len_bytes = payload
                .get(pos..pos + 8)
                .ok_or_else(|| err("truncated field length"))?;
            let len = u64::from_be_bytes(len_bytes.try_into().expect("8-byte length")) as usize;
            pos += 8;
            if len > *cap {
                return Err(err(&format!("field {i} length {len} exceeds cap {cap}")));
            }
            let field = payload
                .get(pos..pos + len)
                .ok_or_else(|| err("truncated field body"))?;
            fields.push(field.to_vec());
            pos += len;
        }
        if pos != payload.len() {
            return Err(err("trailing bytes after fields"));
        }
        let grant_ed_sig: [u8; 64] = fields[1]
            .as_slice()
            .try_into()
            .map_err(|_| err("grant_ed_sig must be 64 bytes"))?;
        let net_id: [u8; 16] = fields[5]
            .as_slice()
            .try_into()
            .map_err(|_| err("net_id must be 16 bytes"))?;
        let mut fields = fields.into_iter();
        let grant_bytes = fields.next().expect("field 0");
        let _ = fields.next(); // grant_ed_sig，已解析为定长数组
        let grant_pq_sig = fields.next().expect("field 2");
        let ia_ed_pkcs8_pem = fields.next().expect("field 3");
        let ia_pq_pkcs8_pem = fields.next().expect("field 4");
        Ok(Self {
            grant_bytes,
            grant_ed_sig,
            grant_pq_sig,
            ia_ed_pkcs8_pem,
            ia_pq_pkcs8_pem,
            net_id,
        })
    }

    /// 原子写入私有目录（0700）：写 `online-issuer.bundle` 文件（0600，
    /// 防 symlink 临时文件 + rename + fsync 目录）。
    pub fn save_to_dir(&self, dir: &std::path::Path) -> Result<(), String> {
        #[cfg(unix)]
        ensure_private_dir_0700(dir)?;
        #[cfg(not(unix))]
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("ONLINE_ISSUER_DIR_CREATE_FAILED: {e}"))?;

        let target = dir.join(BUNDLE_FILENAME);
        // 目标已是 symlink 时拒绝替换（rename 本身不跟随，但显式拒绝更稳妥）。
        if let Ok(md) = std::fs::symlink_metadata(&target)
            && md.file_type().is_symlink()
        {
            return Err(
                "ONLINE_ISSUER_TARGET_SYMLINK_REJECTED: refusing to replace a symlinked bundle"
                    .into(),
            );
        }

        let bytes = self.to_file_bytes();
        let tmp = unique_tmp_path(dir);
        let write_result = (|| -> Result<(), String> {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            opts.mode(0o600);
            let mut file = opts
                .open(&tmp)
                .map_err(|e| format!("ONLINE_ISSUER_TMP_CREATE_FAILED: {e}"))?;
            file.write_all(&bytes)
                .map_err(|e| format!("ONLINE_ISSUER_TMP_WRITE_FAILED: {e}"))?;
            file.sync_all()
                .map_err(|e| format!("ONLINE_ISSUER_TMP_SYNC_FAILED: {e}"))?;
            drop(file);
            std::fs::rename(&tmp, &target)
                .map_err(|e| format!("ONLINE_ISSUER_RENAME_FAILED: {e}"))?;
            #[cfg(unix)]
            std::fs::set_permissions(
                &target,
                std::os::unix::fs::PermissionsExt::from_mode(0o600),
            )
            .map_err(|e| format!("ONLINE_ISSUER_CHMOD_FAILED: {e}"))?;
            Ok(())
        })();
        if write_result.is_err() {
            let _ = std::fs::remove_file(&tmp);
            return write_result;
        }
        sync_dir_best(dir)
    }

    /// 从私有目录读取（拒绝 symlink、要求文件权限 0600）并解析。
    pub fn load_from_dir(dir: &std::path::Path) -> Result<Self, String> {
        if let Ok(md) = std::fs::symlink_metadata(dir)
            && md.file_type().is_symlink()
        {
            return Err("ONLINE_ISSUER_DIR_SYMLINK_REJECTED: bundle dir must not be a symlink".into());
        }
        let path = dir.join(BUNDLE_FILENAME);
        let md = std::fs::symlink_metadata(&path)
            .map_err(|e| format!("ONLINE_ISSUER_BUNDLE_STAT_FAILED: {e}"))?;
        let ft = md.file_type();
        if ft.is_symlink() {
            return Err("ONLINE_ISSUER_BUNDLE_SYMLINK_REJECTED: bundle file must not be a symlink".into());
        }
        if !md.is_file() {
            return Err("ONLINE_ISSUER_BUNDLE_NOT_REGULAR_FILE: bundle path is not a regular file".into());
        }
        #[cfg(unix)]
        {
            let mode = md.permissions().mode() & 0o7777;
            if mode != 0o600 {
                return Err(format!(
                    "ONLINE_ISSUER_BUNDLE_PERMISSIONS_REJECTED: mode {mode:04o}, want 0600"
                ));
            }
        }
        let bytes = std::fs::read(&path)
            .map_err(|e| format!("ONLINE_ISSUER_BUNDLE_READ_FAILED: {e}"))?;
        Self::from_file_bytes(&bytes)
    }
}

#[cfg(feature = "openssl-inner-tls")]
fn unique_tmp_path(dir: &std::path::Path) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let rand = nanos ^ n.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ ((std::process::id() as u64) << 32);
    dir.join(format!(".tmp-online-issuer-{rand:016x}-{n}"))
}

#[cfg(all(unix, feature = "openssl-inner-tls"))]
fn ensure_private_dir_0700(dir: &std::path::Path) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    match std::fs::symlink_metadata(dir) {
        Ok(md) => {
            if md.file_type().is_symlink() || !md.is_dir() {
                return Err("ONLINE_ISSUER_DIR_INVALID: bundle dir is not a plain directory".into());
            }
            if md.permissions().mode() & 0o7777 != 0o700 {
                std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
                    .map_err(|e| format!("ONLINE_ISSUER_DIR_CHMOD_FAILED: {e}"))?;
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = dir.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("ONLINE_ISSUER_DIR_CREATE_FAILED: {e}"))?;
            }
            match std::fs::DirBuilder::new().mode(0o700).create(dir) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(format!("ONLINE_ISSUER_DIR_CREATE_FAILED: {e}")),
            }
            std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .map_err(|e| format!("ONLINE_ISSUER_DIR_CHMOD_FAILED: {e}"))
        }
        Err(e) => Err(format!("ONLINE_ISSUER_DIR_STAT_FAILED: {e}")),
    }
}

#[cfg(feature = "openssl-inner-tls")]
fn sync_dir_best(dir: &std::path::Path) -> Result<(), String> {
    let f = std::fs::File::open(dir)
        .map_err(|e| format!("ONLINE_ISSUER_DIR_OPEN_FAILED: {e}"))?;
    f.sync_all()
        .map_err(|e| format!("ONLINE_ISSUER_DIR_SYNC_FAILED: {e}"))
}

#[cfg(all(test, feature = "openssl-inner-tls"))]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    const NET_ID: [u8; 16] = [0x42; 16];
    const NOW_US: u64 = 1_700_000_000_000_000;

    fn test_root(seed_pq: u8) -> (Vec<u8>, Vec<u8>, NetworkRootPin) {
        let ed = PKey::generate_ed25519().unwrap();
        let pq = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[seed_pq; 32]).unwrap();
        let pin = NetworkRootPin::provisioned(
            NET_ID,
            ed.public_key_to_der().unwrap(),
            MldsaParameterSet::Mldsa65,
            pq.public_key_to_der().unwrap(),
        )
        .unwrap();
        (
            ed.private_key_to_pem_pkcs8().unwrap(),
            pq.private_key_to_pem_pkcs8().unwrap(),
            pin,
        )
    }

    fn issue_ok(home_cores: Vec<u8>, validity_hours: u64) -> (OnlineIssuerBundle, NetworkRootPin) {
        let (root_ed_pem, root_pq_pem, pin) = test_root(7);
        let bundle = issue_online_issuer_bundle(
            &root_ed_pem,
            &root_pq_pem,
            NET_ID,
            home_cores,
            validity_hours,
            NOW_US,
        )
        .unwrap();
        (bundle, pin)
    }

    fn fresh_dir(tag: &str) -> PathBuf {
        static C: AtomicU64 = AtomicU64::new(0);
        let n = C.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir()
            .join(format!("boreas-online-issuer-b7-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(
            &dir,
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        dir
    }

    #[test]
    fn issue_and_verify_against_pin() {
        let (bundle, pin) = issue_ok(vec![1], 720);
        assert_eq!(bundle.net_id, NET_ID);
        assert_eq!(bundle.grant_ed_sig.len(), 64);
        assert_eq!(bundle.grant_pq_sig.len(), 3309);
        bundle.verify_against_pin(&pin, NOW_US).unwrap();
        // 授权候选确实为 Edge-only、不可再委托、限定 home core 1。
        let cand = RootAuthorizationCandidate::decode_candidate(&bundle.grant_bytes).unwrap();
        assert_eq!(cand.purpose, Purpose::Identity);
        assert_eq!(cand.scope, Scope::Identity { roles: vec![NodeRole::Edge], home_cores: vec![1] });
        assert!(!cand.may_delegate);
        assert_eq!(cand.chain_depth, 1);
    }

    #[test]
    fn save_load_roundtrip_and_file_is_0600() {
        let (bundle, pin) = issue_ok(vec![1, 3], 720);
        let dir = fresh_dir("roundtrip");
        bundle.save_to_dir(&dir).unwrap();
        let path = dir.join(BUNDLE_FILENAME);
        let md = std::fs::symlink_metadata(&path).unwrap();
        assert!(!md.file_type().is_symlink());
        #[cfg(unix)]
        assert_eq!(md.permissions().mode() & 0o777, 0o600, "bundle file must be 0600");
        #[cfg(unix)]
        assert_eq!(
            std::fs::symlink_metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700,
            "bundle dir must be 0700"
        );
        let loaded = OnlineIssuerBundle::load_from_dir(&dir).unwrap();
        assert_eq!(loaded.grant_bytes, bundle.grant_bytes);
        assert_eq!(loaded.grant_ed_sig, bundle.grant_ed_sig);
        assert_eq!(loaded.grant_pq_sig, bundle.grant_pq_sig);
        assert_eq!(loaded.ia_ed_pkcs8_pem, bundle.ia_ed_pkcs8_pem);
        assert_eq!(loaded.ia_pq_pkcs8_pem, bundle.ia_pq_pkcs8_pem);
        loaded.verify_against_pin(&pin, NOW_US).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wrong_root_pin_is_rejected() {
        let (bundle, _pin) = issue_ok(vec![1], 720);
        let (_e2, _p2, wrong_pin) = test_root(99);
        assert!(bundle.verify_against_pin(&wrong_pin, NOW_US).is_err());
    }

    #[test]
    fn mismatched_private_key_is_rejected() {
        let (mut bundle, pin) = issue_ok(vec![1], 720);
        let other = PKey::generate_ed25519().unwrap();
        bundle.ia_ed_pkcs8_pem = other.private_key_to_pem_pkcs8().unwrap();
        let err = bundle.verify_against_pin(&pin, NOW_US).unwrap_err();
        assert!(err.contains("ED_KEY_MISMATCH"), "{err}");
    }

    #[test]
    fn expired_grant_is_rejected() {
        let (bundle, pin) = issue_ok(vec![1], 24);
        let after = NOW_US + 24 * 3_600_000_000 + 3_600_000_000;
        assert!(bundle.verify_against_pin(&pin, after).is_err());
        // 提前于 not_before 亦拒绝。
        assert!(bundle.verify_against_pin(&pin, NOW_US - 1).is_err());
    }

    #[test]
    fn invalid_home_cores_and_validity_are_rejected_at_issue() {
        let (root_ed_pem, root_pq_pem, _pin) = test_root(7);
        assert!(issue_online_issuer_bundle(&root_ed_pem, &root_pq_pem, NET_ID, vec![], 720, NOW_US).is_err());
        assert!(issue_online_issuer_bundle(&root_ed_pem, &root_pq_pem, NET_ID, vec![0], 720, NOW_US).is_err());
        assert!(issue_online_issuer_bundle(&root_ed_pem, &root_pq_pem, NET_ID, vec![17], 720, NOW_US).is_err());
        assert!(issue_online_issuer_bundle(&root_ed_pem, &root_pq_pem, NET_ID, vec![1], 0, NOW_US).is_err());
        assert!(issue_online_issuer_bundle(&root_ed_pem, &root_pq_pem, NET_ID, vec![1], 24 * 366 + 1, NOW_US).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn load_rejects_0644_file() {
        let (bundle, _pin) = issue_ok(vec![1], 720);
        let dir = fresh_dir("mode644");
        bundle.save_to_dir(&dir).unwrap();
        std::fs::set_permissions(
            dir.join(BUNDLE_FILENAME),
            std::os::unix::fs::PermissionsExt::from_mode(0o644),
        )
        .unwrap();
        assert!(OnlineIssuerBundle::load_from_dir(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn load_rejects_symlink_file() {
        let (bundle, _pin) = issue_ok(vec![1], 720);
        let dir = fresh_dir("symlink");
        bundle.save_to_dir(&dir).unwrap();
        let real = dir.join(BUNDLE_FILENAME);
        let target_bytes = std::fs::read(&real).unwrap();
        let stash: PathBuf = dir.join("stash.bin");
        std::fs::write(&stash, &target_bytes).unwrap();
        std::fs::remove_file(&real).unwrap();
        std::os::unix::fs::symlink(&stash, &real).unwrap();
        assert!(OnlineIssuerBundle::load_from_dir(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_grant_and_core_role_escalation_are_rejected() {
        let (mut bundle, pin) = issue_ok(vec![1], 720);
        // 篡改候选字节 -> 双签名/规范编码校验失败。
        bundle.grant_bytes[10] ^= 0xff;
        assert!(bundle.verify_against_pin(&pin, NOW_US).is_err());

        // 真根签名 roles=[Edge, Core] 的恶意授权 -> verify 层角色闸门拒绝
        // （证明是校验器、而非仅签发器，挡住 Core 身份签发权）。
        let (root_ed_pem, root_pq_pem, pin2) = test_root(7);
        let root_ed = PKey::private_key_from_pem(&root_ed_pem).unwrap();
        let root_pq = PKey::private_key_from_pem(&root_pq_pem).unwrap();
        let (good, _pin) = issue_ok(vec![1], 720);
        let ia_ed = PKey::private_key_from_pem(&good.ia_ed_pkcs8_pem).unwrap();
        let ia_pq = PKey::private_key_from_pem(&good.ia_pq_pkcs8_pem).unwrap();
        let cand = RootAuthorizationCandidate {
            net_id: NET_ID,
            issuer_key_id: b"evil-core-issuer".to_vec(),
            issuer_generation: 1,
            purpose: Purpose::Identity,
            ed25519_public_key_der: ia_ed.public_key_to_der().unwrap(),
            mldsa_parameter_set: MldsaParameterSet::Mldsa65,
            mldsa_public_key_der: ia_pq.public_key_to_der().unwrap(),
            scope: Scope::Identity {
                roles: vec![NodeRole::Edge, NodeRole::Core],
                home_cores: vec![1],
            },
            not_before: NOW_US,
            expires: NOW_US + 720 * 3_600_000_000,
            chain_depth: MAX_CHAIN_DEPTH,
            may_delegate: false,
        };
        let (raw, ed_sig, pq_sig) = root_sign_candidate(&root_ed, &root_pq, &cand).unwrap();
        let evil = OnlineIssuerBundle {
            grant_bytes: raw,
            grant_ed_sig: ed_sig.try_into().unwrap(),
            grant_pq_sig: pq_sig,
            ia_ed_pkcs8_pem: good.ia_ed_pkcs8_pem.clone(),
            ia_pq_pkcs8_pem: good.ia_pq_pkcs8_pem.clone(),
            net_id: NET_ID,
        };
        // 注意：pin2 与 evil 的签发根并非同一把（test_root 各次随机生成 Ed 钥），
        // 无论签名还是角色闸门哪一处先触发，都必须 Err；用同一根钥再构造一次
        // 才能确定性命中角色闸门——下面以 evil 自带根公钥构造 pin 精确断言。
        let pin_for_evil = NetworkRootPin::provisioned(
            NET_ID,
            root_ed.public_key_to_der().unwrap(),
            MldsaParameterSet::Mldsa65,
            root_pq.public_key_to_der().unwrap(),
        )
        .unwrap();
        let err = evil.verify_against_pin(&pin_for_evil, NOW_US).unwrap_err();
        assert!(err.contains("ROLE_ESCALATION"), "{err}");
        let _ = pin2;
    }
}