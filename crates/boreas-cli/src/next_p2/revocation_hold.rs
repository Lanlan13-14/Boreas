#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity, clippy::enum_variant_names, clippy::needless_return, clippy::manual_div_ceil, clippy::collapsible_if, clippy::useless_vec, clippy::redundant_clone, clippy::manual_clamp, clippy::unnecessary_map_or, clippy::manual_is_multiple_of, clippy::assertions_on_constants, clippy::needless_borrow, clippy::while_let_loop, clippy::bool_comparison, clippy::manual_ok_err, clippy::let_and_return, clippy::needless_lifetimes, clippy::comparison_chain, clippy::ptr_arg, clippy::string_slice, clippy::useless_conversion, clippy::vec_init_then_push, clippy::len_zero)]

//! Edge 本地持久撤销封禁与重授权解锁规则（提案 §7A.2 / §7A.5）。
//!
//! 本模块只实现纯逻辑 + 纯 std 文件持久化，不依赖外部 crate：
//!
//! - [`HoldKind::RevokeAccess`]：禁止用旧 `access_epoch` 自动重连。仅当本地身份
//!   代际不变、`access_epoch` 严格更大、且新授权显式引用了本撤销事件的摘要时，
//!   才允许启动并清除 hold。未引用摘要的新 epoch 同样拒绝——“悄悄换 epoch”
//!   不算重授权。
//! - [`HoldKind::RevokeIdentity`]：身份本身被吊销。仅当身份代际严格更大、
//!   或本地公钥哈希已不同于被撤销时的哈希（即换成了新身份密钥）时才放行；
//!   同一身份（代际未严格增大且公钥哈希相同）无论 `access_epoch` 多大一律拒绝。
//!
//! `RevocationHold.identity_public_key_hash` 记录签发撤销那一刻的身份公钥哈希，
//! 供 `RevokeIdentity` 核对“是否已换成全新密钥”。
//!
//! 持久化：hold 以规范二进制编码落盘到 `<dir>/revocation-hold.bin`，目录 `0700`、
//! 文件 `0600`；写入走同目录临时文件 + `sync_all` + `rename` + 目录 `sync_all`
//! 的原子替换，拒绝 symlink 与权限不对的文件。

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

const MAGIC: &[u8; 4] = b"BVH1";
const VERSION: u8 = 1;
const HOLD_FILENAME: &str = "revocation-hold.bin";

const TAG_KIND: u8 = 1;
const TAG_DEVICE_ID: u8 = 2;
const TAG_IDENTITY_GENERATION: u8 = 3;
const TAG_REVOKED_ACCESS_EPOCH: u8 = 4;
const TAG_RECORDED_AT_US: u8 = 5;
const TAG_EVENT_DIGEST: u8 = 6;
const TAG_IDENTITY_PUBLIC_KEY_HASH: u8 = 7;

/// 字段必须按此顺序出现（tag, 值长度），decode 据此严格校验长度/顺序/尾字节。
const EXPECTED_FIELDS: [(u8, usize); 7] = [
    (TAG_KIND, 1),
    (TAG_DEVICE_ID, 2),
    (TAG_IDENTITY_GENERATION, 8),
    (TAG_REVOKED_ACCESS_EPOCH, 8),
    (TAG_RECORDED_AT_US, 8),
    (TAG_EVENT_DIGEST, 32),
    (TAG_IDENTITY_PUBLIC_KEY_HASH, 32),
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HoldKind {
    RevokeAccess,
    RevokeIdentity,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RevocationHold {
    pub kind: HoldKind,
    pub device_id: u16,
    pub identity_generation: u64,
    /// 被撤销的 access_epoch（RevokeIdentity 时可填 0 表示全部接入代际）。
    pub revoked_access_epoch: u64,
    /// 对应撤销事件的 SHA-256 摘要（32 字节），供新授权引用核对。
    pub event_digest: [u8; 32],
    /// 签发该撤销时的服务端记录时间（微秒），纯记录用。
    pub recorded_at_us: u64,
    /// 签发该撤销时的身份公钥哈希（32 字节）。RevokeIdentity 在核对新身份时用。
    pub identity_public_key_hash: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalIdentityView {
    pub device_id: u16,
    pub identity_generation: u64,
    pub access_epoch: u64,
    /// 本地候选重授权对象引用的撤销事件摘要（若有）。
    pub references_revocation_digest: Option<[u8; 32]>,
    /// 当前身份的 Ed25519 公钥（32 字节，用于核对身份是否已换成全新密钥）。
    pub identity_public_key_hash: [u8; 32],
}

fn push_field(out: &mut Vec<u8>, tag: u8, value: &[u8]) {
    out.push(tag);
    out.extend_from_slice(&(value.len() as u16).to_le_bytes());
    out.extend_from_slice(value);
}

impl RevocationHold {
    /// 规范二进制编码：magic `"BVH1"` + 版本字节(1) + 固定顺序的
    /// (tag:u8, len:u16le, value) 字段。纯 std、稳定布局。
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(117);
        out.extend_from_slice(MAGIC);
        out.push(VERSION);
        let kind_byte: u8 = match self.kind {
            HoldKind::RevokeAccess => 0,
            HoldKind::RevokeIdentity => 1,
        };
        push_field(&mut out, TAG_KIND, &[kind_byte]);
        push_field(&mut out, TAG_DEVICE_ID, &self.device_id.to_le_bytes());
        push_field(
            &mut out,
            TAG_IDENTITY_GENERATION,
            &self.identity_generation.to_le_bytes(),
        );
        push_field(
            &mut out,
            TAG_REVOKED_ACCESS_EPOCH,
            &self.revoked_access_epoch.to_le_bytes(),
        );
        push_field(
            &mut out,
            TAG_RECORDED_AT_US,
            &self.recorded_at_us.to_le_bytes(),
        );
        push_field(&mut out, TAG_EVENT_DIGEST, &self.event_digest);
        push_field(
            &mut out,
            TAG_IDENTITY_PUBLIC_KEY_HASH,
            &self.identity_public_key_hash,
        );
        out
    }

    /// 严格解码：坏 magic、版本不支持、字段顺序/长度不符、截断、尾部多余
    /// 字节、未知 kind 均为 `Err`。
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < MAGIC.len() + 1 {
            return Err("REVOCATION_HOLD_DECODE_TRUNCATED: shorter than magic+version".into());
        }
        if &bytes[..4] != MAGIC {
            return Err("REVOCATION_HOLD_DECODE_BAD_MAGIC: expected BVH1".into());
        }
        let version = bytes[4];
        if version != VERSION {
            return Err(format!(
                "REVOCATION_HOLD_DECODE_UNSUPPORTED_VERSION: {version}"
            ));
        }
        let mut pos = 5usize;
        let mut kind: Option<HoldKind> = None;
        let mut device_id: Option<u16> = None;
        let mut identity_generation: Option<u64> = None;
        let mut revoked_access_epoch: Option<u64> = None;
        let mut recorded_at_us: Option<u64> = None;
        let mut event_digest: Option<[u8; 32]> = None;
        let mut identity_public_key_hash: Option<[u8; 32]> = None;

        for (index, (expected_tag, expected_len)) in EXPECTED_FIELDS.iter().enumerate() {
            // tag(1) + len(2)
            if bytes.len() - pos < 3 {
                return Err(format!(
                    "REVOCATION_HOLD_DECODE_TRUNCATED: field {} header incomplete at {pos}",
                    index + 1
                ));
            }
            let tag = bytes[pos];
            let len = u16::from_le_bytes([bytes[pos + 1], bytes[pos + 2]]) as usize;
            pos += 3;
            if tag != *expected_tag {
                return Err(format!(
                    "REVOCATION_HOLD_DECODE_UNEXPECTED_FIELD: at {} got tag {tag}, want {expected_tag}",
                    index + 1
                ));
            }
            if len != *expected_len {
                return Err(format!(
                    "REVOCATION_HOLD_DECODE_BAD_FIELD_LENGTH: tag {tag} len {len}, want {expected_len}"
                ));
            }
            if bytes.len() - pos < len {
                return Err(format!(
                    "REVOCATION_HOLD_DECODE_TRUNCATED: tag {tag} value incomplete at {pos}"
                ));
            }
            let value = &bytes[pos..pos + len];
            pos += len;
            match tag {
                TAG_KIND => {
                    kind = Some(match value[0] {
                        0 => HoldKind::RevokeAccess,
                        1 => HoldKind::RevokeIdentity,
                        other => {
                            return Err(format!(
                                "REVOCATION_HOLD_DECODE_UNKNOWN_KIND: {other}"
                            ))
                        }
                    });
                }
                TAG_DEVICE_ID => {
                    device_id = Some(u16::from_le_bytes([value[0], value[1]]));
                }
                TAG_IDENTITY_GENERATION => {
                    identity_generation = Some(u64::from_le_bytes([
                        value[0], value[1], value[2], value[3], value[4], value[5], value[6],
                        value[7],
                    ]));
                }
                TAG_REVOKED_ACCESS_EPOCH => {
                    revoked_access_epoch = Some(u64::from_le_bytes([
                        value[0], value[1], value[2], value[3], value[4], value[5], value[6],
                        value[7],
                    ]));
                }
                TAG_RECORDED_AT_US => {
                    recorded_at_us = Some(u64::from_le_bytes([
                        value[0], value[1], value[2], value[3], value[4], value[5], value[6],
                        value[7],
                    ]));
                }
                TAG_EVENT_DIGEST => {
                    let mut d = [0u8; 32];
                    d.copy_from_slice(value);
                    event_digest = Some(d);
                }
                TAG_IDENTITY_PUBLIC_KEY_HASH => {
                    let mut h = [0u8; 32];
                    h.copy_from_slice(value);
                    identity_public_key_hash = Some(h);
                }
                _ => unreachable!("tag checked against EXPECTED_FIELDS"),
            }
        }
        if pos != bytes.len() {
            return Err(format!(
                "REVOCATION_HOLD_DECODE_TRAILING_BYTES: {} unexpected byte(s) after last field",
                bytes.len() - pos
            ));
        }
        Ok(Self {
            kind: kind.expect("kind field present"),
            device_id: device_id.expect("device_id field present"),
            identity_generation: identity_generation.expect("identity_generation field present"),
            revoked_access_epoch: revoked_access_epoch
                .expect("revoked_access_epoch field present"),
            recorded_at_us: recorded_at_us.expect("recorded_at_us field present"),
            event_digest: event_digest.expect("event_digest field present"),
            identity_public_key_hash: identity_public_key_hash
                .expect("identity_public_key_hash field present"),
        })
    }

    /// 判断在本地已存在本 hold 时，给定当前设备要启动的授权视图是否被允许。
    ///
    /// - `device_id` 不同 -> 允许（本 hold 不属于此设备，不拦）；
    /// - [`HoldKind::RevokeAccess`]：仅当身份代际未变、本地 `access_epoch`
    ///   严格大于被撤销 epoch、且引用了本撤销事件摘要时才允许；
    /// - [`HoldKind::RevokeIdentity`]：仅当身份代际严格更大、或公钥哈希已不同
    ///   于被撤销时的哈希（换成新身份密钥）时才允许；同身份时无论
    ///   `access_epoch` 多大一律拒绝。
    pub fn check_local_startup(&self, local: &LocalIdentityView) -> Result<(), String> {
        if local.device_id != self.device_id {
            return Ok(());
        }
        match self.kind {
            HoldKind::RevokeAccess => {
                if local.identity_generation != self.identity_generation {
                    return Err(format!(
                        "REVOCATION_HOLD_ACCESS_IDENTITY_GENERATION_CHANGED: hold generation {}, local generation {}",
                        self.identity_generation, local.identity_generation
                    ));
                }
                if local.access_epoch <= self.revoked_access_epoch {
                    return Err(format!(
                        "REVOCATION_HOLD_ACCESS_STALE_EPOCH: local access_epoch {} not > revoked {}",
                        local.access_epoch, self.revoked_access_epoch
                    ));
                }
                if local.references_revocation_digest != Some(self.event_digest) {
                    return Err(
                        "REVOCATION_HOLD_ACCESS_MISSING_REVOCATION_REFERENCE: new epoch does not reference revocation event digest"
                            .into(),
                    );
                }
                Ok(())
            }
            HoldKind::RevokeIdentity => {
                let newer_generation = local.identity_generation > self.identity_generation;
                let different_key =
                    local.identity_public_key_hash != self.identity_public_key_hash;
                // 放行条件：新代际（严格更大）或全新密钥。注意不能只靠
                // “代际不同”——代际回退/相等且密钥相同仍是被吊销的同一身份。
                if newer_generation || different_key {
                    // 公钥哈希相同却宣称新代际时仍放行（代际严格更大即视为新身份轮换）；
                    // 公钥哈希不同也放行（换了全新密钥）。其余情况拒绝。
                    return Ok(());
                }
                Err(format!(
                    "REVOCATION_HOLD_IDENTITY_STILL_REVOKED: identity_generation {} (hold {}), same identity key; access_epoch {} does not resurrect revoked identity",
                    local.identity_generation, self.identity_generation, local.access_epoch
                ))
            }
        }
    }
}

fn hold_path(dir: &Path) -> PathBuf {
    dir.join(HOLD_FILENAME)
}

#[cfg(unix)]
fn mode_of(md: &std::fs::Metadata) -> u32 {
    md.permissions().mode() & 0o7777
}

#[cfg(unix)]
fn ensure_dir_0700(dir: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(dir) {
        Ok(md) => {
            if md.file_type().is_symlink() || !md.is_dir() {
                return Err("REVOCATION_HOLD_DIR_INVALID: hold dir is not a plain directory".into());
            }
            if mode_of(&md) != 0o700 {
                std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
                    .map_err(|e| format!("REVOCATION_HOLD_DIR_CHMOD_FAILED: {e}"))?;
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // 先建父链（fs::create_dir_all），叶子目录本身以 0700 经 DirBuilder
            // 创建（DirBuilder::create_dir_all 在 stable 上不可用）。
            if let Some(parent) = dir.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| format!("REVOCATION_HOLD_DIR_CREATE_FAILED: {e}"))?;
                }
            }
            match std::fs::DirBuilder::new().mode(0o700).create(dir) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => {
                    return Err(format!("REVOCATION_HOLD_DIR_CREATE_FAILED: {e}"));
                }
            }
            // create_dir_all 在父目录已存在时 mode 可能未应用到目标本身（取决于
            // 既有 umask 与是否逐级创建），显式收敛为 0700，确保契约成立。
            std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .map_err(|e| format!("REVOCATION_HOLD_DIR_CHMOD_FAILED: {e}"))?;
            Ok(())
        }
        Err(e) => Err(format!("REVOCATION_HOLD_DIR_STAT_FAILED: {e}")),
    }
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> Result<(), String> {
    let f = File::open(dir).map_err(|e| format!("REVOCATION_HOLD_DIR_OPEN_FAILED: {e}"))?;
    f.sync_all()
        .map_err(|e| format!("REVOCATION_HOLD_DIR_SYNC_FAILED: {e}"))
}

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn tmp_path(dir: &Path) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let rand = nanos ^ (n.wrapping_mul(0x9E37_79B9_7F4A_7C15)) ^ ((std::process::id() as u64) << 32);
    dir.join(format!(".tmp-{rand:016x}-{n}"))
}

/// 原子持久化 hold：目录收敛 0700；同目录 `.tmp-*` 写（0600）+ `sync_all` +
/// `rename` 原子替换 + 目录 `sync_all`。失败时尽力清理临时文件。
pub fn save_hold(dir: &Path, hold: &RevocationHold) -> Result<(), String> {
    #[cfg(unix)]
    ensure_dir_0700(dir)?;
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir).map_err(|e| format!("REVOCATION_HOLD_DIR_CREATE_FAILED: {e}"))?;

    let target = hold_path(dir);
    let tmp = tmp_path(dir);
    let bytes = hold.encode();

    let write_result = (|| -> Result<(), String> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts
            .open(&tmp)
            .map_err(|e| format!("REVOCATION_HOLD_TMP_CREATE_FAILED: {e}"))?;
        file.write_all(&bytes)
            .map_err(|e| format!("REVOCATION_HOLD_TMP_WRITE_FAILED: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("REVOCATION_HOLD_TMP_SYNC_FAILED: {e}"))?;
        drop(file);
        std::fs::rename(&tmp, &target)
            .map_err(|e| format!("REVOCATION_HOLD_RENAME_FAILED: {e}"))?;
        #[cfg(unix)]
        std::fs::set_permissions(
            &target,
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )
        .map_err(|e| format!("REVOCATION_HOLD_CHMOD_FAILED: {e}"))?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write_result?;

    #[cfg(unix)]
    sync_dir(dir)?;
    #[cfg(not(unix))]
    {
        let _ = File::open(dir).and_then(|f| f.sync_all());
    }
    Ok(())
}

/// 读取 hold。文件不存在 -> `Ok(None)`；存在但为 symlink / 非普通文件 /
/// 权限非 0600 / 编码损坏 -> `Err`（严格拒绝，绝不静默放行）。
pub fn load_hold(dir: &Path) -> Result<Option<RevocationHold>, String> {
    let path = hold_path(dir);
    let md = match std::fs::symlink_metadata(&path) {
        Ok(md) => md,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("REVOCATION_HOLD_STAT_FAILED: {e}")),
    };
    let ft = md.file_type();
    if ft.is_symlink() {
        return Err("REVOCATION_HOLD_SYMLINK_REJECTED: hold file must not be a symlink".into());
    }
    if !md.is_file() {
        return Err("REVOCATION_HOLD_NOT_REGULAR_FILE: hold path is not a regular file".into());
    }
    #[cfg(unix)]
    if mode_of(&md) != 0o600 {
        return Err(format!(
            "REVOCATION_HOLD_PERMISSIONS_REJECTED: mode {:04o}, want 0600",
            mode_of(&md)
        ));
    }
    let bytes = std::fs::read(&path)
        .map_err(|e| format!("REVOCATION_HOLD_READ_FAILED: {e}"))?;
    let hold = RevocationHold::decode(&bytes)?;
    Ok(Some(hold))
}

/// 若存在 hold 且 `local` 满足解除条件，则原子删除 hold 并 fsync 目录，
/// 返回 `Ok(true)`；无 hold 返回 `Ok(true)`；不满足则返回明确封禁原因码
/// 的 `Err` 且保留 hold 文件（绝不删除）。
pub fn clear_hold_if_satisfied(
    dir: &Path,
    local: &LocalIdentityView,
) -> Result<bool, String> {
    let hold = match load_hold(dir)? {
        None => return Ok(true),
        Some(h) => h,
    };
    // 不满足 -> Err 且不删除文件。
    hold.check_local_startup(local)?;
    let path = hold_path(dir);
    // 删除前复核不是 symlink（防 TOCTOU 窗口中被替换为 symlink 后误删目标外文件：
    // remove_file 对 symlink 本身只删链接，此处复核语义更明确）。
    #[cfg(unix)]
    if let Ok(md) = std::fs::symlink_metadata(&path) {
        if md.file_type().is_symlink() {
            return Err("REVOCATION_HOLD_SYMLINK_REJECTED: refusing to clear symlinked hold".into());
        }
    }
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(e) => return Err(format!("REVOCATION_HOLD_DELETE_FAILED: {e}")),
    }
    #[cfg(unix)]
    sync_dir(dir)?;
    #[cfg(not(unix))]
    {
        let _ = File::open(dir).and_then(|f| f.sync_all());
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    fn access_hold() -> RevocationHold {
        RevocationHold {
            kind: HoldKind::RevokeAccess,
            device_id: 7,
            identity_generation: 3,
            revoked_access_epoch: 10,
            event_digest: digest(0xAA),
            recorded_at_us: 1_700_000_000_000_000,
            identity_public_key_hash: digest(0x11),
        }
    }

    fn identity_hold() -> RevocationHold {
        RevocationHold {
            kind: HoldKind::RevokeIdentity,
            device_id: 7,
            identity_generation: 3,
            revoked_access_epoch: 0,
            event_digest: digest(0xBB),
            recorded_at_us: 1_700_000_000_000_000,
            identity_public_key_hash: digest(0x11),
        }
    }

    fn local(
        device_id: u16,
        generation: u64,
        epoch: u64,
        reference: Option<[u8; 32]>,
        key_hash: [u8; 32],
    ) -> LocalIdentityView {
        LocalIdentityView {
            device_id,
            identity_generation: generation,
            access_epoch: epoch,
            references_revocation_digest: reference,
            identity_public_key_hash: key_hash,
        }
    }

    /// 测试临时根：$HOME/.boreas-test-fixtures-<pid>/（0700）下的唯一子目录，
    /// 不用 /tmp。每个用例独立子目录，结束时清理。
    fn test_dir(name: &str) -> PathBuf {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        let root = home.join(format!(".boreas-test-fixtures-{}", std::process::id()));
        #[cfg(unix)]
        {
            let _ = std::fs::DirBuilder::new().mode(0o700).recursive(true).create(&root);
            let _ = std::fs::set_permissions(
                &root,
                std::os::unix::fs::PermissionsExt::from_mode(0o700),
            );
        }
        let counter = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = root.join(format!("{name}-{counter}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create test dir");
        dir
    }

    fn cleanup(dir: &Path) {
        let _ = std::fs::remove_dir_all(dir);
        if let Some(parent) = dir.parent() {
            let _ = std::fs::remove_dir(parent);
        }
    }

    #[test]
    fn encode_decode_round_trip() {
        for hold in [access_hold(), identity_hold()] {
            let bytes = hold.encode();
            assert!(bytes.starts_with(b"BVH1"));
            assert_eq!(RevocationHold::decode(&bytes).expect("decode"), hold);
        }
    }

    #[test]
    fn decode_rejects_bad_magic() {
        let mut bytes = access_hold().encode();
        bytes[0] = b'X';
        let err = RevocationHold::decode(&bytes).expect_err("bad magic must fail");
        assert!(
            err.contains("BAD_MAGIC"),
            "err should name bad magic, got: {err}"
        );
    }

    #[test]
    fn decode_rejects_truncated_by_one_byte() {
        let bytes = access_hold().encode();
        let cut = &bytes[..bytes.len() - 1];
        let err = RevocationHold::decode(cut).expect_err("truncated must fail");
        assert!(
            err.contains("TRUNCATED"),
            "err should name truncation, got: {err}"
        );
    }

    #[test]
    fn decode_rejects_trailing_extra_byte() {
        let mut bytes = access_hold().encode();
        bytes.push(0xFF);
        let err = RevocationHold::decode(&bytes).expect_err("trailing byte must fail");
        assert!(
            err.contains("TRAILING"),
            "err should name trailing bytes, got: {err}"
        );
    }

    #[test]
    fn revoke_access_rejects_old_epoch() {
        let hold = access_hold(); // revoked epoch = 10
        for epoch in [9u64, 10u64] {
            let view = local(7, 3, epoch, Some(digest(0xAA)), digest(0x11));
            let err = hold
                .check_local_startup(&view)
                .expect_err("old epoch must be rejected");
            assert!(
                err.contains("STALE_EPOCH") || err.contains("REVOCATION_HOLD"),
                "got: {err}"
            );
        }
    }

    #[test]
    fn revoke_access_rejects_newer_epoch_without_revocation_reference() {
        let hold = access_hold();
        // 更大 epoch 但未引用（None）或引用了错误摘要，都必须拒绝。
        for reference in [None, Some(digest(0xCC))] {
            let view = local(7, 3, 11, reference, digest(0x11));
            let err = hold
                .check_local_startup(&view)
                .expect_err("unreferenced new epoch must be rejected");
            assert!(
                err.contains("MISSING_REVOCATION_REFERENCE"),
                "got: {err}"
            );
        }
    }

    #[test]
    fn revoke_access_allows_newer_epoch_with_matching_reference() {
        let hold = access_hold();
        let view = local(7, 3, 11, Some(digest(0xAA)), digest(0x11));
        hold.check_local_startup(&view)
            .expect("newer epoch + matching reference must pass");
    }

    #[test]
    fn revoke_access_rejects_changed_identity_generation() {
        let hold = access_hold();
        let view = local(7, 4, 99, Some(digest(0xAA)), digest(0x11));
        let err = hold
            .check_local_startup(&view)
            .expect_err("generation change must not satisfy RevokeAccess");
        assert!(err.contains("IDENTITY_GENERATION_CHANGED"), "got: {err}");
    }

    #[test]
    fn other_device_is_not_blocked() {
        let hold = access_hold();
        let view = local(8, 3, 1, None, digest(0x11));
        hold.check_local_startup(&view)
            .expect("hold of another device must not block");
    }

    #[test]
    fn revoke_identity_rejects_same_identity_even_with_huge_epoch() {
        let hold = identity_hold();
        let view = local(7, 3, u64::MAX, Some(digest(0xBB)), digest(0x11));
        let err = hold
            .check_local_startup(&view)
            .expect_err("revoked identity must stay blocked regardless of epoch");
        assert!(err.contains("STILL_REVOKED"), "got: {err}");
    }

    #[test]
    fn revoke_identity_allows_newer_generation() {
        let hold = identity_hold();
        // 更大代际 = 新身份放行（即便 epoch 仍是 0）。
        let view = local(7, 4, 0, None, digest(0x11));
        hold.check_local_startup(&view)
            .expect("strictly newer identity generation must pass");
    }

    #[test]
    fn revoke_identity_allows_new_public_key_hash() {
        let hold = identity_hold();
        // 同代际但换了全新密钥（公钥哈希不同）放行。
        let view = local(7, 3, 0, None, digest(0x22));
        hold.check_local_startup(&view)
            .expect("different identity key hash must pass");
    }

    #[test]
    fn revoke_identity_rejects_older_generation_with_same_key() {
        let hold = identity_hold();
        let view = local(7, 2, u64::MAX, None, digest(0x11));
        hold.check_local_startup(&view)
            .expect_err("older generation with same key must stay blocked");
    }

    #[test]
    fn persistence_round_trip_and_clear_semantics() {
        let dir = test_dir("persist");
        let hold = access_hold();
        save_hold(&dir, &hold).expect("save");

        // 落盘后重新 load 应完全一致。
        let loaded = load_hold(&dir).expect("load").expect("hold present");
        assert_eq!(loaded, hold);

        let path = hold_path(&dir);
        assert!(path.exists());

        // 失败路径：旧 epoch -> Err 且文件保留不删。
        let blocked = local(7, 3, 10, Some(digest(0xAA)), digest(0x11));
        let err = clear_hold_if_satisfied(&dir, &blocked)
            .expect_err("blocked startup must error");
        assert!(err.contains("STALE_EPOCH"), "got: {err}");
        assert!(path.exists(), "failed clear must retain hold file");
        assert!(load_hold(&dir).expect("reload").is_some());

        // 成功路径：更大 epoch + 引用摘要匹配 -> Ok(true) 且文件删除。
        let allowed = local(7, 3, 11, Some(digest(0xAA)), digest(0x11));
        assert!(clear_hold_if_satisfied(&dir, &allowed).expect("clear"));
        assert!(!path.exists(), "successful clear must delete hold file");
        assert!(load_hold(&dir).expect("load after clear").is_none());

        // 无 hold 时 clear 恒 Ok(true)。
        assert!(clear_hold_if_satisfied(&dir, &blocked).expect("no hold is clear"));

        cleanup(&dir);
    }

    #[test]
    fn save_creates_dir_0700_and_file_0600() {
        let base = test_dir("perms-create");
        let dir = base.join("nested-hold-dir");
        save_hold(&dir, &access_hold()).expect("save creates dir");
        #[cfg(unix)]
        {
            let dmd = std::fs::metadata(&dir).expect("dir metadata");
            assert_eq!(mode_of(&dmd), 0o700, "dir must be 0700");
            let fmd = std::fs::metadata(hold_path(&dir)).expect("file metadata");
            assert_eq!(mode_of(&fmd), 0o600, "file must be 0600");
        }
        // 已存在但权限错误（0755）的目录应在 save 时被修正为 0700。
        #[cfg(unix)]
        {
            std::fs::set_permissions(
                &dir,
                std::os::unix::fs::PermissionsExt::from_mode(0o755),
            )
            .expect("chmod 0755");
            save_hold(&dir, &access_hold()).expect("save fixes dir perms");
            let dmd = std::fs::metadata(&dir).expect("dir metadata after fix");
            assert_eq!(mode_of(&dmd), 0o700, "dir must be corrected to 0700");
        }
        cleanup(&base);
    }

    #[test]
    fn load_hold_rejects_0644_permissions() {
        let dir = test_dir("perms-0644");
        save_hold(&dir, &access_hold()).expect("save");
        #[cfg(unix)]
        std::fs::set_permissions(
            hold_path(&dir),
            std::os::unix::fs::PermissionsExt::from_mode(0o644),
        )
        .expect("chmod 0644");
        let err = load_hold(&dir).expect_err("0644 hold must be rejected");
        assert!(err.contains("PERMISSIONS_REJECTED"), "got: {err}");
        cleanup(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn load_hold_rejects_symlink() {
        let dir = test_dir("symlink");
        // 真实 hold 写到别处，目标路径放一个指向它的 symlink。
        let real = dir.join("real.bin");
        std::fs::write(&real, access_hold().encode()).expect("write real");
        std::os::unix::fs::symlink(&real, hold_path(&dir)).expect("symlink");
        let err = load_hold(&dir).expect_err("symlinked hold must be rejected");
        assert!(err.contains("SYMLINK_REJECTED"), "got: {err}");
        cleanup(&dir);
    }

    #[test]
    fn load_hold_missing_file_is_none() {
        let dir = test_dir("missing");
        assert!(load_hold(&dir).expect("missing -> None").is_none());
        cleanup(&dir);
    }
}