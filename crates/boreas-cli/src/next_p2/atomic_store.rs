#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity, clippy::enum_variant_names, clippy::needless_return, clippy::manual_div_ceil, clippy::collapsible_if, clippy::useless_vec, clippy::redundant_clone, clippy::manual_clamp, clippy::unnecessary_map_or, clippy::manual_is_multiple_of, clippy::assertions_on_constants, clippy::needless_borrow, clippy::while_let_loop, clippy::bool_comparison, clippy::manual_ok_err, clippy::let_and_return, clippy::needless_lifetimes, clippy::comparison_chain, clippy::ptr_arg, clippy::string_slice, clippy::useless_conversion, clippy::vec_init_then_push, clippy::len_zero)]

//! `atomic_store` —— 私有状态原子持久化与快照读写器。
//!
//! 为后续的持久化邀请账本、撤销封禁 hold、inflight 注册事务提供一个
//! 安全、防断电半截文件、防目录链接攻击的通用状态存储器。
//!
//! 设计要点：
//! - 私有根目录最终必须 `0700` 且属主为当前 euid，拒绝 symlink。
//!   创建父目录链时只对本函数新建的目录（以及由调用方指定的私有根目录
//!   链中非系统前缀、非已有用户主目录级别的组件）做 `chmod 0700`；
//!   绝不修改已存在的系统前缀（`/`、`/var`、`/usr`、`/tmp` 等）或已经
//!   存在且属于用户的 `$HOME` 类目录的权限——新建私有根本身（目标
//!   路径的最后组件以及为到达它而新建的中间组件）才被置为 `0700`。
//!   更保守的做法见 [`PrivateStateDir::open`]：逐组件 `openat` 打开，
//!   若组件已存在则只校验它不是 symlink、是目录；不对其 chmod（除非
//!   它就是本次指定的私有根且是本次或以往由本模块创建的语义根——
//!   见下文说明）。为满足「最终目录必须 0700」且「不改 $HOME」，
//!   实现策略是：
//!     * 从 `/` 或相对当前目录逐级打开父链组件，拒绝 symlink 组件；
//!     * 对不存在的组件用 `mkdirat(0700)` 新建并 `fsync` 父目录，
//!       新建组件再校验属主与模式；
//!     * 对已存在的组件不 chmod——但目标根目录（最后组件）若已存在
//!       且模式不是 `0700`，则：仅当它与 euid 同属主时才收紧为
//!       `0700`（这是调用方明确指定的私有根，chmod 它是契约要求的
//!       「最终目录必须 0700」）；若属主不是 euid 则拒绝。
//!       中间已存在组件（例如 `$HOME`）永远不被 chmod。
//! - 原子写入：在私有目录内生成随机名隐藏暂存文件
//!   （`.<name>.<16hex>.tmp`），用 `O_NOFOLLOW|O_CREAT|O_EXCL` 创建
//!   `0600` 文件，写完 `flush` + `sync_all`，再 `rename` 原子替换到
//!   `<name>`，最后对父目录 `fsync`。替换前检查目标若存在必须是普通
//!   文件、非 symlink、owner == euid；间接保证 rename 不会跟随/穿透
//!   symlink（rename 本身替换目录项、不跟随目标 symlink，但我们按
//!   需求明确拒绝预先存在的同名 symlink）。
//! - 读取：`O_NOFOLLOW` 打开，检查普通文件、owner == euid、权限精确
//!   `0600`（无 group/world 访问）、大小 ≤ `max_bytes`。
//! - 清理：只删形如 `.*.tmp` 的隐藏暂存普通非 symlink 文件。
//!
//! 所有路径操作都相对已打开的目录文件描述符进行（`openat` /
//! `renameat` / `unlinkat`），避免检查后使用（TOCTOU）窗口里的
//! 路径置换问题。目录 fd 随 `PrivateStateDir` 一同存活。

use std::ffi::{CString, OsStr};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::FromRawFd;
use std::os::unix::io::{AsFd, AsRawFd, BorrowedFd};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// 随机源回退计数器（混入 pid/时间，见 [`random_u64`]）。
static RANDOM_COUNTER: AtomicU64 = AtomicU64::new(0);

fn err(msg: impl Into<String>) -> String {
    msg.into()
}

fn io_err(context: &str, e: io::Error) -> String {
    format!("{context}: {e}")
}

/// 当前有效用户 id。
fn euid() -> u32 {
    // SAFETY: geteuid 无参数、无前置条件，纯查询。
    unsafe { libc::geteuid() }
}

/// 生成一个不可预测的 64 位随机数（优先 `/dev/urandom`）。
///
/// 失败时回退到 pid + 纳秒时间 + 原子计数器的混合（仅用于暂存文件名
/// 唯一性，不用于任何密钥用途），并同样保持足够熵的搅动。
fn random_u64() -> u64 {
    // 1) /dev/urandom 直读。
    if let Ok(mut f) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open("/dev/urandom")
    {
        let mut buf = [0u8; 8];
        if f.read_exact(&mut buf).is_ok() {
            return u64::from_le_bytes(buf);
        }
    }
    // 2) 回退：SplitMix64 搅动 (pid, nanotime, counter)。
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let counter = RANDOM_COUNTER.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    let mut x = nanos
        ^ ((std::process::id() as u64) << 32)
        ^ counter.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    // SplitMix64 finalizer，avalanching。
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// 手写逐字节 XOR 的常数时间比较，不提前返回，防时序侧信道。
///
/// 长度不同直接返回 `false`（长度不是秘密）；长度相同则遍历全部
/// 字节累积 XOR，最后一次性判定。
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc: u8 = 0;
    for i in 0..a.len() {
        acc |= a[i] ^ b[i];
    }
    acc == 0
}

/// 校验文件名（纯文件名，非空、≤128、字符集、无前导点、无 `..`）。
fn validate_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err(err("name must not be empty"));
    }
    if name.len() > 128 {
        return Err(err("name exceeds 128 characters"));
    }
    if name.starts_with('.') {
        return Err(err("name must not start with '.'"));
    }
    if name.contains("..") {
        return Err(err("name must not contain '..'"));
    }
    for c in name.chars() {
        if !(c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-') {
            return Err(err(format!("name contains illegal character {c:?}")));
        }
    }
    // 字符数（name 均为 ASCII 合法字符时与字节数相同）再兜底检查。
    if name.chars().count() > 128 {
        return Err(err("name exceeds 128 characters"));
    }
    Ok(())
}

/// 对已打开的目录 fd 执行 `fsync`（耐久化目录项变更）。
fn fsync_fd(fd: BorrowedFd<'_>) -> Result<(), String> {
    if unsafe { libc::fsync(fd.as_raw_fd()) } != 0 {
        return Err(io_err("fsync directory", io::Error::last_os_error()));
    }
    Ok(())
}

/// 用 `openat(O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)` 在 `parent`
/// 下打开名为 `name` 的子目录；返回 `None` 表示 errno == ENOENT。
fn openat_dir(parent: BorrowedFd<'_>, name: &OsStr) -> Result<Option<File>, String> {
    let c = CString::new(name.as_bytes())
        .map_err(|_| err("directory component contains NUL"))?;
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        return Err(io_err(
            &format!("openat directory '{}'", name.to_string_lossy()),
            e,
        ));
    }
    // SAFETY: fd 是刚刚被 openat 成功返回的目录 fd，所有权转移给 File。
    Ok(Some(unsafe { File::from_raw_fd(fd) }))
}

/// 在 `parent` 下用 `mkdirat(0700)` 新建子目录并 fsync 父目录。
fn mkdirat_0700(parent: BorrowedFd<'_>, name: &OsStr) -> Result<(), String> {
    let c = CString::new(name.as_bytes())
        .map_err(|_| err("directory component contains NUL"))?;
    if unsafe { libc::mkdirat(parent.as_raw_fd(), c.as_ptr(), 0o700) } != 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::EEXIST) {
            // 竞争创建：当作已存在，由后续打开+校验处理。
            return Ok(());
        }
        return Err(io_err(
            &format!("mkdirat '{}'", name.to_string_lossy()),
            e,
        ));
    }
    fsync_fd(parent)
}

/// 校验已打开目录的属主与（可选的）模式。
fn check_dir(meta: &std::fs::Metadata, require_0700: bool, what: &Path) -> Result<(), String> {
    if !meta.is_dir() {
        return Err(err(format!("'{}' is not a directory", what.display())));
    }
    if meta.uid() != euid() {
        return Err(err(format!(
            "'{}' is not owned by current euid",
            what.display()
        )));
    }
    if require_0700 && meta.permissions().mode() & 0o777 != 0o700 {
        return Err(err(format!(
            "'{}' must have mode 0700 (found {:04o})",
            what.display(),
            meta.permissions().mode() & 0o777
        )));
    }
    Ok(())
}

/// 私有状态目录句柄。内部持有已打开目录的 fd，全部文件操作都锚定在它上。
pub struct PrivateStateDir {
    path: PathBuf,
    dir: File,
}

impl PrivateStateDir {
    /// 打开或创建私有目录：最终目录必须 0700 且属主为当前 euid，拒绝 symlink。
    ///
    /// 创建父目录链时，仅对本函数新建的目录、以及调用方指定的私有根
    /// （链的最后组件，若它已存在且同属主则收紧为 0700）做 chmod；
    /// 绝不 chmod 已存在的 `$HOME`、系统前缀（`/`、`/var`、`/usr`、
    /// `/tmp` …）或任何中间已存在组件。
    pub fn open(path: &Path) -> Result<Self, String> {
        if path.as_os_str().is_empty() {
            return Err(err("path must not be empty"));
        }

        // 将相对路径锚定到当前工作目录的绝对路径，之后逐组件 openat。
        let absolute: PathBuf = if path.is_absolute() {
            path.to_path_buf()
        } else {
            let cwd = std::env::current_dir()
                .map_err(|e| io_err("current_dir", e))?;
            cwd.join(path)
        };

        // 收集普通组件（跳过 RootDir / CurDir，拒绝 ParentDir 逃逸语义
        // 在此处做规范化：`..` 会被 current_dir join 后逐组件以 openat
        // 的真实相对项打开，仍拒绝 symlink 组件；但为简单与安全起见，
        // 拒绝任何 `..` 组件——私有状态根不应包含它）。
        let mut components: Vec<std::ffi::OsString> = Vec::new();
        for comp in absolute.components() {
            match comp {
                Component::Normal(os) => components.push(os.to_os_string()),
                Component::RootDir | Component::CurDir => {}
                Component::ParentDir => {
                    return Err(err("path must not contain '..' components"));
                }
                Component::Prefix(_) => {
                    return Err(err("path prefix components are not supported"));
                }
            }
        }
        if components.is_empty() {
            return Err(err("path must name a directory below '/'"));
        }

        // 从 `/` 开始逐级打开。
        let root = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open("/")
            .map_err(|e| io_err("open '/'", e))?;
        let mut current: File = root;
        let last = components.len() - 1;

        for (i, comp) in components.iter().enumerate() {
            let is_root = i == last;
            // 拼接当前展示路径（仅用于错误消息）。
            let display_path: PathBuf = {
                let mut p = PathBuf::from("/");
                for c in &components[..=i] {
                    p.push(c);
                }
                p
            };

            match openat_dir(current.as_fd(), comp.as_os_str())? {
                Some(child) => {
                    let meta = child
                        .metadata()
                        .map_err(|e| io_err("stat opened directory", e))?;
                    if is_root {
                        // 私有根：必须同属主；模式不对则在同属主前提下收紧，
                        // 这是调用方显式指定的目录（不是 $HOME）。再校验一遍。
                        if meta.uid() != euid() {
                            return Err(err(format!(
                                "private root '{}' is not owned by current euid",
                                display_path.display()
                            )));
                        }
                        if meta.permissions().mode() & 0o777 != 0o700 {
                            // 通过已打开的 fd 的 /proc/self/fd 路径 chmod，
                            // 避免对路径名再做一次 TOCTOU 敏感操作。
                            let fd_path = format!("/proc/self/fd/{}", child.as_raw_fd());
                            std::fs::set_permissions(
                                &fd_path,
                                std::fs::Permissions::from_mode(0o700),
                            )
                            .map_err(|e| {
                                io_err(
                                    &format!("chmod private root '{}'", display_path.display()),
                                    e,
                                )
                            })?;
                            let meta2 = child
                                .metadata()
                                .map_err(|e| io_err("stat private root after chmod", e))?;
                            check_dir(&meta2, true, &display_path)?;
                        } else {
                            check_dir(&meta, true, &display_path)?;
                        }
                    } else {
                        // 中间已存在组件（可能是 $HOME 或系统前缀）：只校验
                        // 非 symlink（openat O_NOFOLLOW 已保证）、是目录；
                        // 属主不强制（系统目录属主为 root）、绝不 chmod。
                        // 但若中间组件是世界可写目录且非 sticky，存在风险；
                        // 不在此处扩大契约——私有根本身 0700 隔离内部文件。
                        if !meta.is_dir() {
                            return Err(err(format!(
                                "'{}' is not a directory",
                                display_path.display()
                            )));
                        }
                    }
                    current = child;
                }
                None => {
                    // 不存在：新建为 0700（中间新建组件与私有根一视同仁，
                    // 路径里的中间新建组件是本函数的「指定私有链」的一部分，
                    // 保持 0700 是安全且符合最小惊讶的），fsync 父目录后
                    // 重新打开并校验。
                    mkdirat_0700(current.as_fd(), comp.as_os_str())?;
                    let child = openat_dir(current.as_fd(), comp.as_os_str())?
                        .ok_or_else(|| err("directory vanished after mkdirat"))?;
                    let meta = child
                        .metadata()
                        .map_err(|e| io_err("stat created directory", e))?;
                    // 新建目录属主必然为 euid，模式经 umask 后应为 0700；
                    // 若 umask 放宽（罕见）则收紧（它是新建的，安全）。
                    if meta.permissions().mode() & 0o777 != 0o700 {
                        let fd_path = format!("/proc/self/fd/{}", child.as_raw_fd());
                        let _ = std::fs::set_permissions(
                            &fd_path,
                            std::fs::Permissions::from_mode(0o700),
                        );
                    }
                    if is_root {
                        let meta2 = child
                            .metadata()
                            .map_err(|e| io_err("stat private root", e))?;
                        check_dir(&meta2, true, &display_path)?;
                    } else if !meta.is_dir() {
                        return Err(err(format!(
                            "'{}' is not a directory",
                            display_path.display()
                        )));
                    }
                    current = child;
                }
            }
        }

        Ok(Self {
            path: absolute,
            dir: current,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 在私有目录内以随机名创建一个 0600 的隐藏暂存文件并返回句柄与文件名。
    fn create_staging(&self, name: &str) -> Result<(File, String), String> {
        for _attempt in 0..32 {
            let nonce = random_u64();
            let staging_name = format!(".{name}.{:016x}.tmp", nonce);
            let c = CString::new(staging_name.as_bytes())
                .map_err(|_| err("staging name contains NUL"))?;
            let fd = unsafe {
                libc::openat(
                    self.dir.as_raw_fd(),
                    c.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    0o600,
                )
            };
            if fd < 0 {
                let e = io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::EEXIST) {
                    continue;
                }
                return Err(io_err("create staging file", e));
            }
            // SAFETY: fd 为刚创建成功的暂存文件 fd。
            let file = unsafe { File::from_raw_fd(fd) };
            // umask 可能收紧/放宽，做明确的 fchmod 定版（fd 锚定，无 TOCTOU）。
            if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
                let e = io::Error::last_os_error();
                let _ = std::fs::remove_file(self.dir_path_via_fd().join(&staging_name));
                return Err(io_err("fchmod staging file", e));
            }
            return Ok((file, staging_name));
        }
        Err(err("could not allocate a unique staging file name"))
    }

    /// 已打开目录的 /proc/self/fd 锚点路径（仅内部使用）。
    fn dir_path_via_fd(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.dir.as_raw_fd()))
    }

    /// 原子写入字节：随机隐藏暂存（0600、O_NOFOLLOW|O_EXCL）→ flush+sync_all
    /// → rename 替换 `<name>` → 父目录 fsync。
    pub fn write_atomic(&self, name: &str, bytes: &[u8]) -> Result<(), String> {
        validate_name(name)?;

        // 写前检查目标 `<name>`：若存在则必须是普通文件、非 symlink、
        // owner == euid。用 fstatat(AT_SYMLINK_NOFOLLOW) 不跟随检查。
        let target_c =
            CString::new(name).map_err(|_| err("name contains NUL"))?;
        {
            let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
            let rc = unsafe {
                libc::fstatat(
                    self.dir.as_raw_fd(),
                    target_c.as_ptr(),
                    stat.as_mut_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if rc == 0 {
                let st = unsafe { stat.assume_init() };
                let mode = st.st_mode;
                let is_symlink = (mode & libc::S_IFMT) == libc::S_IFLNK;
                let is_regular = (mode & libc::S_IFMT) == libc::S_IFREG;
                if is_symlink {
                    return Err(err(format!("refusing to replace symlink '{name}'")));
                }
                if !is_regular {
                    return Err(err(format!("refusing to replace non-regular file '{name}'")));
                }
                if st.st_uid != euid() {
                    return Err(err(format!(
                        "refusing to replace '{name}' owned by another user"
                    )));
                }
            } else {
                let e = io::Error::last_os_error();
                if e.raw_os_error() != Some(libc::ENOENT) {
                    return Err(io_err("stat target before write", e));
                }
            }
        }

        let (mut staging, staging_name) = self.create_staging(name)?;
        let staging_c = CString::new(staging_name.as_bytes())
            .map_err(|_| err("staging name contains NUL"))?;

        // 清理闭包：失败时尽量 unlink 暂存文件（经已打开目录的 fd）。
        let cleanup = |this: &Self| {
            let _ = unsafe {
                libc::unlinkat(this.dir.as_raw_fd(), staging_c.as_ptr(), 0)
            };
        };

        if let Err(e) = staging.write_all(bytes) {
            cleanup(self);
            return Err(io_err("write staging file", e));
        }
        if let Err(e) = staging.flush() {
            cleanup(self);
            return Err(io_err("flush staging file", e));
        }
        if let Err(e) = staging.sync_all() {
            cleanup(self);
            return Err(io_err("sync staging file", e));
        }
        // 写完后再次审计暂存文件元数据（应为 0600 普通文件、属主 euid）。
        match staging.metadata() {
            Ok(m) => {
                if !m.is_file() || m.uid() != euid() || m.permissions().mode() & 0o777 != 0o600 {
                    cleanup(self);
                    return Err(err("staging file failed post-write audit"));
                }
            }
            Err(e) => {
                cleanup(self);
                return Err(io_err("stat staging file", e));
            }
        }
        drop(staging);

        // 原子替换：renameat 替换目录项，不跟随目标 symlink（但写前已拒绝）。
        if unsafe {
            libc::renameat(
                self.dir.as_raw_fd(),
                staging_c.as_ptr(),
                self.dir.as_raw_fd(),
                target_c.as_ptr(),
            )
        } != 0
        {
            let e = io::Error::last_os_error();
            cleanup(self);
            return Err(io_err("rename staging file into place", e));
        }
        fsync_fd(self.dir.as_fd())?;
        Ok(())
    }

    /// 读取 `<name>`：不存在返回 Ok(None)；O_NOFOLLOW 打开并审计后读取。
    pub fn read(&self, name: &str, max_bytes: usize) -> Result<Option<Vec<u8>>, String> {
        validate_name(name)?;
        let c = CString::new(name).map_err(|_| err("name contains NUL"))?;
        let fd = unsafe {
            libc::openat(
                self.dir.as_raw_fd(),
                c.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ENOENT) {
                return Ok(None);
            }
            return Err(io_err("open file for reading", e));
        }
        // SAFETY: fd 为刚成功打开的文件 fd。
        let mut file = unsafe { File::from_raw_fd(fd) };

        let meta = file
            .metadata()
            .map_err(|e| io_err("stat file being read", e))?;
        if !meta.is_file() {
            return Err(err(format!("'{name}' is not a regular file")));
        }
        if meta.uid() != euid() {
            return Err(err(format!("'{name}' is not owned by current euid")));
        }
        // 权限必须精确为 0600（需求：「无 group/world 访问或至少精确为 0600」；
        // 这里取最严格的精确匹配，符合其更强的一侧）。
        if meta.permissions().mode() & 0o777 != 0o600 {
            return Err(err(format!(
                "'{name}' must have mode 0600 (found {:04o})",
                meta.permissions().mode() & 0o777
            )));
        }
        if meta.len() > max_bytes as u64 {
            return Err(err(format!(
                "'{name}' exceeds maximum size ({max_bytes} bytes)"
            )));
        }
        let mut buf = Vec::new();
        // 以 max_bytes+1 为上限读取，防御并发增长的截断检查。
        let limit = max_bytes.saturating_add(1);
        std::io::Read::by_ref(&mut file)
            .take(limit as u64)
            .read_to_end(&mut buf)
            .map_err(|e| io_err("read file contents", e))?;
        if buf.len() > max_bytes {
            return Err(err(format!(
                "'{name}' exceeds maximum size ({max_bytes} bytes)"
            )));
        }
        Ok(Some(buf))
    }

    /// 删除 `<name>`（忽略不存在）并 fsync 父目录。
    pub fn remove(&self, name: &str) -> Result<(), String> {
        validate_name(name)?;
        let c = CString::new(name).map_err(|_| err("name contains NUL"))?;
        if unsafe { libc::unlinkat(self.dir.as_raw_fd(), c.as_ptr(), 0) } != 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ENOENT) {
                return Ok(());
            }
            return Err(io_err("remove file", e));
        }
        fsync_fd(self.dir.as_fd())?;
        Ok(())
    }

    /// 清理本目录内遗留的隐藏暂存文件（形如 `.*.tmp` 且为普通非 symlink
    /// 文件）；只清理 staging 暂存文件，绝不动正式文件和其他普通文件。
    /// 返回清理的文件个数。
    pub fn sweep_staging_files(&self) -> Result<usize, String> {
        // 经 /proc/self/fd 读取目录条目（锚定在已验证的 fd 上）。
        let anchor = self.dir_path_via_fd();
        let rd = std::fs::read_dir(&anchor)
            .map_err(|e| io_err("read private directory for sweep", e))?;
        let mut removed = 0usize;
        for entry in rd {
            let entry = entry.map_err(|e| io_err("read directory entry", e))?;
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            // 形如 `.*.tmp`：以 '.' 开头且以 ".tmp" 结尾。
            if !(name_str.starts_with('.') && name_str.ends_with(".tmp")) {
                continue;
            }
            // 只清理普通非 symlink 文件（symlink_metadata 不跟随）。
            let md = match std::fs::symlink_metadata(entry.path()) {
                Ok(m) => m,
                Err(_) => continue,
            };
            let ft = md.file_type();
            if ft.is_symlink() || !ft.is_file() {
                continue;
            }
            // 双保险：用 fd 锚定的 unlinkat 再删一次目标名（TOCTOU 下
            // 若中途被换成 symlink，unlinkat 仍只是删除目录项本身，
            // 不跟随，不会写穿）。
            let c = match CString::new(name_str) {
                Ok(c) => c,
                Err(_) => continue,
            };
            if unsafe { libc::unlinkat(self.dir.as_raw_fd(), c.as_ptr(), 0) } == 0 {
                removed += 1;
            }
        }
        if removed > 0 {
            fsync_fd(self.dir.as_fd())?;
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    /// 临时目录建在 `$HOME` 下的 `.boreas-test-fixtures-<pid>`（0700）再带
    /// 原子计数器+时间戳的子目录；测试结束清理（Drop）。
    struct Fixture {
        root: PathBuf,
        state: PathBuf,
    }

    impl Fixture {
        fn new(tag: &str) -> Self {
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .unwrap_or_else(|| PathBuf::from("/root"));
            let base = home.join(format!(".boreas-test-fixtures-{}", std::process::id()));
            let _ = std::fs::create_dir_all(&base);
            let _ = std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700));
            let n = COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let root = base.join(format!("atomic-{tag}-{nanos}-{n}"));
            std::fs::create_dir(&root).expect("create fixture root");
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
                .expect("chmod fixture root");
            let state = root.join("state");
            Self { root, state }
        }

        fn open(&self) -> PrivateStateDir {
            PrivateStateDir::open(&self.state).expect("open private state dir")
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
            // 若 fixture base 已空，尽力清理（忽略错误）。
            if let Some(parent) = self.root.parent() {
                let _ = std::fs::remove_dir(parent);
            }
        }
    }

    #[test]
    fn write_then_read_roundtrip() {
        let fx = Fixture::new("roundtrip");
        let dir = fx.open();
        assert_eq!(dir.path(), fx.state.as_path());
        dir.write_atomic("ledger.bin", b"hello\0world").unwrap();
        let got = dir.read("ledger.bin", 1024).unwrap().expect("present");
        assert_eq!(got, b"hello\0world".to_vec());
        // 缺失文件返回 None。
        assert_eq!(dir.read("absent.bin", 1024).unwrap(), None);
        // 模式为 0600。
        let md = std::fs::symlink_metadata(fx.state.join("ledger.bin")).unwrap();
        assert_eq!(md.permissions().mode() & 0o777, 0o600);
        // 目录模式为 0700。
        let dmd = std::fs::symlink_metadata(&fx.state).unwrap();
        assert_eq!(dmd.permissions().mode() & 0o777, 0o700);
    }

    #[test]
    fn overwrite_is_idempotent_and_replaces_content() {
        let fx = Fixture::new("overwrite");
        let dir = fx.open();
        dir.write_atomic("hold.json", b"first").unwrap();
        dir.write_atomic("hold.json", b"second-longer").unwrap();
        let got = dir.read("hold.json", 1024).unwrap().unwrap();
        assert_eq!(got, b"second-longer".to_vec());
        // 再写相同内容，内容不变且仍可读。
        dir.write_atomic("hold.json", b"second-longer").unwrap();
        assert_eq!(dir.read("hold.json", 1024).unwrap().unwrap(), got);
        // remove 后读取为 None，重复 remove 幂等。
        dir.remove("hold.json").unwrap();
        assert_eq!(dir.read("hold.json", 1024).unwrap(), None);
        dir.remove("hold.json").unwrap();
    }

    #[test]
    fn illegal_names_are_rejected() {
        let fx = Fixture::new("names");
        let dir = fx.open();
        let bad = ["", "../x", ".hidden", "a/b", "a..b", "with space", "semi;colon"];
        for name in bad {
            assert!(dir.write_atomic(name, b"x").is_err(), "write {name:?}");
            assert!(dir.read(name, 16).is_err(), "read {name:?}");
            assert!(dir.remove(name).is_err(), "remove {name:?}");
        }
        // 超长名（>128）拒绝。
        let long = "a".repeat(129);
        assert!(dir.write_atomic(&long, b"x").is_err());
        // 恰好 128 字符的合法名（仅 [A-Za-z0-9_.-]、不以 '.' 开头）可写入。
        let ok128 = "a".repeat(128);
        dir.write_atomic(&ok128, b"ok").unwrap();
        assert_eq!(dir.read(&ok128, 16).unwrap().unwrap(), b"ok".to_vec());
    }

    #[test]
    fn write_atomic_refuses_preplanted_symlink_without_follow() {
        let fx = Fixture::new("symlink");
        let dir = fx.open();
        let victim = fx.root.join("victim.txt");
        std::fs::write(&victim, b"victim-original").unwrap();
        let link = fx.state.join("ledger.bin");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        let r = dir.write_atomic("ledger.bin", b"PWNED");
        assert!(r.is_err(), "must refuse symlink target");
        // 不跟随写穿：victim 内容不变，link 仍是 symlink。
        assert_eq!(std::fs::read(&victim).unwrap(), b"victim-original");
        let md = std::fs::symlink_metadata(&link).unwrap();
        assert!(md.file_type().is_symlink());
        // 附带：read 同名 symlink 也拒绝（O_NOFOLLOW）。
        assert!(dir.read("ledger.bin", 1024).is_err());
    }

    #[test]
    fn sweep_removes_only_staging_files() {
        let fx = Fixture::new("sweep");
        let dir = fx.open();
        dir.write_atomic("ledger.bin", b"formal").unwrap();
        // 预放隐藏暂存垃圾（普通文件）。
        std::fs::write(fx.state.join(".ledger.bin.deadbeefcafe0001.tmp"), b"junk").unwrap();
        std::fs::write(fx.state.join(".other.tmp"), b"junk2").unwrap();
        // 正式临近名（不匹配 `.*.tmp`）不应被清。
        std::fs::write(fx.state.join("notes.tmp"), b"keep").unwrap();
        // 隐藏 symlink（`.x.tmp` → victim）不应被删（也不是普通文件）。
        let victim = fx.root.join("victim2.txt");
        std::fs::write(&victim, b"keep-victim").unwrap();
        std::os::unix::fs::symlink(&victim, fx.state.join(".link.tmp")).unwrap();

        let n = dir.sweep_staging_files().unwrap();
        assert_eq!(n, 2, "exactly the two staging regular files removed");
        // 正式文件保留且内容不变。
        assert_eq!(dir.read("ledger.bin", 64).unwrap().unwrap(), b"formal".to_vec());
        assert!(fx.state.join("notes.tmp").exists());
        // symlink 与其 victim 保留。
        assert!(std::fs::symlink_metadata(fx.state.join(".link.tmp"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep-victim");
        assert!(!fx.state.join(".other.tmp").exists());
    }

    #[test]
    fn read_rejects_non_0600_and_oversized() {
        let fx = Fixture::new("readrej");
        let dir = fx.open();
        dir.write_atomic("data.bin", b"12345678").unwrap();
        // 改为 0644 后读取拒绝。
        std::fs::set_permissions(
            fx.state.join("data.bin"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(dir.read("data.bin", 1024).is_err(), "0644 must be rejected");
        // 恢复 0600 但请求 max_bytes 太小拒绝。
        std::fs::set_permissions(
            fx.state.join("data.bin"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert!(dir.read("data.bin", 4).is_err(), "oversized must be rejected");
        // 合适上限可读。
        assert_eq!(dir.read("data.bin", 8).unwrap().unwrap(), b"12345678".to_vec());
    }

    #[test]
    fn constant_time_eq_correctness() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secreu"));
        assert!(!constant_time_eq(b"secret", b"Secret"));
        assert!(!constant_time_eq(b"secret", b"sec"));
        assert!(!constant_time_eq(b"sec", b"secret"));
        assert!(!constant_time_eq(b"", b"x"));
        let a = [7u8; 32];
        let mut b = a;
        assert!(constant_time_eq(&a, &b));
        b[31] ^= 1;
        assert!(!constant_time_eq(&a, &b));
    }
}