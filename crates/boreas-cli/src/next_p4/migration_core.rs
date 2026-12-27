#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity, clippy::enum_variant_names, clippy::needless_return, clippy::manual_div_ceil, clippy::collapsible_if, clippy::useless_vec, clippy::redundant_clone, clippy::manual_clamp, clippy::unnecessary_map_or, clippy::manual_is_multiple_of, clippy::assertions_on_constants, clippy::needless_borrow, clippy::while_let_loop, clippy::bool_comparison, clippy::manual_ok_err, clippy::let_and_return, clippy::needless_lifetimes, clippy::comparison_chain, clippy::ptr_arg, clippy::string_slice, clippy::useless_conversion, clippy::vec_init_then_push, clippy::len_zero)]

//! `migration_core` — v1–v3 旧配置只读迁移审核（Phase G，P4）。
//!
//! 只读解析旧版本配置和材料，列出可保留项、必须重签项、无法自动转换项；
//! 生成待审核的新版 v4 配置草稿。本模块绝不修改传入路径的任何文件、
//! 绝不自动激活草稿、绝不把私钥值写进任何报告字段或调试输出。

/// 一条迁移审核结论。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationFinding {
    /// 例如 `"listen_ports"`、`"network_id"`、`"private_key"`、`"service_locators"`。
    pub item: String,
    pub action: MigrationAction,
    /// 人类可读说明（中文），不得包含私钥原文。
    pub detail: String,
}

/// 迁移动作分类。
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MigrationAction {
    /// 可保留（如 NetworkID 字符串、公钥 pin、域名）。
    Preservable,
    /// 必须由 NetworkRoot 重新离线签发（如旧证书/旧 policy/旧 listener grant）。
    NeedsResign,
    /// 无法自动转换（如 v3 六个专用 service listener 端口必须收敛到最多 2 个）。
    CannotConvert,
}

/// 一次只读审核的完整报告。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationReport {
    pub source_files_read: Vec<std::path::PathBuf>,
    /// `"v3-multi-listener"` / `"v4-like"` / `"unknown"`。
    pub detected_format: String,
    pub findings: Vec<MigrationFinding>,
    /// 草稿 core.toml 文本（顶部注释写明需离线重签后人工审核启用，未自动激活）。
    pub draft_core_toml: String,
    /// 草稿 edge.toml 模板文本（同上注释）。
    pub draft_edge_toml: String,
    /// 是否检测到私钥材料（仅布尔提示，绝不输出私钥值本身）。
    pub contains_private_key_material: bool,
}

const MAX_FILES: usize = 64;
const MAX_FILE_BYTES: u64 = 256 * 1024;
const REDACTED: &str = "<private-key-present>";
const DRAFT_NOTICE: &str =
    "# DRAFT — 需要离线重签私有材料后人工审核启用，未自动激活";
const KNOWN_LISTENER_KINDS: &[&str] = &[
    "recovery",
    "bootstrap",
    "business",
    "control",
    "attachment",
    "identity-prelude",
];

/// 聚合扫描内部状态（不对外暴露）。
#[derive(Default)]
struct Scan {
    secrets: Vec<String>,
    private_material: bool,
    private_reference: bool,
    parse_failure_files: Vec<String>,
    listen_count: usize,
    listen_kinds: Vec<String>,
    listen_ports: Vec<u16>,
    has_services: bool,
    has_network_table: bool,
    versions: Vec<i64>,
    has_any_table: bool,
    /// 第一个合法 32-hex 网络 ID（小写规范化后）。
    valid_network_id: Option<String>,
    has_network_candidate: bool,
    direct_locators: Vec<String>,
    wss_locators: Vec<String>,
    has_certificate: bool,
    has_policy: bool,
    has_grant: bool,
    has_public_pin: bool,
}

fn finding(item: &str, action: MigrationAction, detail: String) -> MigrationFinding {
    MigrationFinding {
        item: item.to_owned(),
        action,
        detail,
    }
}

fn file_name_of(path: &std::path::Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

fn is_path_like(value: &str) -> bool {
    value.starts_with('/')
        || value.starts_with("./")
        || value.starts_with("../")
        || value.ends_with(".key")
        || value.ends_with(".pem")
        || value.ends_with(".der")
        || value.ends_with(".p8")
}

fn contains_pem_private_key(value: &str) -> bool {
    let upper = value.to_ascii_uppercase();
    upper.contains("BEGIN") && upper.contains("PRIVATE KEY")
}

fn is_private_key_name(key_lower: &str) -> bool {
    key_lower.contains("private") || key_lower.contains("secret")
}

/// 脱敏：替换已知私钥值、PEM 块与超长 hex 串。
fn sanitize(text: &str, secrets: &[String]) -> String {
    let mut owned: Vec<&String> = secrets.iter().filter(|s| !s.is_empty()).collect();
    owned.sort_by_key(|s| std::cmp::Reverse(s.len()));
    let mut out = text.to_owned();
    for secret in owned {
        if out.contains(secret.as_str()) {
            out = out.replace(secret.as_str(), REDACTED);
        }
    }
    // PEM 块（-----BEGIN ... -----END ... -----）整体替换。
    loop {
        let Some(start) = out.find("-----BEGIN") else {
            break;
        };
        let tail = &out[start..];
        let end = tail
            .find("-----END")
            .and_then(|at| tail[at..].find("-----").map(|rel| at + rel + 5));
        match end {
            Some(rel_end) => {
                let mut next = String::with_capacity(out.len());
                next.push_str(&out[..start]);
                next.push_str(REDACTED);
                next.push_str(&out[start + rel_end..]);
                out = next;
            }
            None => {
                let mut next = String::with_capacity(out.len());
                next.push_str(&out[..start]);
                next.push_str(REDACTED);
                out = next;
            }
        }
    }
    // 长度 >= 64 的连续 hex 串（网络 ID 为 32 hex，不受影响）。
    let mut scrubbed = String::with_capacity(out.len());
    let mut run = String::new();
    for ch in out.chars() {
        if ch.is_ascii_hexdigit() {
            run.push(ch);
        } else {
            if run.len() >= 64 {
                scrubbed.push_str(REDACTED);
            } else {
                scrubbed.push_str(&run);
            }
            run.clear();
            scrubbed.push(ch);
        }
    }
    if run.len() >= 64 {
        scrubbed.push_str(REDACTED);
    } else {
        scrubbed.push_str(&run);
    }
    scrubbed
}

fn is_valid_direct(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("direct://") else {
        return false;
    };
    let Ok(socket) = rest.parse::<std::net::SocketAddr>() else {
        return false;
    };
    socket.port() != 0
        && !socket.ip().is_unspecified()
        && !socket.ip().is_multicast()
}

fn is_valid_wss(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("wss://") else {
        return false;
    };
    if rest.is_empty()
        || rest
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '"' || c == '\\')
    {
        return false;
    }
    let host = rest.split('/').next().unwrap_or("");
    // 去掉可选端口部分后主机名非空即可。
    !host.trim_start_matches('[').trim_end_matches(']').is_empty() && host != ":"
}

fn toml_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn normalize_network_id(raw: &str) -> Option<String> {
    if raw.len() == 32 && raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(raw.to_ascii_lowercase())
    } else {
        None
    }
}

fn push_unique(list: &mut Vec<String>, value: &str) {
    if !list.iter().any(|existing| existing == value) {
        list.push(value.to_owned());
    }
}

/// 记录一个 locators 数组中的 direct/wss 地址（仅保留合法且非占位保留地址者）。
fn record_locators(value: &toml::Value, scan: &mut Scan) {
    match value {
        toml::Value::String(s) => {
            if is_valid_direct(s) {
                push_unique(&mut scan.direct_locators, s);
            } else if is_valid_wss(s) {
                push_unique(&mut scan.wss_locators, s);
            }
        }
        toml::Value::Array(items) => {
            for item in items {
                record_locators(item, scan);
            }
        }
        _ => {}
    }
}

/// 递归扫描一个 TOML 值，收集格式特征、私钥标记与可保留材料。
fn scan_value(key: &str, value: &toml::Value, scan: &mut Scan) {
    let key_lower = key.to_ascii_lowercase();
    match value {
        toml::Value::String(s) => {
            if is_private_key_name(&key_lower) {
                if contains_pem_private_key(s) {
                    scan.private_material = true;
                    scan.secrets.push(s.clone());
                } else if is_path_like(s) {
                    // 仅路径引用：不读该文件，不记为内嵌材料。
                    scan.private_reference = true;
                } else if !s.is_empty() {
                    scan.private_material = true;
                    scan.secrets.push(s.clone());
                }
            } else if key_lower.contains("certificate") || key_lower.contains("chain") {
                scan.has_certificate = true;
            } else if key_lower == "network" || key_lower == "net_id" || key_lower == "network_id"
            {
                scan.has_network_candidate = true;
                if scan.valid_network_id.is_none() {
                    scan.valid_network_id = normalize_network_id(s);
                }
            } else if key_lower.contains("root-pin") || key_lower.contains("root_pin") {
                scan.has_public_pin = true;
            } else if key_lower.contains("policy") {
                scan.has_policy = true;
            } else if key_lower.contains("grant") {
                scan.has_grant = true;
            }
            if s.starts_with("direct://") || s.starts_with("wss://") {
                record_locators(value, scan);
            }
        }
        toml::Value::Array(items) => {
            if key_lower == "listen" || key_lower == "listeners" {
                scan.listen_count = scan.listen_count.max(items.len());
                for item in items {
                    if let toml::Value::Table(entry) = item {
                        if let Some(toml::Value::String(kind)) = entry.get("kind") {
                            let normalized = kind.to_ascii_lowercase();
                            if !scan.listen_kinds.contains(&normalized) {
                                scan.listen_kinds.push(normalized);
                            }
                        }
                        if let Some(toml::Value::String(address)) = entry.get("address") {
                            if let Ok(socket) =
                                address.parse::<std::net::SocketAddr>()
                                && !scan.listen_ports.contains(&socket.port())
                            {
                                scan.listen_ports.push(socket.port());
                            }
                        }
                    }
                    scan_value(key, item, scan);
                }
                return;
            }
            for item in items {
                scan_value(key, item, scan);
            }
        }
        toml::Value::Table(table) => {
            scan.has_any_table = true;
            match key_lower.as_str() {
                "network" => {
                    scan.has_network_table = true;
                    if scan.valid_network_id.is_none() {
                        if let Some(toml::Value::String(raw)) = table.get("net_id") {
                            scan.has_network_candidate = true;
                            scan.valid_network_id = normalize_network_id(raw);
                        } else if let Some(toml::Value::String(raw)) = table.get("network") {
                            scan.has_network_candidate = true;
                            scan.valid_network_id = normalize_network_id(raw);
                        } else if let Some(toml::Value::String(raw)) =
                            table.get("network_id")
                        {
                            scan.has_network_candidate = true;
                            scan.valid_network_id = normalize_network_id(raw);
                        }
                    }
                }
                "services" => scan.has_services = true,
                _ => {}
            }
            for (child_key, child_value) in table {
                scan_value(child_key, child_value, scan);
            }
        }
        toml::Value::Integer(n) => {
            if key_lower == "version" {
                scan.versions.push(*n);
            }
            let _ = n;
        }
        toml::Value::Float(_) | toml::Value::Boolean(_) | toml::Value::Datetime(_) => {}
    }
}

fn scan_table_text(scan: &mut Scan, table: &toml::Table) {
    for (key, value) in table {
        scan_value(key, value, scan);
    }
}

/// 判断条目名是否含私钥语义（用于非字符串形式的粗扫兜底）。
fn counts_as_private_hint(key_lower: &str) -> bool {
    is_private_key_name(key_lower)
}

/// 只读读取一个普通文件（先 `symlink_metadata` 拒非普通文件，再 `open` 读 ≤256KB）。
fn read_regular_file(path: &std::path::Path) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let meta = std::fs::symlink_metadata(path)
        .map_err(|_| format!("无法读取源路径元数据: {}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("源路径不是普通文件: {}", path.display()));
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(format!(
            "源文件超过 256KB 只读上限，已跳过: {}",
            path.display()
        ));
    }
    let mut file = std::fs::File::open(path)
        .map_err(|_| format!("无法只读打开源文件: {}", path.display()))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|_| format!("读取源文件失败: {}", path.display()))?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(format!(
            "源文件超过 256KB 只读上限，已跳过: {}",
            path.display()
        ));
    }
    Ok(bytes)
}

fn is_top_level_toml(entry: &std::fs::DirEntry) -> bool {
    let name = entry.file_name();
    let Some(name) = name.to_str() else {
        return false;
    };
    name.ends_with(".toml") && !name.starts_with('.')
}

fn resolve_directory(
    dir: &std::path::Path,
) -> Result<(Vec<std::path::PathBuf>, Vec<String>), String> {
    let canonical =
        std::fs::canonicalize(dir).map_err(|_| format!("无法解析源目录: {}", dir.display()))?;
    let entries = std::fs::read_dir(dir)
        .map_err(|_| format!("无法只读列出源目录: {}", dir.display()))?;
    let mut names: Vec<std::path::PathBuf> = Vec::new();
    let mut rejected: Vec<String> = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        if !is_top_level_toml(&entry) {
            continue;
        }
        let path = entry.path();
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(_) => continue,
        };
        let name_text = entry.file_name().to_string_lossy().into_owned();
        match meta.file_type() {
            ft if ft.is_file() => names.push(path),
            ft if ft.is_symlink() => {
                match std::fs::canonicalize(&path) {
                    Ok(target) if target.starts_with(&canonical) => {
                        if target.is_file() {
                            names.push(path);
                        } else {
                            rejected.push(format!(
                                "已忽略指向目录的操作{}链接文件（不跟随）: {}",
                                "软",
                                name_text
                            ));
                        }
                    }
                    Ok(_) => rejected.push(format!(
                        "已拒绝跟随越界软链接文件: {}",
                        name_text
                    )),
                    Err(_) => rejected.push(format!(
                        "已忽略无法解析的软链接文件: {}",
                        name_text
                    )),
                }
            }
            _ => rejected.push(format!("已忽略非普通文件条目: {}", name_text)),
        }
        if names.len() + rejected.len() >= MAX_FILES {
            break;
        }
    }
    names.sort();
    Ok((names, rejected))
}

fn collect_source_files(
    path: &std::path::Path,
) -> Result<(Vec<std::path::PathBuf>, Vec<String>), String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|_| format!("源路径不存在或无法访问: {}", path.display()))?;
    let file_type = meta.file_type();
    if file_type.is_file() {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if name.ends_with(".toml") {
            Ok((vec![path.to_path_buf()], Vec::new()))
        } else {
            Ok((Vec::new(), vec![format!("源文件不是 .toml，已按只读策略跳过: {}", name)]))
        }
    } else if file_type.is_dir() {
        resolve_directory(path)
    } else if file_type.is_symlink() {
        let target = std::fs::canonicalize(path).map_err(|_| {
            format!("无法解析源软链接路径: {}", path.display())
        })?;
        if target.is_dir() {
            resolve_directory(path)
        } else if target.is_file() {
            let name = target
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if name.ends_with(".toml") {
                Ok((vec![path.to_path_buf()], Vec::new()))
            } else {
                Ok((Vec::new(), vec!["源软链接目标不是 .toml，已跳过".to_owned()]))
            }
        } else {
            Err(format!("源软链接指向非文件非目录目标: {}", path.display()))
        }
    } else {
        Err(format!("源路径不是文件或目录: {}", path.display()))
    }
}

fn pick_endpoint(scan: &Scan) -> Option<String> {
    if let Some(direct) = scan.direct_locators.first() {
        if is_valid_direct(direct) {
            return Some(direct.clone());
        }
    }
    if let Some(wss) = scan.wss_locators.first() {
        if is_valid_wss(wss) {
            return Some(wss.clone());
        }
    }
    None
}

fn build_draft_core(scan: &Scan) -> String {
    let network_value = scan
        .valid_network_id
        .clone()
        .unwrap_or_else(|| "00000000000000000000000000000000".to_owned());
    let network_hint = if scan.valid_network_id.is_some() {
        "# 已保留旧配置中合法的 32 hex 网络 ID，请在重签时确认是否沿用。\n"
    } else {
        "# 未找到合法 32 hex 网络 ID，此处为占位：请填入重签后的新网络 ID（32 个小写 hex 字符）。\n"
    };
    // 优先保留一个 direct 监听；advertise 必须是合法端点，故无合法端点时
    // 整体用注释占位，避免草稿出现语义无效的冒充端点。
    let listen_block = match scan.direct_locators.first() {
        Some(direct) if is_valid_direct(direct) => format!(
            "# 旧配置中存在合法 direct 端点，草稿暂按该端点填写 advertise，激活前请复核。\n[[listen]]\ntransport = \"direct\"\naddress = \"0.0.0.0:7443\"\nadvertise = \"{}\"\n",
            toml_escape(direct)
        ),
        _ => "# 未找到合法 direct 端点：[[listen]] 需在人工审核时填入合法 transport/address/advertise 后再启用。\n# [[listen]]\n# transport = \"direct\"\n# address = \"0.0.0.0:7443\"\n# advertise = \"direct://<填入合法端点>:7443\"\n".to_owned(),
    };
    format!(
        "{DRAFT_NOTICE}\n# version = 4 迁移草稿（Core）：仅供人工审核，绝不自动激活，绝不修改旧配置。\n# 私有材料一律在离线重签后填入，草稿不含任何真实私钥。\nversion = 4\n\n[node]\nrole = \"core\"\ncertificate = \"<离线重签后填入>\"\nroot-grant = \"<离线重签后填入>\"\n\n[trust]\n{network_hint}network = \"{network}\"\n# root-pin / policy 为重签后的公钥与策略材料，草稿不填旧值。\n\n{listen_block}",
        DRAFT_NOTICE = DRAFT_NOTICE,
        network_hint = network_hint,
        network = network_value,
        listen_block = listen_block,
    )
}

fn build_draft_edge(scan: &Scan) -> String {
    let network_value = scan
        .valid_network_id
        .clone()
        .unwrap_or_else(|| "00000000000000000000000000000000".to_owned());
    let network_hint = if scan.valid_network_id.is_some() {
        "# 已保留旧配置中合法的 32 hex 网络 ID，请在重签时确认是否沿用。\n"
    } else {
        "# 未找到合法 32 hex 网络 ID，此处为占位：请填入重签后的新网络 ID（32 个小写 hex 字符）。\n"
    };
    let endpoint_line = match pick_endpoint(scan) {
        Some(endpoint) => format!(
            "# 采用旧配置中找到的首个合法端点（direct 优先），激活前请复核。\nendpoint = \"{}\"\n",
            toml_escape(&endpoint)
        ),
        None => "# 未找到合法 direct/wss 端点：请填入合法 endpoint 后再启用。\nendpoint = \"direct://192.0.2.1:7443\"\n".to_owned(),
    };
    format!(
        "{DRAFT_NOTICE}\n# version = 4 迁移草稿（Edge）：仅供人工审核，绝不自动激活，绝不修改旧配置。\n# 私有材料一律在离线重签后填入，草稿不含任何真实私钥。\nversion = 4\n\n{endpoint_line}\n[credential]\nprivate = \"<待填>\"\ncertificate = \"<离线重签后填入>\"\n\n[trust]\n{network_hint}network = \"{network}\"\n# root-pin / policy 为重签后的公钥与策略材料，草稿不填旧值。\n",
        DRAFT_NOTICE = DRAFT_NOTICE,
        endpoint_line = endpoint_line,
        network_hint = network_hint,
        network = network_value,
    )
}

fn detect_format(scan: &Scan) -> String {
    let has_known_kind = scan
        .listen_kinds
        .iter()
        .any(|kind| KNOWN_LISTENER_KINDS.contains(&kind.as_str()));
    if (scan.listen_count > 0 && (has_known_kind || scan.listen_count > 2))
        || scan.has_services
        || (scan.has_network_table && scan.listen_count > 0)
    {
        return "v3-multi-listener".to_owned();
    }
    if scan.versions.contains(&4) {
        return "v4-like".to_owned();
    }
    if scan.listen_count > 2 {
        return "v3-multi-listener".to_owned();
    }
    "unknown".to_owned()
}

/// 只读检查一个文件或目录（目录时只读扫描顶层 `.toml` 普通文件，
/// 拒绝跟随越界软链接，最多 64 个文件、单文件 ≤ 256KB）。
///
/// 本函数只做 `symlink_metadata` / `open` 读操作，绝不创建、修改或删除
/// 任何文件；生成草稿仅为内存字符串，从不自动激活、从不回写旧文件。
pub fn inspect_source(path: &std::path::Path) -> Result<MigrationReport, String> {
    let (files, rejected_notes) = collect_source_files(path)?;
    let mut scan = Scan::default();
    let mut source_files_read: Vec<std::path::PathBuf> = Vec::new();
    let mut unreadable_notes: Vec<String> = Vec::new();

    for file in &files {
        if source_files_read.len() >= MAX_FILES {
            break;
        }
        match read_regular_file(file) {
            Ok(bytes) => {
                source_files_read.push(file.to_path_buf());
                let text = String::from_utf8_lossy(&bytes).into_owned();
                // 粗扫 PEM 私钥块（即便 TOML 解析失败也要脱敏与标记）。
                if contains_pem_private_key(&text) {
                    scan.private_material = true;
                    if let Some(start) = text.find("-----BEGIN") {
                        let tail = &text[start..];
                        let end = tail
                            .find("-----END")
                            .and_then(|at| tail[at..].find("-----").map(|rel| at + rel + 5))
                            .unwrap_or(tail.len());
                        scan.secrets.push(tail[..end].to_owned());
                    }
                }
                match toml::from_str::<toml::Table>(&text) {
                    Ok(table) => scan_table_text(&mut scan, &table),
                    Err(_) => {
                        scan.parse_failure_files
                            .push(file_name_of(file));
                    }
                }
            }
            Err(message) => unreadable_notes.push(message),
        }
    }

    let detected_format = detect_format(&scan);
    let is_v4 = detected_format == "v4-like";
    let mut findings: Vec<MigrationFinding> = Vec::new();

    for note in &rejected_notes {
        findings.push(finding(
            "source_selection",
            MigrationAction::CannotConvert,
            sanitize(note, &scan.secrets),
        ));
    }
    for note in &unreadable_notes {
        findings.push(finding(
            "source_selection",
            MigrationAction::CannotConvert,
            sanitize(note, &scan.secrets),
        ));
    }
    for name in &scan.parse_failure_files {
        findings.push(finding(
            "parse",
            MigrationAction::CannotConvert,
            format!(
                "文件 {} 不是合法 TOML，已跳过解析但不影响其他文件只读审核",
                sanitize(name, &scan.secrets)
            ),
        ));
    }

    if scan.listen_count > 2 || (scan.listen_count > 0 && detected_format == "v3-multi-listener") {
        let ports_text = if scan.listen_ports.is_empty() {
            "未解析到具体端口".to_owned()
        } else {
            let mut ports: Vec<String> =
                scan.listen_ports.iter().map(|p| p.to_string()).collect();
            ports.sort();
            ports.join(", ")
        };
        findings.push(finding(
            "listen_ports",
            MigrationAction::CannotConvert,
            format!(
                "旧配置包含 {} 个专用 listener 端口（{}），v4 必须收敛到最多 2 个（direct 与 wss 各一），无法自动转换，需人工收敛",
                scan.listen_count,
                sanitize(&ports_text, &scan.secrets)
            ),
        ));
        if !scan.listen_kinds.is_empty() {
            findings.push(finding(
                "service_locators",
                MigrationAction::CannotConvert,
                format!(
                    "旧 listener kind（{}）为 v3 专用分类，v4 仅按 direct/wss 传输区分，专用 kind 无法自动映射",
                    sanitize(&scan.listen_kinds.join(", "), &scan.secrets)
                ),
            ));
        }
    } else if scan.listen_count > 0 {
        findings.push(finding(
            "listen_ports",
            MigrationAction::Preservable,
            format!(
                "旧配置仅有 {} 个 listener，可在 v4 中按 direct/wss 逐一对应保留",
                scan.listen_count
            ),
        ));
    }

    if scan.has_services && scan.listen_count == 0 {
        findings.push(finding(
            "service_locators",
            MigrationAction::CannotConvert,
            "旧配置存在 [services] 多服务监听结构，v4 无对应专用服务端点，需人工收敛到至多 direct/wss 两个监听".to_owned(),
        ));
    }

    if let Some(network_id) = &scan.valid_network_id {
        findings.push(finding(
            "network_id",
            MigrationAction::Preservable,
            format!(
                "网络 ID {} 为合法 32 hex，可保留到 v4 [trust].network，但启用前仍需确认重签策略",
                network_id
            ),
        ));
    } else if scan.has_network_candidate {
        findings.push(finding(
            "network_id",
            MigrationAction::NeedsResign,
            "检测到网络 ID 候选值但不是合法 32 hex，无法直接保留，须在重签后填入新网络 ID".to_owned(),
        ));
    }

    if scan.private_material || scan.private_reference {
        if scan.private_material {
            findings.push(finding(
                "private_key",
                MigrationAction::NeedsResign,
                format!(
                    "检测到内嵌私钥材料（{}），旧私钥不得直接沿用，必须由 NetworkRoot 重新离线签发全部私有材料",
                    REDACTED
                ),
            ));
        } else {
            findings.push(finding(
                "private_key",
                MigrationAction::NeedsResign,
                "检测到私钥路径引用（未读取该文件），对应私有材料必须重新离线签发后填入".to_owned(),
            ));
        }
    }

    if scan.has_certificate {
        findings.push(finding(
            "certificate",
            MigrationAction::NeedsResign,
            "检测到旧证书/证书链材料，v4 须由 NetworkRoot 重新离线签发，不得沿用旧证书".to_owned(),
        ));
    }
    if scan.has_policy {
        findings.push(finding(
            "policy",
            MigrationAction::NeedsResign,
            "检测到旧 policy 材料，v4 须由 NetworkRoot 重新签发策略后填入".to_owned(),
        ));
    }
    if scan.has_grant {
        findings.push(finding(
            "listener_grant",
            MigrationAction::NeedsResign,
            "检测到旧 grant 材料（旧 listener grant 等），v4 须由 NetworkRoot 重新离线签发".to_owned(),
        ));
    }
    if scan.has_public_pin {
        findings.push(finding(
            "root_pin",
            MigrationAction::Preservable,
            "检测到公钥 pin（root-pin）等公开信任锚，字符串本身可保留比对，但启用前须由重签流程确认".to_owned(),
        ));
    }

    if !scan.direct_locators.is_empty() || !scan.wss_locators.is_empty() {
        let mut parts: Vec<String> = Vec::new();
        if !scan.direct_locators.is_empty() {
            parts.push(format!(
                "direct 端点 {} 个",
                scan.direct_locators.len()
            ));
        }
        if !scan.wss_locators.is_empty() {
            parts.push(format!("wss 端点 {} 个", scan.wss_locators.len()));
        }
        findings.push(finding(
            "service_locators",
            MigrationAction::Preservable,
            format!(
                "找到可复用的合法服务定位符（{}），草稿已按 direct 优先采用其中一个",
                parts.join("、")
            ),
        ));
    }

    if is_v4 {
        findings.push(finding(
            "format",
            MigrationAction::Preservable,
            "源配置已接近 v4（version = 4），结构可保留；仍需检查是否需要极简转换与私有材料重签，本报告不自动激活".to_owned(),
        ));
    } else if detected_format == "unknown" && scan.has_any_table {
        findings.push(finding(
            "format",
            MigrationAction::CannotConvert,
            "源配置格式未知，无法确认监听与信任结构，需人工确认后再迁移".to_owned(),
        ));
    }

    if source_files_read.is_empty() && findings.is_empty() {
        findings.push(finding(
            "source_files",
            MigrationAction::CannotConvert,
            "未读取到任何 .toml 源文件，无法生成可信迁移结论".to_owned(),
        ));
        if detected_format == "unknown" && !scan.has_any_table {
            // 无内容可审时 format 已由 unknown 表达，不再追加重复项。
        }
    }

    // 兜底脱敏：所有 finding 的 detail 与草稿都不含私钥原文。
    let findings: Vec<MigrationFinding> = findings
        .into_iter()
        .map(|mut item| {
            item.detail = sanitize(&item.detail, &scan.secrets);
            item
        })
        .collect();

    let draft_core_toml = sanitize(&build_draft_core(&scan), &scan.secrets);
    let draft_edge_toml = sanitize(&build_draft_edge(&scan), &scan.secrets);

    Ok(MigrationReport {
        source_files_read,
        detected_format,
        findings,
        draft_core_toml,
        draft_edge_toml,
        contains_private_key_material: scan.private_material,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::io::Write;
    use std::time::SystemTime;

    const SECRET: &str = "SUPER_SECRET_PRIVATE_KEY_PEM";

    fn fixture_root() -> std::path::PathBuf {
        let pid = std::process::id();
        let home = std::env::var("HOME").unwrap_or_else(|_| "/root".to_owned());
        std::path::PathBuf::from(format!(
            "{home}/.boreas-test-fixtures-{pid}-{tag}",
            home = home,
            pid = pid,
            tag = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ))
    }

    fn make_dir(path: &std::path::Path) {
        std::fs::create_dir_all(path).expect("create fixture dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
        }
    }

    fn write_file(path: &std::path::Path, content: &str) -> std::path::PathBuf {
        if let Some(parent) = path.parent() {
            make_dir(parent);
        }
        let mut file = std::fs::File::create(path).expect("write fixture");
        file.write_all(content.as_bytes()).expect("write fixture bytes");
        path.to_path_buf()
    }

    fn cleanup(root: &std::path::Path) {
        let _ = std::fs::remove_dir_all(root);
    }

    fn snapshot(dir: &std::path::Path) -> BTreeMap<String, (u64, Option<SystemTime>, Vec<u8>)> {
        let mut map: BTreeMap<String, (u64, Option<SystemTime>, Vec<u8>)> = BTreeMap::new();
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if let Ok(meta) = std::fs::symlink_metadata(&path) {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let content = if meta.file_type().is_file() {
                        std::fs::read(&path).unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    let mtime = meta.modified().ok();
                    map.insert(name, (meta.len(), mtime, content));
                }
            }
        }
        map
    }

    fn find_finding<'a>(
        report: &'a MigrationReport,
        item: &str,
        action: &MigrationAction,
    ) -> Option<&'a MigrationFinding> {
        report
            .findings
            .iter()
            .find(|f| f.item == item && &f.action == action)
    }

    fn valid_v3_multi_listener() -> String {
        r#"version = 3
materials = "/etc/boreas/materials"
state-dir = "/var/lib/boreas/node"
bootstrap = ["direct://192.0.2.11:7443", "wss://directory.example.net/boreas"]

[network]
net_id = "0123456789abcdef0123456789abcdef"

[tun]
name = "boreas0"
mtu = 1360

[[listen]]
address = "0.0.0.0:7443"
transport = "direct"
kind = "control"
advertise = ["direct://192.0.2.10:7443"]

[[listen]]
address = "0.0.0.0:7444"
transport = "direct"
kind = "recovery"

[[listen]]
address = "0.0.0.0:7445"
transport = "direct"
kind = "bootstrap"

[[listen]]
address = "0.0.0.0:7446"
transport = "direct"
kind = "business"

[[listen]]
address = "0.0.0.0:7447"
transport = "direct"
kind = "attachment"

[[listen]]
address = "0.0.0.0:7448"
transport = "direct"
kind = "identity-prelude"

[neighbors]
identity = "/etc/boreas/pins/core-2.signed"
endpoints = ["direct://192.0.2.11:7443"]
"#
        .to_owned()
    }

    #[test]
    fn v3_six_ports_detected_and_listen_ports_cannot_convert() {
        let root = fixture_root();
        let file = write_file(&root.join("core-v3.toml"), &valid_v3_multi_listener());
        let report = inspect_source(&file).expect("inspect v3 file");
        cleanup(&root);
        assert_eq!(report.detected_format, "v3-multi-listener");
        assert!(find_finding(&report, "listen_ports", &MigrationAction::CannotConvert).is_some(),
            "listen_ports 应为 CannotConvert: {:?}", report.findings);
        assert!(find_finding(&report, "network_id", &MigrationAction::Preservable).is_some(),
            "network_id 应为 Preservable: {:?}", report.findings);
        assert!(!report.contains_private_key_material);
    }

    #[test]
    fn inspect_is_fully_read_only_hash_and_mtime_unchanged() {
        let root = fixture_root();
        make_dir(&root);
        write_file(&root.join("a.toml"), &valid_v3_multi_listener());
        write_file(&root.join("b.toml.bak"), "version = 3\n");
        write_file(
            &root.join("note.txt"),
            "不应被改动的内容，包含 SUPER_SECRET_PRIVATE_KEY_PEM 字样也不应外泄",
        );
        let before = snapshot(&root);
        let report = inspect_source(&root).expect("inspect dir");
        let after = snapshot(&root);
        cleanup(&root);
        assert_eq!(before, after, "inspect_source 不得改变任何文件内容或 mtime");
        assert_eq!(report.source_files_read.len(), 1);
    }

    #[test]
    fn private_key_never_leaks_in_debug_or_drafts() {
        let root = fixture_root();
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{SECRET}\n-----END PRIVATE KEY-----"
        );
        let content = format!(
            "version = 3\n\n[identity]\nprivate_key = \"{pem}\"\n\n[network]\nnet_id = \"0123456789abcdef0123456789abcdef\"\n"
        );
        let file = write_file(&root.join("leaky.toml"), &content);
        let report = inspect_source(&file).expect("inspect leaky");
        cleanup(&root);
        assert!(report.contains_private_key_material);
        let debug = format!("{report:?}");
        assert!(!debug.contains(SECRET), "Debug 不得泄露私钥");
        assert!(!report.draft_core_toml.contains(SECRET));
        assert!(!report.draft_edge_toml.contains(SECRET));
        for finding in &report.findings {
            assert!(!finding.item.contains(SECRET));
            assert!(!finding.detail.contains(SECRET));
        }
        assert!(!report.detected_format.contains(SECRET));
    }

    #[test]
    fn plain_secret_value_is_redacted_everywhere() {
        let root = fixture_root();
        let content = format!(
            "version = 3\n\n[credential]\nprivate = \"{SECRET}\"\n"
        );
        let file = write_file(&root.join("plain.toml"), &content);
        let report = inspect_source(&file).expect("inspect plain secret");
        cleanup(&root);
        assert!(report.contains_private_key_material);
        let debug = format!("{report:?}");
        assert!(!debug.contains(SECRET), "Debug 不得泄露明文私钥值");
        assert!(!report.draft_core_toml.contains(SECRET));
        assert!(!report.draft_edge_toml.contains(SECRET));
    }

    #[test]
    fn draft_tomls_parse_as_valid_tables() {
        let root = fixture_root();
        let file = write_file(&root.join("core-v3.toml"), &valid_v3_multi_listener());
        let report = inspect_source(&file).expect("inspect");
        cleanup(&root);
        let core: toml::Table =
            toml::from_str(&report.draft_core_toml).expect("draft core 必须是合法 TOML");
        let edge: toml::Table =
            toml::from_str(&report.draft_edge_toml).expect("draft edge 必须是合法 TOML");
        assert_eq!(core.get("version").and_then(toml::Value::as_integer), Some(4));
        assert_eq!(edge.get("version").and_then(toml::Value::as_integer), Some(4));
        assert!(report
            .draft_core_toml
            .contains("# DRAFT — 需要离线重签私有材料后人工审核启用，未自动激活"));
        assert!(report
            .draft_edge_toml
            .contains("# DRAFT — 需要离线重签私有材料后人工审核启用，未自动激活"));
        // Core 草稿监听至多 2 条。
        if let Some(toml::Value::Array(listen)) = core.get("listen") {
            assert!(listen.len() <= 2);
        }
    }

    #[test]
    fn draft_preserves_valid_network_and_placeholders() {
        let root = fixture_root();
        let file = write_file(&root.join("core-v3.toml"), &valid_v3_multi_listener());
        let report = inspect_source(&file).expect("inspect");
        cleanup(&root);
        assert!(report
            .draft_core_toml
            .contains("0123456789abcdef0123456789abcdef"));
        assert!(report
            .draft_edge_toml
            .contains("0123456789abcdef0123456789abcdef"));
        assert!(report.draft_core_toml.contains("<离线重签后填入>"));
        assert!(report.draft_edge_toml.contains("<待填>"));
        // 未找到合法端点时 edge 用占位 direct 地址，仍可解析。
        let edge: toml::Table = toml::from_str(&report.draft_edge_toml).expect("edge parse");
        assert!(edge.contains_key("endpoint"));
        assert!(edge.contains_key("credential"));
        assert!(edge.contains_key("trust"));
    }

    #[test]
    fn v4_like_detected_from_version_4() {
        let root = fixture_root();
        let content = "version = 4\ninstance = \"test-node\"\n\n[node]\nrole = \"core\"\n\n[trust]\nnetwork = \"0123456789abcdef0123456789abcdef\"\n";
        let file = write_file(&root.join("already-v4.toml"), content);
        let report = inspect_source(&file).expect("inspect v4");
        cleanup(&root);
        assert_eq!(report.detected_format, "v4-like");
        assert!(find_finding(&report, "network_id", &MigrationAction::Preservable).is_some());
    }

    #[test]
    fn directory_ignores_bak_hidden_and_outbound_symlinks() {
        let root = fixture_root();
        make_dir(&root);
        write_file(&root.join("good.toml"), &valid_v3_multi_listener());
        write_file(&root.join("ignored.toml.bak"), &valid_v3_multi_listener());
        write_file(&root.join(".hidden.toml"), &valid_v3_multi_listener());
        let outside_root = fixture_root();
        make_dir(&outside_root);
        write_file(&outside_root.join("outside.toml"), &valid_v3_multi_listener());
        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(
                outside_root.join("outside.toml"),
                root.join("escaping.toml"),
            );
            let _ = std::os::unix::fs::symlink(
                root.join("good.toml"),
                root.join("inside-link.toml"),
            );
        }
        let before_outside = std::fs::read(outside_root.join("outside.toml")).unwrap_or_default();
        let report = inspect_source(&root).expect("inspect mixed dir");
        let after_outside = std::fs::read(outside_root.join("outside.toml")).unwrap_or_default();
        cleanup(&root);
        cleanup(&outside_root);
        assert_eq!(before_outside, after_outside);
        assert!(
            report
                .source_files_read
                .iter()
                .all(|p| !p.to_string_lossy().contains("outside.toml")),
            "不得跟随越界软链接读取目录外文件: {:?}",
            report.source_files_read
        );
        // .bak 与隐藏文件不得计入已读文件。
        assert!(report
            .source_files_read
            .iter()
            .all(|p| {
                let name = p.file_name().unwrap_or_default().to_string_lossy();
                name.ends_with(".toml") && !name.starts_with('.')
            }));
        assert!(report.source_files_read.len() >= 1);
    }

    #[test]
    fn broken_toml_is_reported_not_panic() {
        let root = fixture_root();
        let file = write_file(&root.join("broken.toml"), "version = [\n\u{1}不是合法 TOML");
        let report = inspect_source(&file).expect("broken toml 不应 panic 或 Err");
        cleanup(&root);
        assert!(find_finding(&report, "parse", &MigrationAction::CannotConvert).is_some(),
            "解析失败应记录 CannotConvert: {:?}", report.findings);
        let _: toml::Table =
            toml::from_str(&report.draft_core_toml).expect("draft core 仍合法");
    }

    #[test]
    fn unknown_format_and_missing_path() {
        let root = fixture_root();
        let file = write_file(&root.join("mystery.toml"), "foo = \"bar\"\n");
        let report = inspect_source(&file).expect("inspect unknown");
        cleanup(&root);
        assert_eq!(report.detected_format, "unknown");
        let missing = fixture_root().join("does-not-exist.toml");
        let err = inspect_source(&missing);
        assert!(err.is_err(), "不存在的路径应返回 Err");
    }

    #[test]
    fn long_hex_unknown_secret_is_redacted() {
        // 超长 hex 私钥串（>=64 hex）即使不以 PEM 出现也不得外泄到 detail/draft。
        let root = fixture_root();
        let long_hex = "ab".repeat(48);
        let content = format!("version = 3\n\n[identity]\nprivate_key = \"{long_hex}\"\n");
        let file = write_file(&root.join("hex.toml"), &content);
        let report = inspect_source(&file).expect("inspect hex secret");
        cleanup(&root);
        assert!(report.contains_private_key_material);
        let debug = format!("{report:?}");
        assert!(!debug.contains(&long_hex), "长 hex 私钥不得出现在 Debug 中");
    }
}