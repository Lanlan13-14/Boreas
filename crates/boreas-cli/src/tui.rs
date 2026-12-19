//! Pure 9-row console menu and dangerous-confirmation checks.
//!
//! Master plan §10.4 / §10.4.1: a trilingual (zh-CN / zh-TW / en) first
//! screen, no Emoji, no ANSI, `NO_COLOR` honored by never emitting color,
//! and a 77-column x 18-line box only when the caller says the terminal is
//! wide enough. A narrow terminal gets a plain list and is never claimed to
//! be 77 columns.
//!
//! `render_menu` only formats a [`MenuModel`] the caller already built, and
//! [`render_detail`] only formats rows the caller already gathered. The
//! line-mode console state machine ([`ConsoleState`]) is pure: it reads no
//! stdin, opens no socket and spawns no process. There is still no raw mode
//! and no DSR probe anywhere in this crate.
//!
//! [`confirm_dangerous`] compares a typed phrase and returns. It does not
//! change the security mode, revoke a node, uninstall anything, or talk to
//! a daemon. Recording that a phrase matched is not applying the action.

use std::fmt::{Display, Formatter};

use crate::i18n::{Lang, Msg, text};
use crate::render::{BOX_WIDTH, SecurityMode, display_width};
use crate::update::{self, Channel, localized};

/// Inner content width of the boxed screen: total minus the two border
/// columns and one padding space on each side. Same basis as
/// `render::render_status`.
const INNER_WIDTH: usize = BOX_WIDTH - 4;

/// Display columns reserved for a menu entry title. The §10.4.1 examples
/// pin the description at the same column in every language.
const TITLE_COLS: usize = 16;

/// Left status column (`NODE` … `MEM`) before the right-pinned field.
/// 36 inner columns puts `MODE` / `IN` / `AUTH` / `GUARD` at display
/// column 38, which is where the §10.4.1 examples place them.
const LEFT_FIELD_COLS: usize = 36;

/// Fixed row count of the boxed §10.4.1 screen (title, four status rows,
/// rule, nine entries, rule, hint, bottom border).
pub const MENU_LINES: usize = 18;

/// Errors from rendering one menu screen. A hostile field is rejected
/// outright (not substituted) so a control character cannot reach a terminal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MenuError {
    /// `selected` was outside `1..=9`.
    BadSelection,
    /// A free-text field contained a control character, ESC, a newline, or
    /// a CSI-style escape. Refused so it cannot inject into a log or a
    /// terminal (§10.4).
    Injection,
}

impl Display for MenuError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            MenuError::BadSelection => write!(f, "menu selection must be 1..=9"),
            MenuError::Injection => {
                write!(
                    f,
                    "menu field rejected: control character or terminal escape"
                )
            }
        }
    }
}

impl std::error::Error for MenuError {}

/// Caller-supplied menu snapshot. Every string is untrusted display data.
///
/// `narrow` asks for the degraded list (§10.4: a too-narrow terminal must
/// not claim 77 columns). `no_color` is recorded for the caller; this
/// renderer never emits `0x1B` on either path, so `NO_COLOR` is not a
/// permission to add color.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MenuModel {
    pub version: String,
    pub platform: String,
    pub lang: Lang,
    pub node_name: String,
    pub role: String,
    pub mode_label: String,
    pub tun_label: String,
    pub inbound_label: String,
    pub mesh_label: String,
    pub auth_label: String,
    pub mem_label: String,
    pub guard_label: String,
    /// Highlighted entry, `1..=9`.
    pub selected: u8,
    /// Render the non-boxed list instead of the 77-column frame.
    pub narrow: bool,
    /// Caller observed a non-empty `NO_COLOR`. Does not change bytes today.
    pub no_color: bool,
}

impl MenuModel {
    /// Honest offline placeholder: no daemon was contacted, the displayed
    /// security mode is the production default `e2e-required` (§1.3) and
    /// entry 1 is selected. Counters are not invented.
    pub fn offline(version: &str, lang: Lang) -> MenuModel {
        MenuModel {
            version: version.to_string(),
            platform: String::new(),
            lang,
            node_name: String::new(),
            role: String::new(),
            mode_label: "e2e-required".to_string(),
            tun_label: "off".to_string(),
            inbound_label: "off".to_string(),
            mesh_label: "offline".to_string(),
            auth_label: "none".to_string(),
            mem_label: "n/a".to_string(),
            guard_label: "n/a".to_string(),
            selected: 1,
            narrow: false,
            no_color: false,
        }
    }

    /// Stable JSON for non-TTY / `--json`. `daemon` is always `false`: this
    /// slice has no control socket and must not invent a live mesh.
    pub fn to_json(&self) -> String {
        format!(
            concat!(
                "{{\"command\":\"menu\",\"lang\":\"{}\",\"version\":\"{}\",",
                "\"platform\":\"{}\",\"node_name\":\"{}\",\"role\":\"{}\",",
                "\"mode\":\"{}\",\"tun\":\"{}\",\"inbound\":\"{}\",\"mesh\":\"{}\",",
                "\"auth\":\"{}\",\"mem\":\"{}\",\"guard\":\"{}\",",
                "\"selected\":{},\"narrow\":{},\"no_color\":{},",
                "\"daemon\":false,\"console_menu\":true}}"
            ),
            self.lang.code(),
            json_escape(&self.version),
            json_escape(&self.platform),
            json_escape(&self.node_name),
            json_escape(&self.role),
            json_escape(&self.mode_label),
            json_escape(&self.tun_label),
            json_escape(&self.inbound_label),
            json_escape(&self.mesh_label),
            json_escape(&self.auth_label),
            json_escape(&self.mem_label),
            json_escape(&self.guard_label),
            self.selected,
            self.narrow,
            self.no_color,
        )
    }
}

/// Render the §10.4.1 menu. Boxed output is exactly [`MENU_LINES`] lines of
/// exactly [`BOX_WIDTH`] display columns. Narrow output is one line per
/// entry plus a status line and contains no box-drawing.
///
/// Returns [`MenuError::Injection`] when `node_name` or any other free-text
/// field contains a C0/C1 control, ESC (`0x1B`), a newline, or a CSI
/// introducer. Does not read stdin and does not query a daemon.
pub fn render_menu(model: &MenuModel) -> Result<String, MenuError> {
    if !(1..=9).contains(&model.selected) {
        return Err(MenuError::BadSelection);
    }
    for field in free_text_fields(model) {
        if contains_injection(field) {
            return Err(MenuError::Injection);
        }
    }
    if model.narrow {
        Ok(render_narrow(model))
    } else {
        Ok(render_boxed(model))
    }
}

fn free_text_fields(model: &MenuModel) -> [&str; 11] {
    [
        model.version.as_str(),
        model.platform.as_str(),
        model.node_name.as_str(),
        model.role.as_str(),
        model.mode_label.as_str(),
        model.tun_label.as_str(),
        model.inbound_label.as_str(),
        model.mesh_label.as_str(),
        model.auth_label.as_str(),
        model.mem_label.as_str(),
        model.guard_label.as_str(),
    ]
}

/// Control characters (including ESC, newline and the 8-bit CSI `0x9B`).
/// `ESC` is itself a control, so a CSI sequence (`ESC [` …) is covered.
/// A literal `[` without a preceding control is ordinary text and is allowed.
fn contains_injection(value: &str) -> bool {
    value.chars().any(|c| c.is_control() || c == '\u{9B}')
}

fn render_boxed(model: &MenuModel) -> String {
    let mut lines = Vec::with_capacity(MENU_LINES);
    lines.push(title_line(model));
    let (row_tun_right, row_mesh_left, row_mesh_right) = status_keys(model.lang);
    lines.push(field_row(
        text(model.lang, Msg::NodeLabel),
        &node_value(model),
        text(model.lang, Msg::ModeLabel),
        &model.mode_label,
    ));
    lines.push(field_row(
        "TUN",
        &model.tun_label,
        row_tun_right,
        &model.inbound_label,
    ));
    lines.push(field_row(
        row_mesh_left,
        &model.mesh_label,
        row_mesh_right,
        &model.auth_label,
    ));
    lines.push(field_row(
        "MEM",
        &model.mem_label,
        "GUARD",
        &model.guard_label,
    ));
    lines.push(rule('├', '┤'));
    for index in 1..=9 {
        lines.push(entry_row(model, index));
    }
    lines.push(rule('├', '┤'));
    lines.push(row(&hint_line(model.lang)));
    lines.push(rule('└', '┘'));
    lines.join("\n")
}

fn title_line(model: &MenuModel) -> String {
    let left = format!("─ {} ", text(model.lang, Msg::ConsoleTitle));
    let platform = if model.platform.is_empty() {
        "offline".to_string()
    } else {
        model.platform.clone()
    };
    let right = format!(
        " v{} / {platform} / [L] {} ",
        model.version,
        text(model.lang, Msg::LangLabel)
    );
    let fill = BOX_WIDTH
        .saturating_sub(2)
        .saturating_sub(display_width(&left))
        .saturating_sub(display_width(&right));
    let line = format!("┌{left}{}{right}┐", "─".repeat(fill));
    // A hostile-but-legal (no controls) version/platform can still be wider
    // than the reserved title. Fit rather than emit a ragged frame.
    fit_line(&line)
}

/// §10.4.1 status keys differ by screen kind: a core shows IN/MESH/AUTH,
/// the Traditional example (an edge) shows AUTH/UPLINK/BACKUP. The language
/// selects which published skeleton this pure renderer matches.
fn status_keys(lang: Lang) -> (&'static str, &'static str, &'static str) {
    match lang {
        Lang::ZhTw => ("AUTH", "UPLINK", "BACKUP"),
        Lang::ZhCn | Lang::En => ("IN", "MESH", "AUTH"),
    }
}

fn node_value(model: &MenuModel) -> String {
    let name = if model.node_name.is_empty() {
        text(model.lang, Msg::UnknownNode).to_string()
    } else {
        model.node_name.clone()
    };
    if model.role.is_empty() {
        name
    } else {
        format!("{name} / {}", model.role)
    }
}

fn field_row(left_key: &str, left_value: &str, right_key: &str, right_value: &str) -> String {
    // Leading space matches the §10.4.1 examples (`│  NODE`). It lives
    // inside the 36-column left field so the right key stays at column 38.
    let left = format!(" {left_key:<7}{left_value}");
    let right = format!("{right_key:<8} {right_value}");
    let left_fit = fit_cols(&left, LEFT_FIELD_COLS);
    let gap = INNER_WIDTH.saturating_sub(LEFT_FIELD_COLS);
    let right_fit = fit_cols(&right, gap);
    row(&format!("{left_fit}{right_fit}"))
}

fn entry_row(model: &MenuModel, index: u8) -> String {
    let (title, detail) = entry_copy(model.lang, index);
    let marker = if model.selected == index { ">" } else { " " };
    let head = format!(" {marker} [{index}] ");
    let title_fit = fit_cols(title, TITLE_COLS);
    let used = display_width(&head) + TITLE_COLS + 1;
    let detail_fit = fit_cols(detail, INNER_WIDTH.saturating_sub(used));
    row(&format!("{head}{title_fit} {detail_fit}"))
}

fn hint_line(lang: Lang) -> String {
    // Leading space: the hint sits two cells inside the border, like the
    // status rows. `row` adds the other cell.
    match lang {
        Lang::ZhCn => {
            " [j/k] 移动  [1-9] 直达  [Enter] 执行  [L] 简/繁/EN  [r] 刷新  [q] 退出".to_string()
        }
        Lang::ZhTw => {
            " [j/k] 移動  [1-9] 直達  [Enter] 執行  [L] 簡/繁/EN  [r] 重整  [q] 離開".to_string()
        }
        Lang::En => {
            " [j/k] Move  [1-9] Jump  [Enter] Run   [L] zh/繁/EN  [r] Sync  [q] Quit".to_string()
        }
    }
}

/// Static 9-entry copy. Titles are padded to [`TITLE_COLS`] by the caller.
/// Latin tokens (`Enrollment`, `DirectGrant`, `e2e-required`, `supervisor`)
/// stay untranslated, matching §10.4.1.
fn entry_copy(lang: Lang, index: u8) -> (&'static str, &'static str) {
    let (title, detail) = match (lang, index) {
        (Lang::ZhCn, 1) => ("链路状态", "连接 / 流量 / 在线时间"),
        (Lang::ZhCn, 2) => ("身份与入网", "查看身份配置 / 入网策略"),
        (Lang::ZhCn, 3) => ("网络连接", "查看本机上行配置"),
        (Lang::ZhCn, 4) => ("路由与 DNS", "查看本地路由和 DNS"),
        (Lang::ZhCn, 5) => ("本地诊断", "doctor 报告；不运行压测或探针"),
        (Lang::ZhCn, 6) => ("安全状态", "查看策略和撤销状态"),
        (Lang::ZhCn, 7) => ("软件更新", "检查稳定版 / 预览版更新"),
        (Lang::ZhCn, 8) => ("服务与诊断", "管理服务 / 脱敏诊断"),
        (Lang::ZhCn, 9) => ("卸载与解绑", "查看可用的卸载操作"),
        (Lang::ZhTw, 1) => ("鏈路狀態", "連線 / 流量 / 運行時間"),
        (Lang::ZhTw, 2) => ("身分與註冊", "檢視身分設定 / 註冊策略"),
        (Lang::ZhTw, 3) => ("網路連線", "檢視本機上行設定"),
        (Lang::ZhTw, 4) => ("路由與 DNS", "檢視本機路由和 DNS"),
        (Lang::ZhTw, 5) => ("本機診斷", "doctor 報告；不執行壓測或探針"),
        (Lang::ZhTw, 6) => ("安全狀態", "檢視策略與撤銷狀態"),
        (Lang::ZhTw, 7) => ("軟體更新", "檢查穩定版 / 預覽版更新"),
        (Lang::ZhTw, 8) => ("服務與診斷", "管理服務 / 脫敏診斷"),
        (Lang::ZhTw, 9) => ("解除安裝", "檢視可用的解除安裝操作"),
        (Lang::En, 1) => ("Link status", "Connection / traffic / uptime"),
        (Lang::En, 2) => ("Identity & join", "Identity settings / enrollment policy"),
        (Lang::En, 3) => ("Network", "View local uplink settings"),
        (Lang::En, 4) => ("Routes & DNS", "View local routes and DNS"),
        (Lang::En, 5) => ("Local doctor", "Build report; no bench or probe"),
        (Lang::En, 6) => ("Security status", "View policy and revocation state"),
        (Lang::En, 7) => ("Software update", "Check stable / pre-release updates"),
        (Lang::En, 8) => ("Service & help", "Manage service / redacted diagnostics"),
        (Lang::En, 9) => ("Uninstall", "View available uninstall actions"),
        _ => ("", ""),
    };
    // The historical oracle is retained for renderer regression tests. Real
    // screens describe only capabilities actually wired in this build.
    let actual = match (lang, index) {
        (Lang::En, 1) => "Socket status and byte counters; other telemetry unknown",
        (Lang::En, 2) => "Read-only local identity configuration",
        (Lang::En, 3) => "Read-only local uplink configuration",
        (Lang::En, 4) => "Read-only local route and DNS configuration",
        (Lang::En, 5) => "Local doctor report; no bench or probe is run",
        (Lang::En, 6) => "Read-only policy; no mode change or revocation",
        (Lang::En, 8) => "Service status/start/stop and config wizard",
        (Lang::En, 9) => "Unavailable; no uninstall or lease revocation",
        (Lang::ZhCn, 1) => "管理套接字状态与字节计数；其他遥测未知",
        (Lang::ZhCn, 2) => "只读本地身份配置",
        (Lang::ZhCn, 3) => "只读本地上行配置",
        (Lang::ZhCn, 4) => "只读本地路由和 DNS 配置",
        (Lang::ZhCn, 5) => "本地 doctor 报告；不运行压测或探针",
        (Lang::ZhCn, 6) => "只读策略；不改模式或吊销",
        (Lang::ZhCn, 8) => "服务状态、启停及配置向导",
        (Lang::ZhCn, 9) => "不可用；不卸载或撤销租约",
        (Lang::ZhTw, 1) => "管理套接字狀態與位元組計數；其他遙測未知",
        (Lang::ZhTw, 2) => "唯讀本機身分設定",
        (Lang::ZhTw, 3) => "唯讀本機上行設定",
        (Lang::ZhTw, 4) => "唯讀本機路由和 DNS 設定",
        (Lang::ZhTw, 5) => "本機 doctor 報告；不執行壓測或探針",
        (Lang::ZhTw, 6) => "唯讀策略；不改模式或撤銷",
        (Lang::ZhTw, 8) => "服務狀態、啟停及設定精靈",
        (Lang::ZhTw, 9) => "無法使用；不解除安裝或撤銷租約",
        _ => detail,
    };
    (title, actual)
}

/// Narrow-terminal degradation: a status line plus the nine entries, no
/// box-drawing characters, no claim of 77 columns (§10.4).
fn render_narrow(model: &MenuModel) -> String {
    let mut lines = Vec::with_capacity(10);
    lines.push(format!(
        "{} {} {} {} sel={}",
        text(model.lang, Msg::ConsoleTitle),
        model.version,
        node_value(model),
        model.mode_label,
        model.selected
    ));
    for index in 1..=9 {
        let (title, detail) = entry_copy(model.lang, index);
        let marker = if model.selected == index { ">" } else { " " };
        lines.push(format!("{marker} [{index}] {title}  {detail}"));
    }
    lines.join("\n")
}

fn rule(left: char, right: char) -> String {
    format!("{left}{}{right}", "─".repeat(BOX_WIDTH - 2))
}

fn row(inner: &str) -> String {
    format!("│ {} │", fit_cols(inner, INNER_WIDTH))
}

/// Truncate to at most `max_cols` display columns without splitting a wide
/// character, then pad with spaces. Width class is [`display_width`].
fn fit_cols(value: &str, max_cols: usize) -> String {
    let mut out = String::new();
    let mut width = 0usize;
    for c in value.chars() {
        let w = display_width(c.encode_utf8(&mut [0; 4]));
        if width + w > max_cols {
            break;
        }
        out.push(c);
        width += w;
    }
    while width < max_cols {
        out.push(' ');
        width += 1;
    }
    out
}

/// Force one already-built frame line back to [`BOX_WIDTH`] columns.
/// A legal-but-huge version or platform would otherwise make the title
/// wider than the frame; truncating keeps every boxed line at 77.
fn fit_line(line: &str) -> String {
    fit_cols(line, BOX_WIDTH)
}

fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// An action that would be dangerous if a daemon existed. Confirming it
/// here only checks the typed phrase.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DangerAction {
    /// Switch the security mode to hop-only (§1.3). Not performed.
    HopOnly,
    /// Revoke the node whose decimal id is `node_id`. Not performed.
    Revoke { node_id: u64 },
    /// Uninstall this instance. Not performed.
    Uninstall,
}

/// Why a typed confirmation was refused. Absence of [`ConfirmError`] means
/// the phrase matched and nothing else: the action was not applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfirmError {
    /// `typed` was not the exact required phrase.
    Mismatch,
    /// `typed` contained a newline, ESC, or another control character.
    Injection,
}

impl Display for ConfirmError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfirmError::Mismatch => write!(f, "confirmation phrase did not match"),
            ConfirmError::Injection => {
                write!(f, "confirmation rejected: control character or newline")
            }
        }
    }
}

impl std::error::Error for ConfirmError {}

/// Compare `typed` with the exact phrase for `action`.
///
/// Accepts only the full phrase and nothing else: no surrounding whitespace,
/// no trailing newline, no case folding.
///
/// - [`DangerAction::HopOnly`] requires `HOP-ONLY`
/// - [`DangerAction::Revoke`] requires `REVOKE {node_id}` (decimal)
/// - [`DangerAction::Uninstall`] requires `UNINSTALL`
///
/// This function does **not** perform the action. It does not change mode,
/// revoke a certificate, delete files, or contact a daemon. `Ok(())` means
/// the phrase matched.
pub fn confirm_dangerous(action: &DangerAction, typed: &str) -> Result<(), ConfirmError> {
    if typed.chars().any(|c| c.is_control()) {
        return Err(ConfirmError::Injection);
    }
    let expected = match action {
        DangerAction::HopOnly => "HOP-ONLY".to_string(),
        DangerAction::Revoke { node_id } => format!("REVOKE {node_id}"),
        DangerAction::Uninstall => "UNINSTALL".to_string(),
    };
    if typed == expected {
        Ok(())
    } else {
        Err(ConfirmError::Mismatch)
    }
}

// ---------------------------------------------------------------------------
// Line-mode console (the `boreas-easy` entry of §10.5)
// ---------------------------------------------------------------------------
//
// This slice is deliberately line-oriented: it reads one line from stdin per
// screen and prints a prompt. There is no raw mode, so an abnormal exit cannot
// leave a terminal in a half-configured state (§10.4 is explicit that `Drop`
// cannot be guaranteed under `SIGKILL`; not entering raw mode avoids the
// claim entirely). Everything here is pure data plus pure functions; the
// driver in `main.rs` performs all I/O.

/// Content rows a detail/notice screen can show. The frame stays 18 lines:
/// title, four status rows, rule, heading, these rows, rule, hint, bottom.
pub const DETAIL_ROWS: usize = 8;

/// Which screen the line-mode console is showing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsoleView {
    /// The nine-entry §10.4.1 menu.
    Menu,
    /// Entry 7: read-only release discovery.
    Update,
    /// Entry 8: service status / start / stop / config check.
    Service,
    /// Typed-phrase confirmation before a mutating service action.
    Confirm,
    /// Read-only result screen (telemetry, config check, command output).
    Notice,
    /// Interactive, read-only configuration guide; it never applies changes.
    ConfigWizard,
}

/// A mutating service action. Neither variant is performed by this module;
/// [`ServiceAction::phrase`] is what the operator must type first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceAction {
    Start,
    Stop,
}

impl ServiceAction {
    /// Exact phrase required before the driver runs the action. Compared
    /// byte-for-byte: no trimming, no case folding, same rule as
    /// [`confirm_dangerous`].
    pub fn phrase(self) -> &'static str {
        match self {
            ServiceAction::Start => "START",
            ServiceAction::Stop => "STOP",
        }
    }

    fn label(self, lang: Lang) -> &'static str {
        match self {
            ServiceAction::Start => text(lang, Msg::SvcStart),
            ServiceAction::Stop => text(lang, Msg::SvcStop),
        }
    }
}

/// Work the driver must perform outside the reducer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsoleEffect {
    None,
    /// Re-query the control socket; stays on the menu.
    RefreshStatus,
    /// Query the control socket and open the telemetry result screen.
    Telemetry,
    /// Inspect a validated local configuration, not runtime state.
    Inspect(crate::console_inspect::Section),
    ServiceStatus,
    ServiceStart,
    ServiceStop,
    CheckConfig,
    /// Fetch advisory release metadata on explicit operator action.
    CheckUpdate(Channel),
    /// Run the existing verified installer for one confirmed selection.
    ApplyUpdate(crate::update::UpdateSelection),
    /// Show the existing local doctor report. It starts no service.
    Doctor,
    /// Open the endpoint-only config wizard.
    ConfigWizard,
    /// Process a field or exact PREVIEW confirmation.
    ConfigWizardInput(String),
    /// Save the validated candidate after exact SAVE confirmation.
    ConfigWizardSave(String),
    Quit,
}

/// Console state. Every field is plain data, so transitions are testable
/// without a socket, a process or a terminal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsoleState {
    pub lang: Lang,
    pub view: ConsoleView,
    /// Menu selection, always `1..=9`.
    pub selected: u8,
    /// Action awaiting a typed phrase; `Some` only in [`ConsoleView::Confirm`].
    pub pending: Option<ServiceAction>,
    /// Checked release the operator may confirm. Absent until a newer check.
    update_offer: Option<crate::update::CheckedRelease>,
    /// `true` when the last control-socket query succeeded.
    pub live: bool,
    pub node_name: String,
    /// Last successfully reported mode, or unknown after a failed query.
    pub security_mode: Option<SecurityMode>,
    /// Unit name shown on the confirm screen; empty when it could not be
    /// resolved, which the screen reports rather than inventing a name.
    pub service_name: String,
    pub narrow: bool,
    pub no_color: bool,
    pub notice_rows: Vec<String>,
    update_channel: Channel,
    /// Candidate endpoint values for the read-only preview flow.
    pub config_primary: Option<String>,
    pub config_backup: Option<Option<String>>,
    pub config_step: ConfigWizardStep,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigWizardStep {
    Menu,
    Primary,
    Backup,
    Preview,
    SaveOffer,
    SaveConfirm,
}

impl ConsoleState {
    /// A menu on entry 1. `live` records the result of the startup probe.
    pub fn new(lang: Lang, live: bool) -> ConsoleState {
        ConsoleState {
            lang,
            view: ConsoleView::Menu,
            selected: 1,
            pending: None,
            update_offer: None,
            live,
            node_name: String::new(),
            security_mode: None,
            service_name: String::new(),
            narrow: false,
            no_color: false,
            notice_rows: Vec::new(),
            update_channel: Channel::default(),
            config_primary: None,
            config_backup: None,
            config_step: ConfigWizardStep::Menu,
        }
    }

    /// Apply one input line and report the work the driver must do.
    ///
    /// The menu and service screens trim surrounding whitespace; the
    /// confirmation screen does not, so `" START"` is a mismatch.
    pub fn apply(&mut self, line: &str) -> ConsoleEffect {
        match self.view {
            ConsoleView::Menu => self.apply_menu(line.trim()),
            ConsoleView::Update => self.apply_update(line.trim()),
            ConsoleView::Service => self.apply_service(line.trim()),
            ConsoleView::Confirm => {
                if self.update_offer.is_some() {
                    self.apply_update_confirm(line)
                } else {
                    self.apply_confirm(line)
                }
            }
            ConsoleView::Notice => self.apply_notice(line.trim()),
            ConsoleView::ConfigWizard => self.apply_config_wizard(line),
        }
    }

    fn apply_menu(&mut self, cmd: &str) -> ConsoleEffect {
        match cmd {
            "" => self.open_selected(),
            "q" | "quit" => ConsoleEffect::Quit,
            "j" | "down" => {
                self.selected = self.selected.saturating_add(1).min(9);
                ConsoleEffect::None
            }
            "k" | "up" => {
                self.selected = self.selected.saturating_sub(1).max(1);
                ConsoleEffect::None
            }
            "r" => ConsoleEffect::RefreshStatus,
            "L" | "l" => {
                self.cycle_lang();
                ConsoleEffect::None
            }
            other => match other.parse::<u8>() {
                Ok(value) if (1..=9).contains(&value) => {
                    self.selected = value;
                    ConsoleEffect::None
                }
                _ => self.notice(vec![text(self.lang, Msg::NoticeUnknownCommand).to_string()]),
            },
        }
    }

    /// Configuration inspection is read-only; unavailable destructive actions
    /// remain refused. Config values never attest to running state.
    fn open_selected(&mut self) -> ConsoleEffect {
        use crate::console_inspect::Section;
        match self.selected {
            1 => ConsoleEffect::Telemetry,
            2 => ConsoleEffect::Inspect(Section::Identity),
            3 => ConsoleEffect::Inspect(Section::Uplinks),
            4 => ConsoleEffect::Inspect(Section::RoutesDns),
            6 => ConsoleEffect::Inspect(Section::Security),
            9 => self.notice(vec![text(self.lang, Msg::NoticeRefused).to_string()]),
            7 => {
                self.view = ConsoleView::Update;
                self.notice_rows.clear();
                ConsoleEffect::None
            }
            8 => {
                self.view = ConsoleView::Service;
                ConsoleEffect::None
            }
            5 => ConsoleEffect::Doctor,
            _ => self.notice(vec![text(self.lang, Msg::NoticeUnknownCommand).to_string()]),
        }
    }

    fn apply_update(&mut self, cmd: &str) -> ConsoleEffect {
        match cmd {
            "1" | "2" => {
                self.update_channel = if cmd == "1" {
                    Channel::Stable
                } else {
                    Channel::Pre
                };
                self.notice_rows.clear();
                self.update_offer = None;
                ConsoleEffect::None
            }
            "" | "c" => {
                self.update_offer = None;
                ConsoleEffect::CheckUpdate(self.update_channel)
            }
            "s" => match self.update_offer.clone() {
                Some(release) if release.channel == self.update_channel => {
                    self.pending = None;
                    self.view = ConsoleView::Confirm;
                    ConsoleEffect::None
                }
                _ => {
                    self.notice_rows = vec![
                        crate::update::ChoiceError::NothingSelectable
                            .message(self.lang)
                            .into(),
                    ];
                    ConsoleEffect::None
                }
            },
            "b" => {
                self.view = ConsoleView::Menu;
                self.notice_rows.clear();
                self.update_offer = None;
                ConsoleEffect::None
            }
            "q" | "quit" => ConsoleEffect::Quit,
            _ => {
                self.notice_rows = vec![text(self.lang, Msg::NoticeUnknownCommand).into()];
                ConsoleEffect::None
            }
        }
    }

    fn apply_update_confirm(&mut self, line: &str) -> ConsoleEffect {
        if matches!(line, "q" | "quit") {
            self.update_offer = None;
            self.pending = None;
            return ConsoleEffect::Quit;
        }
        let Some(release) = self.update_offer.clone() else {
            self.view = ConsoleView::Update;
            return ConsoleEffect::None;
        };
        let report = crate::update::CheckReport {
            checked: true,
            release: Some(release),
            rows: Vec::new(),
        };
        match crate::update::confirm_selection(&report, line) {
            Ok(selection) => {
                self.update_offer = None;
                self.view = ConsoleView::Update;
                ConsoleEffect::ApplyUpdate(selection)
            }
            Err(error) => {
                self.update_offer = None;
                self.pending = None;
                self.view = ConsoleView::Update;
                self.notice_rows = vec![error.message(self.lang).into()];
                ConsoleEffect::None
            }
        }
    }

    /// Keep a strictly newer checked release. Any other result clears it.
    pub fn note_update_check(&mut self, report: crate::update::CheckReport) {
        self.notice_rows = report.rows.clone();
        self.update_offer = crate::update::select_checked(&report)
            .ok()
            .filter(|release| release.channel == self.update_channel);
    }

    pub fn note_update_result(&mut self, rows: Vec<String>) {
        self.notice_rows = rows;
        self.update_offer = None;
        self.view = ConsoleView::Update;
    }

    pub fn clear_update_offer(&mut self) {
        self.update_offer = None;
    }

    fn apply_service(&mut self, cmd: &str) -> ConsoleEffect {
        match cmd {
            "1" => ConsoleEffect::ServiceStatus,
            "2" => {
                self.pending = Some(ServiceAction::Start);
                self.view = ConsoleView::Confirm;
                ConsoleEffect::None
            }
            "3" => {
                self.pending = Some(ServiceAction::Stop);
                self.view = ConsoleView::Confirm;
                ConsoleEffect::None
            }
            "4" => {
                self.view = ConsoleView::ConfigWizard;
                ConsoleEffect::ConfigWizard
            }
            "5" | "b" | "" => {
                self.view = ConsoleView::Menu;
                ConsoleEffect::None
            }
            "q" | "quit" => ConsoleEffect::Quit,
            _ => self.notice(vec![text(self.lang, Msg::NoticeUnknownCommand).to_string()]),
        }
    }

    fn apply_confirm(&mut self, line: &str) -> ConsoleEffect {
        if matches!(line, "q" | "quit") {
            self.pending = None;
            return ConsoleEffect::Quit;
        }
        let Some(action) = self.pending else {
            self.view = ConsoleView::Menu;
            return ConsoleEffect::None;
        };
        if line == action.phrase() {
            self.pending = None;
            match action {
                ServiceAction::Start => ConsoleEffect::ServiceStart,
                ServiceAction::Stop => ConsoleEffect::ServiceStop,
            }
        } else {
            self.pending = None;
            self.notice(vec![text(self.lang, Msg::NoticeCancelled).to_string()])
        }
    }

    fn clear_config_wizard(&mut self) {
        self.config_primary = None;
        self.config_backup = None;
        self.config_step = ConfigWizardStep::Menu;
    }

    fn apply_config_wizard(&mut self, line: &str) -> ConsoleEffect {
        let cmd = line;
        if cmd.len() > 253 {
            self.view = ConsoleView::Notice;
            self.notice_rows = vec![wizard_input_error(self.lang).to_string()];
            self.clear_config_wizard();
            return ConsoleEffect::None;
        }
        if cmd.chars().any(char::is_control) {
            self.view = ConsoleView::Notice;
            self.notice_rows = vec![wizard_input_error(self.lang).to_string()];
            self.clear_config_wizard();
            return ConsoleEffect::None;
        }
        match self.config_step {
            ConfigWizardStep::Menu => match cmd {
                "q" | "quit" => {
                    self.clear_config_wizard();
                    ConsoleEffect::Quit
                }
                "b" | "" => {
                    self.clear_config_wizard();
                    self.view = ConsoleView::Service;
                    ConsoleEffect::None
                }
                "1" => {
                    self.config_step = ConfigWizardStep::Primary;
                    ConsoleEffect::None
                }
                "3" => ConsoleEffect::CheckConfig,
                "2" => {
                    self.notice_rows = config_save_unavailable_rows(self.lang);
                    self.view = ConsoleView::Notice;
                    ConsoleEffect::None
                }
                _ => {
                    self.notice_rows = config_wizard_rows(self.lang);
                    self.view = ConsoleView::Notice;
                    ConsoleEffect::None
                }
            },
            ConfigWizardStep::Primary => {
                if cmd == "q" {
                    self.clear_config_wizard();
                    return ConsoleEffect::Quit;
                }
                if cmd == "b" {
                    self.clear_config_wizard();
                    self.view = ConsoleView::ConfigWizard;
                    return ConsoleEffect::None;
                }
                self.config_primary = Some(cmd.trim().to_string());
                self.config_step = ConfigWizardStep::Backup;
                ConsoleEffect::None
            }
            ConfigWizardStep::Backup => {
                if cmd == "q" {
                    self.clear_config_wizard();
                    return ConsoleEffect::Quit;
                }
                if cmd == "b" {
                    self.clear_config_wizard();
                    self.view = ConsoleView::ConfigWizard;
                    return ConsoleEffect::None;
                }
                self.config_backup = Some(if cmd.trim().is_empty() {
                    None
                } else {
                    Some(cmd.trim().to_string())
                });
                self.config_step = ConfigWizardStep::Preview;
                ConsoleEffect::None
            }
            ConfigWizardStep::SaveOffer => match cmd {
                "s" => {
                    self.config_step = ConfigWizardStep::SaveConfirm;
                    ConsoleEffect::None
                }
                _ => {
                    self.clear_config_wizard();
                    self.view = ConsoleView::Notice;
                    self.notice_rows = preview_cancelled_rows(self.lang);
                    ConsoleEffect::None
                }
            },
            ConfigWizardStep::SaveConfirm => match cmd {
                "SAVE" => ConsoleEffect::ConfigWizardSave(format!(
                    "{}\n{}",
                    self.config_primary.as_deref().unwrap_or(""),
                    self.config_backup
                        .as_ref()
                        .and_then(|b| b.as_deref())
                        .unwrap_or("")
                )),
                "q" | "quit" => {
                    self.clear_config_wizard();
                    ConsoleEffect::Quit
                }
                "b" => {
                    self.clear_config_wizard();
                    self.view = ConsoleView::Notice;
                    self.notice_rows = preview_cancelled_rows(self.lang);
                    ConsoleEffect::None
                }
                _ => {
                    self.clear_config_wizard();
                    self.view = ConsoleView::Notice;
                    self.notice_rows = preview_cancelled_rows(self.lang);
                    ConsoleEffect::None
                }
            },
            ConfigWizardStep::Preview => match cmd {
                "PREVIEW" => ConsoleEffect::ConfigWizardInput(format!(
                    "{}\n{}",
                    self.config_primary.as_deref().unwrap_or(""),
                    self.config_backup
                        .as_ref()
                        .and_then(|b| b.as_deref())
                        .unwrap_or("")
                )),
                "q" => {
                    self.clear_config_wizard();
                    ConsoleEffect::Quit
                }
                "b" => {
                    self.clear_config_wizard();
                    self.view = ConsoleView::ConfigWizard;
                    ConsoleEffect::None
                }
                _ => {
                    self.clear_config_wizard();
                    self.view = ConsoleView::Notice;
                    self.notice_rows = preview_cancelled_rows(self.lang);
                    ConsoleEffect::None
                }
            },
        }
    }

    fn apply_notice(&mut self, cmd: &str) -> ConsoleEffect {
        match cmd {
            "q" | "quit" => {
                self.clear_config_wizard();
                ConsoleEffect::Quit
            }
            _ => {
                if self.config_step != ConfigWizardStep::Menu {
                    self.clear_config_wizard();
                }
                self.view = ConsoleView::Menu;
                ConsoleEffect::None
            }
        }
    }

    fn notice(&mut self, rows: Vec<String>) -> ConsoleEffect {
        self.notice_rows = rows;
        self.pending = None;
        self.view = ConsoleView::Notice;
        ConsoleEffect::None
    }

    fn cycle_lang(&mut self) {
        self.lang = match self.lang {
            Lang::ZhCn => Lang::ZhTw,
            Lang::ZhTw => Lang::En,
            Lang::En => Lang::ZhCn,
        };
    }

    /// Header model. The mesh cell carries the snapshot source (`live` /
    /// `offline`), which is where [`MenuModel::offline`] already puts
    /// `offline`; `auth` is `n/a` because this build never inspects the
    /// negotiated algorithms and must not imply one.
    pub fn menu_model(&self, version: &str) -> MenuModel {
        let mut model = MenuModel::offline(version, self.lang);
        model.node_name = self.node_name.clone();
        model.mode_label = match self.security_mode {
            Some(SecurityMode::HopOnly) => "! PLAINTEXT AT CORE".to_string(),
            Some(SecurityMode::E2eRequired) => "e2e-required (policy)".to_string(),
            None => "unknown".to_string(),
        };
        model.tun_label = "unknown".to_string();
        model.inbound_label = "unknown".to_string();
        model.selected = self.selected;
        model.narrow = self.narrow;
        model.no_color = self.no_color;
        model.mesh_label = text(
            self.lang,
            if self.live {
                Msg::SrcLive
            } else {
                Msg::SrcOffline
            },
        )
        .to_string();
        model.auth_label = "n/a".to_string();
        model
    }

    /// Render the current screen. Boxed output is exactly 18 lines of exactly
    /// 77 display columns; narrow output is a plain list.
    pub fn screen(&self, version: &str) -> Result<String, MenuError> {
        let base = self.menu_model(version);
        match self.view {
            ConsoleView::Menu => render_menu(&base),
            ConsoleView::Update => render_detail(
                &base,
                localized(self.lang, "Update", "检查更新", "檢查更新"),
                &self.update_rows(),
                localized(
                    self.lang,
                    "[c] Check  [s] Select  [b] Back  [q] Quit",
                    "[c] 检查  [s] 选择  [b] 返回  [q] 退出",
                    "[c] 檢查  [s] 選擇  [b] 返回  [q] 離開",
                ),
            ),
            ConsoleView::Service => render_detail(
                &base,
                text(self.lang, Msg::HeadingService),
                &self.service_rows(),
                text(self.lang, Msg::HintService),
            ),
            ConsoleView::Confirm => render_detail(
                &base,
                text(self.lang, Msg::HeadingConfirm),
                &self.confirm_rows(),
                text(self.lang, Msg::HintConfirm),
            ),
            ConsoleView::Notice => render_detail(
                &base,
                text(self.lang, Msg::HeadingNotice),
                &self.notice_rows,
                text(self.lang, Msg::HintNotice),
            ),
            ConsoleView::ConfigWizard => {
                let mut rows = config_wizard_step_rows(self.lang, &self.config_step);
                rows.extend(self.notice_rows.iter().cloned());
                render_detail(
                    &base,
                    config_wizard_title(self.lang),
                    &rows,
                    config_wizard_hint(self.lang, &self.config_step),
                )
            }
        }
    }

    fn update_rows(&self) -> Vec<String> {
        let lang = self.lang;
        let mut rows = vec![
            format!(
                "{}: {}",
                localized(lang, "Local build", "本机构建", "本機組建"),
                update::local_build()
            ),
            match &self.update_offer {
                Some(release) => format!(
                    "{}: {} {}",
                    localized(lang, "Checked", "已检查", "已檢查"),
                    release.channel.key(),
                    release.tag
                ),
                None => localized(lang, "Checked: none", "已检查：无", "已檢查：無").into(),
            },
            format!(
                "{} [1] {}   {} [2] {}",
                if self.update_channel == Channel::Stable {
                    ">"
                } else {
                    " "
                },
                localized(lang, "Stable", "稳定版", "穩定版"),
                if self.update_channel == Channel::Pre {
                    ">"
                } else {
                    " "
                },
                localized(lang, "Pre-release", "预览版", "預覽版"),
            ),
            update::blocked(lang).into(),
        ];
        rows.extend(self.notice_rows.iter().cloned());
        rows
    }

    fn service_rows(&self) -> Vec<String> {
        vec![
            format!("[1] {}", text(self.lang, Msg::SvcStatus)),
            format!("[2] {}", text(self.lang, Msg::SvcStart)),
            format!("[3] {}", text(self.lang, Msg::SvcStop)),
            format!("[4] {}", text(self.lang, Msg::SvcConfig)),
            format!("[5] {}", text(self.lang, Msg::SvcBack)),
        ]
    }

    fn confirm_rows(&self) -> Vec<String> {
        if let Some(release) = &self.update_offer {
            return vec![
                format!("{}: {} {}", localized(self.lang, "Install", "安装", "安裝"), release.channel.key(), release.tag),
                localized(self.lang, "Type UPDATE and the signed manifest SHA-256. Nothing is downloaded before verification.", "输入 UPDATE 和已签名清单 SHA-256。验证前不会下载。", "輸入 UPDATE 和已簽章清單 SHA-256。驗證前不會下載。").into(),
                format!("{}UPDATE <sha256>", text(self.lang, Msg::ConfirmPrompt)),
                text(self.lang, Msg::CancelHint).into(),
            ];
        }
        let Some(action) = self.pending else {
            return vec![text(self.lang, Msg::NoticeCancelled).to_string()];
        };
        let target = if self.service_name.is_empty() {
            text(self.lang, Msg::UnknownNode)
        } else {
            self.service_name.as_str()
        };
        let warning = match action {
            ServiceAction::Start => String::new(),
            ServiceAction::Stop => stop_warning(self.lang).to_string(),
        };
        vec![
            format!("{}: {target}", action.label(self.lang)),
            warning,
            format!("{}{}", text(self.lang, Msg::ConfirmPrompt), action.phrase()),
            text(self.lang, Msg::CancelHint).to_string(),
        ]
    }
}

/// Warning shown before a stop: stopping the daemon drops the tunnel, and
/// §10.4 requires the screen to say so instead of implying a graceful pause.
fn config_wizard_title(lang: Lang) -> &'static str {
    match lang {
        Lang::ZhCn => "配置检查与端点候选",
        Lang::ZhTw => "設定檢查與端點候選",
        Lang::En => "Config check & endpoint candidate",
    }
}

fn config_wizard_step_rows(lang: Lang, step: &ConfigWizardStep) -> Vec<String> {
    match step {
        ConfigWizardStep::Menu => config_wizard_rows(lang),
        ConfigWizardStep::Primary => vec![match lang {
            Lang::ZhCn => "输入新的 primary host:port（q 取消）".into(),
            Lang::ZhTw => "輸入新的 primary host:port（q 取消）".into(),
            Lang::En => "Enter primary host:port (q cancels)".into(),
        }],
        ConfigWizardStep::Backup => vec![match lang {
            Lang::ZhCn => "输入 backup host:port；留空表示不配置（q 取消）".into(),
            Lang::ZhTw => "輸入 backup host:port；留白表示不設定（q 取消）".into(),
            Lang::En => "Enter backup host:port; blank means none (q cancels)".into(),
        }],
        ConfigWizardStep::SaveOffer => vec![match lang {
            Lang::ZhCn => "预览验证成功；输入 s 选择保存候选，之后还需 exact SAVE 确认".into(),
            Lang::ZhTw => "預覽驗證成功；輸入 s 選擇保存候選，之後仍需 exact SAVE 確認".into(),
            Lang::En => "Preview validated; type s to choose saving, then exact SAVE is still required".into(),
        }],
        ConfigWizardStep::SaveConfirm => vec![match lang {
            Lang::ZhCn => "将写入仅含端点变更的候选文件；不改原配置/身份/安全/网段，不应用重载。输入 exact SAVE".into(),
            Lang::ZhTw => "將寫入僅含端點變更的候選檔；不改原設定/身分/安全/網段，不套用重載。輸入 exact SAVE".into(),
            Lang::En => "Writes endpoint-only candidate; original/identity/security/prefix untouched, no apply/reload. Exact SAVE; q quits, b cancels".into(),
        }],
        ConfigWizardStep::Preview => vec![match lang {
            Lang::ZhCn => "输入 exact PREVIEW 以验证并打印端点片段；其他输入取消".into(),
            Lang::ZhTw => "輸入 exact PREVIEW 以驗證並列印端點片段；其他輸入取消".into(),
            Lang::En => {
                "Type exact PREVIEW to validate and print endpoint-only TOML; else cancel".into()
            }
        }],
    }
}

fn wizard_input_error(lang: Lang) -> &'static str {
    match lang {
        Lang::ZhCn => "输入拒绝：不允许控制字符；已取消此字段。",
        Lang::ZhTw => "輸入拒絕：不允許控制字元；已取消此欄位。",
        Lang::En => "Input rejected: control characters are not allowed; field cancelled.",
    }
}

fn preview_cancelled_rows(lang: Lang) -> Vec<String> {
    vec![match lang {
        Lang::ZhCn => "预览已取消；没有应用或写入。".into(),
        Lang::ZhTw => "預覽已取消；沒有套用或寫入。".into(),
        Lang::En => "Preview cancelled; nothing was applied or written.".into(),
    }]
}

fn config_wizard_rows(lang: Lang) -> Vec<String> {
    match lang {
        Lang::ZhCn => vec![
            "[1] 编辑并预览端点（不连接、不启动）".into(),
            "primary/backup 是运行时使用的端点字段".into(),
            "不编辑身份、安全模式、私钥或自定义网段".into(),
            "可在 Linux 私有用户配置目录安全保存端点候选；不应用或重载".into(),
            "按 1 编辑；按 2 查看保存限制；按 3 检查配置；b 返回".into(),
        ],
        Lang::ZhTw => vec![
            "[1] 編輯並預覽端點（不連線、不啟動）".into(),
            "primary/backup 是執行階段使用的端點欄位".into(),
            "不編輯身分、安全模式、私鑰或自訂網段".into(),
            "可在 Linux 私有使用者設定目錄安全保存端點候選；不套用或重新載入".into(),
            "按 1 編輯；按 2 查看保存限制；按 3 檢查設定；b 返回".into(),
        ],
        Lang::En => vec![
            "[1] Edit and preview endpoints (no connect/start)".into(),
            "primary/backup are the runtime endpoint fields".into(),
            "Identity, security, keys and custom prefixes stay locked".into(),
            "Linux saves endpoint candidates under a private user config root; no apply/reload"
                .into(),
            "Press 1 to edit; 2 for save limits; 3 to check config; b to return".into(),
        ],
    }
}

fn config_save_unavailable_rows(lang: Lang) -> Vec<String> {
    match lang {
        Lang::ZhCn => vec![
            "保存候选仅支持 Linux，并要求安全的私有用户配置目录".into(),
            "原配置与私钥不变；不会启动、应用或重载".into(),
            "请在控制台外复制预览并自行审阅".into(),
        ],
        Lang::ZhTw => vec![
            "保存候選僅支援 Linux，且需要安全的私有使用者設定目錄".into(),
            "原設定與私鑰不變；不會啟動、套用或重新載入".into(),
            "請在控制台外複製預覽並自行審閱".into(),
        ],
        Lang::En => vec![
            "Candidate saving requires Linux and a safe private user config root".into(),
            "Original config and keys stay untouched; nothing starts/applies/reloads".into(),
            "Copy the preview and review it manually outside this console".into(),
        ],
    }
}

fn config_wizard_hint(lang: Lang, step: &ConfigWizardStep) -> &'static str {
    match (lang, step) {
        (_, ConfigWizardStep::Menu) => match lang {
            Lang::ZhCn => "[1] 编辑端点  [b] 返回  [q] 退出",
            Lang::ZhTw => "[1] 編輯端點  [b] 返回  [q] 離開",
            Lang::En => "[1] Edit endpoints  [b] Back  [q] Quit",
        },
        (
            _,
            ConfigWizardStep::Primary
            | ConfigWizardStep::Backup
            | ConfigWizardStep::Preview
            | ConfigWizardStep::SaveOffer
            | ConfigWizardStep::SaveConfirm,
        ) => match lang {
            Lang::ZhCn => "[q] 取消并退出",
            Lang::ZhTw => "[q] 取消並離開",
            Lang::En => "[q] Cancel and quit",
        },
    }
}

fn stop_warning(lang: Lang) -> &'static str {
    match lang {
        Lang::ZhCn => "警告: 停止后本机隧道立即中断",
        Lang::ZhTw => "警告: 停止後本機隧道立即中斷",
        Lang::En => "Warning: stopping drops this tunnel immediately",
    }
}

/// Replace control characters so externally sourced text (command output,
/// socket fields) can never reach a terminal as an escape or an extra line.
pub fn sanitize_line(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// Render a detail/notice screen in the same 18-line frame as the menu.
///
/// Rejects a control character in `heading`, `rows` or `hint` — including a
/// CSI introduced by `ESC` — so a hostile service-manager line cannot inject a
/// terminal escape or an extra row (§10.4).
pub fn render_detail(
    base: &MenuModel,
    heading: &str,
    rows: &[String],
    hint: &str,
) -> Result<String, MenuError> {
    if contains_injection(heading) || contains_injection(hint) {
        return Err(MenuError::Injection);
    }
    if rows
        .iter()
        .take(DETAIL_ROWS)
        .any(|row_text| contains_injection(row_text))
    {
        return Err(MenuError::Injection);
    }
    for field in free_text_fields(base) {
        if contains_injection(field) {
            return Err(MenuError::Injection);
        }
    }
    if base.narrow {
        Ok(render_narrow_detail(base, heading, rows, hint))
    } else {
        Ok(render_boxed_detail(base, heading, rows, hint))
    }
}

fn render_boxed_detail(base: &MenuModel, heading: &str, rows: &[String], hint: &str) -> String {
    let mut lines = Vec::with_capacity(MENU_LINES);
    lines.push(title_line(base));
    let (row_tun_right, row_mesh_left, row_mesh_right) = status_keys(base.lang);
    lines.push(field_row(
        text(base.lang, Msg::NodeLabel),
        &node_value(base),
        text(base.lang, Msg::ModeLabel),
        &base.mode_label,
    ));
    lines.push(field_row(
        "TUN",
        &base.tun_label,
        row_tun_right,
        &base.inbound_label,
    ));
    lines.push(field_row(
        row_mesh_left,
        &base.mesh_label,
        row_mesh_right,
        &base.auth_label,
    ));
    lines.push(field_row(
        "MEM",
        &base.mem_label,
        "GUARD",
        &base.guard_label,
    ));
    lines.push(rule('├', '┤'));
    lines.push(row(heading));
    for index in 0..DETAIL_ROWS {
        let content = rows.get(index).map(String::as_str).unwrap_or("");
        lines.push(row(content));
    }
    lines.push(rule('├', '┤'));
    lines.push(row(hint));
    lines.push(rule('└', '┘'));
    lines.join("\n")
}

fn render_narrow_detail(base: &MenuModel, heading: &str, rows: &[String], hint: &str) -> String {
    let mut lines = Vec::with_capacity(DETAIL_ROWS + 4);
    lines.push(format!(
        "{} {} {} {} {}",
        text(base.lang, Msg::ConsoleTitle),
        base.version,
        node_value(base),
        base.mode_label,
        base.mesh_label
    ));
    lines.push(heading.to_string());
    for row_text in rows.iter().take(DETAIL_ROWS) {
        lines.push(row_text.clone());
    }
    lines.push(hint.to_string());
    lines.join("\n")
}

/// Box-drawing used by the wide screen. Narrow output must contain none.
#[cfg(test)]
const BOX_DRAWING: &[char] = &['┌', '┐', '└', '┘', '├', '┤', '─', '│'];

/// Emoji / pictograph ranges that must never appear (§10.4.1: 0 Emoji).
#[cfg(test)]
fn is_emoji(cp: u32) -> bool {
    matches!(
        cp,
        0x00A9 | 0x00AE
            | 0x203C | 0x2049 | 0x2122 | 0x2139
            | 0x2194..=0x21AA
            | 0x231A..=0x231B | 0x2328 | 0x23CF | 0x23E9..=0x23FA
            | 0x24C2 | 0x25AA..=0x25FE | 0x2600..=0x27BF
            | 0x2934..=0x2935 | 0x2B00..=0x2BFF | 0x3030 | 0x303D | 0x3297 | 0x3299
            | 0xFE0F
            | 0x1F000..=0x1FAFF
            | 0x200D
    )
}

/// §10.4.1 zh-CN oracle (core #3, e2e-req / pq768). Exact 18 lines.
#[cfg(test)]
const ZH_CN_ORACLE: &str = "\
┌─ BOREAS CONSOLE ──────────────────────── v1.11.0 / linux-arm64 / [L] 简中 ┐
│  NODE   hub-us-c / core #3          MODE     * e2e-req / pq768 / p1842    │
│  TUN    boreas0 / 10.20.3.1/16      IN       * :443 CDN / 195c / 16p      │
│  MESH   * 7/7 cores (5 DIR / 2 CDN) AUTH     * mldsa65 / snap 12m         │
│  MEM    RSS 68.4M / Slab 9.1/32M    GUARD    Drop 0 / Hs 2/32 / Ckt 42    │
├───────────────────────────────────────────────────────────────────────────┤
│  > [1] 实时链路遥测     内外层 KEX / 证书新鲜度 / RTT / 电路与窗口信用    │
│    [2] 身份注册与直连   Enrollment 状态 / CDN-DIR 监听 / DirectGrant      │
│    [3] 核心互联与上行   核心网格 DIR-CDN 自动择优 / 边缘主备上行切路      │
│    [4] 目录租约与路由   身份-挂靠-LSA 名录 / 子网路由裁决 / 权威 DNS      │
│    [5] 压测与回源探针   boreas bench 分层开销 / probe 回源与流控检测      │
│    [6] 安全模式与吊销   e2e-required 策略 / 状态快照与吊销 / RPF 审计     │
│    [7] 检查更新         稳定版 / 预览版；检查后可选装                     │
│    [8] 服务与脱敏诊断   启停守护进程 / 净化控制符日志 / 导出脱敏诊断包    │
│    [9] 解绑或干净卸载   撤销挂靠租约 / 清理本实例网卡、规则与版本目录     │
├───────────────────────────────────────────────────────────────────────────┤
│  [j/k] 移动  [1-9] 直达  [Enter] 执行  [L] 简/繁/EN  [r] 刷新  [q] 退出   │
└───────────────────────────────────────────────────────────────────────────┘";

#[cfg(test)]
mod tests {
    use super::{
        BOX_DRAWING, BOX_WIDTH, DangerAction, MENU_LINES, MenuError, MenuModel, ZH_CN_ORACLE,
        confirm_dangerous, display_width, is_emoji, render_menu,
    };
    use super::{
        ConfigWizardStep, ConsoleEffect, ConsoleState, ConsoleView, DETAIL_ROWS, ServiceAction,
        render_detail, sanitize_line,
    };
    use crate::i18n::Lang;
    use crate::update::Channel;

    fn plan_zh() -> MenuModel {
        MenuModel {
            version: "1.11.0".to_string(),
            platform: "linux-arm64".to_string(),
            lang: Lang::ZhCn,
            node_name: "hub-us-c".to_string(),
            role: "core #3".to_string(),
            mode_label: "* e2e-req / pq768 / p1842".to_string(),
            tun_label: "boreas0 / 10.20.3.1/16".to_string(),
            inbound_label: "* :443 CDN / 195c / 16p".to_string(),
            mesh_label: "* 7/7 cores (5 DIR / 2 CDN)".to_string(),
            auth_label: "* mldsa65 / snap 12m".to_string(),
            mem_label: "RSS 68.4M / Slab 9.1/32M".to_string(),
            guard_label: "Drop 0 / Hs 2/32 / Ckt 42".to_string(),
            selected: 1,
            narrow: false,
            no_color: false,
        }
    }

    fn plan_tw() -> MenuModel {
        MenuModel {
            version: "1.11.0".to_string(),
            platform: "linux-amd64".to_string(),
            lang: Lang::ZhTw,
            node_name: "edge-la-02".to_string(),
            role: "edge".to_string(),
            mode_label: "* e2e-req / pq768 / p2091".to_string(),
            tun_label: "boreas0 / 10.20.3.27/16".to_string(),
            inbound_label: "* mldsa65 / snap 11m / g1".to_string(),
            mesh_label: "* hub-us-c CDN 31ms 4/4".to_string(),
            auth_label: "+ hub-us-d CDN 35ms 1/1".to_string(),
            mem_label: "RSS 28.6M / Slab 1.8/8M".to_string(),
            guard_label: "Drop 0 / Dir OFF / Ckt 6".to_string(),
            selected: 1,
            narrow: false,
            no_color: true,
        }
    }

    fn plan_en() -> MenuModel {
        MenuModel {
            version: "1.11.0".to_string(),
            platform: "linux-arm64".to_string(),
            lang: Lang::En,
            node_name: "hub-asia-a".to_string(),
            role: "core #1".to_string(),
            mode_label: "* e2e-req / pq768 / p1408".to_string(),
            tun_label: "boreas0 / 10.20.1.1/16".to_string(),
            inbound_label: "* :443 CDN / 195c / 16p".to_string(),
            mesh_label: "~ 6/7 cores (4 DIR / 2 CDN)".to_string(),
            auth_label: "* mldsa65 / snap 09m".to_string(),
            mem_label: "RSS 64.2M / Slab 9.2/32M".to_string(),
            guard_label: "Drop 0 / Hs 3/32 / Ckt 38".to_string(),
            selected: 1,
            narrow: false,
            no_color: false,
        }
    }

    fn assert_boxed(rendered: &str) {
        let lines: Vec<&str> = rendered.split('\n').collect();
        assert_eq!(lines.len(), MENU_LINES);
        for line in &lines {
            assert_eq!(display_width(line), BOX_WIDTH, "{line:?}");
            assert!(!line.as_bytes().contains(&0x1B));
            for c in line.chars() {
                assert!(!is_emoji(c as u32), "U+{:04X}", c as u32);
            }
        }
    }

    #[test]
    fn zh_cn_oracle_is_18_by_77_and_has_no_emoji() {
        let lines: Vec<&str> = ZH_CN_ORACLE.split('\n').collect();
        assert_eq!(lines.len(), 18);
        for line in &lines {
            assert_eq!(display_width(line), 77, "{line:?}");
            for c in line.chars() {
                assert!(!is_emoji(c as u32));
            }
        }
    }

    // Menu descriptions reflect the implemented build, not the historical
    // example's aspirational capabilities.
    #[test]
    fn zh_cn_plan_skeleton_has_current_honest_labels() {
        let rendered = render_menu(&plan_zh()).expect("plan model");
        assert!(rendered.contains("只读本地身份配置"));
        assert!(rendered.contains("本地 doctor 报告"));
        assert_boxed(&rendered);
    }

    #[test]
    fn three_languages_are_18_lines_of_77_columns() {
        for model in [plan_zh(), plan_tw(), plan_en()] {
            let rendered = render_menu(&model).expect("render");
            assert_boxed(&rendered);
            assert!(rendered.contains("BOREAS CONSOLE"));
        }
        let zh = render_menu(&plan_zh()).unwrap();
        assert!(zh.contains("链路状态"));
        assert!(zh.contains("[L] 简中"));
        let tw = render_menu(&plan_tw()).unwrap();
        assert!(tw.contains("鏈路狀態"));
        assert!(tw.contains("[L] 繁中"));
        let en = render_menu(&plan_en()).unwrap();
        assert!(en.contains("Link status"));
        assert!(en.contains("[L] EN"));
    }

    #[test]
    fn selected_entry_is_marked_and_others_are_not() {
        let mut model = plan_en();
        model.selected = 6;
        let rendered = render_menu(&model).unwrap();
        assert!(rendered.contains("> [6] Security status"));
        assert!(rendered.contains("  [1] Link status"));
        assert!(!rendered.contains("> [1]"));
    }

    #[test]
    fn narrow_list_has_no_box_drawing_and_is_not_77_wide() {
        let mut model = plan_zh();
        model.narrow = true;
        let rendered = render_menu(&model).unwrap();
        for glyph in BOX_DRAWING {
            assert!(!rendered.contains(*glyph), "box glyph {glyph}");
        }
        let lines: Vec<&str> = rendered.split('\n').collect();
        assert_eq!(lines.len(), 10);
        assert!(lines.iter().any(|line| display_width(line) != BOX_WIDTH));
        assert!(rendered.contains("> [1] 链路状态"));
        assert!(rendered.contains("[9] 卸载与解绑"));
        assert!(!rendered.as_bytes().contains(&0x1B));
    }

    #[test]
    fn no_color_and_default_emit_zero_escapes() {
        for mut model in [plan_zh(), plan_en(), plan_tw()] {
            model.no_color = false;
            let plain = render_menu(&model).unwrap();
            model.no_color = true;
            let muted = render_menu(&model).unwrap();
            assert!(!plain.as_bytes().contains(&0x1B));
            assert!(!muted.as_bytes().contains(&0x1B));
            assert_eq!(plain, muted);
        }
    }

    #[test]
    fn free_text_injection_is_rejected() {
        let samples = [
            "hub\nnext",
            "hub\r",
            "hub\u{1b}[31m",
            "hub\u{1b}",
            "hub\u{9b}31m",
            "hub\u{07}",
            "name\t",
        ];
        for sample in samples {
            let mut model = plan_zh();
            model.node_name = sample.to_string();
            assert_eq!(render_menu(&model), Err(MenuError::Injection), "{sample:?}");
            model.node_name = "hub-us-c".to_string();
            model.role = sample.to_string();
            assert_eq!(render_menu(&model), Err(MenuError::Injection));
            model.role = "core #3".to_string();
            model.version = sample.to_string();
            assert_eq!(render_menu(&model), Err(MenuError::Injection));
        }
    }

    #[test]
    fn ordinary_brackets_are_not_injection() {
        let mut model = plan_en();
        model.node_name = "hub[a]".to_string();
        let rendered = render_menu(&model).unwrap();
        assert!(rendered.contains("hub[a]"));
        assert_boxed(&rendered);
    }

    #[test]
    fn bad_selection_is_rejected() {
        let mut model = plan_en();
        model.selected = 0;
        assert_eq!(render_menu(&model), Err(MenuError::BadSelection));
        model.selected = 10;
        assert_eq!(render_menu(&model), Err(MenuError::BadSelection));
    }

    #[test]
    fn offline_model_is_honest_and_boxed() {
        let model = MenuModel::offline("0.1.0", Lang::En);
        let rendered = render_menu(&model).unwrap();
        assert_boxed(&rendered);
        assert!(rendered.contains("e2e-required"));
        assert!(rendered.contains("(unknown)"));
        assert!(rendered.contains("offline"));
        let json = model.to_json();
        assert!(json.contains("\"daemon\":false"));
        assert!(json.contains("\"console_menu\":true"));
        assert!(json.contains("\"mode\":\"e2e-required\""));
        assert!(json.contains("\"selected\":1"));
        assert!(!json.contains("\"daemon\":true"));
    }

    #[test]
    fn confirm_accepts_exact_phrases_only() {
        assert!(confirm_dangerous(&DangerAction::HopOnly, "HOP-ONLY").is_ok());
        assert!(confirm_dangerous(&DangerAction::Revoke { node_id: 42 }, "REVOKE 42").is_ok());
        assert!(confirm_dangerous(&DangerAction::Uninstall, "UNINSTALL").is_ok());
    }

    #[test]
    fn confirm_rejects_whitespace_case_newline_and_esc() {
        let rejects = [
            (DangerAction::HopOnly, "hop-only"),
            (DangerAction::HopOnly, "HOP-ONLY\n"),
            (DangerAction::HopOnly, " HOP-ONLY"),
            (DangerAction::HopOnly, "HOP-ONLY "),
            (DangerAction::HopOnly, ""),
            (DangerAction::HopOnly, "HOP-ONLY\u{1b}"),
            (DangerAction::Uninstall, "uninstall"),
            (DangerAction::Uninstall, "UNINSTALL\n"),
            (DangerAction::Revoke { node_id: 7 }, "REVOKE 7\n"),
            (DangerAction::Revoke { node_id: 7 }, "revoke 7"),
            (DangerAction::Revoke { node_id: 7 }, "REVOKE 8"),
            (DangerAction::Revoke { node_id: 7 }, "REVOKE  7"),
        ];
        for (action, typed) in rejects {
            assert!(
                confirm_dangerous(&action, typed).is_err(),
                "{action:?} / {typed:?}"
            );
        }
    }

    #[test]
    fn oversized_title_fields_stay_77_columns() {
        let mut model = plan_en();
        model.version = "9".repeat(80);
        model.platform = "linux-arm64-extra".to_string();
        let rendered = render_menu(&model).unwrap();
        assert_boxed(&rendered);
        assert!(!rendered.as_bytes().contains(&0x1B));
    }

    #[test]
    fn rendered_menu_copy_has_no_emoji() {
        for lang in [Lang::ZhCn, Lang::ZhTw, Lang::En] {
            let mut model = MenuModel::offline("0.1.0", lang);
            model.platform = "linux-arm64".to_string();
            let rendered = render_menu(&model).unwrap();
            for c in rendered.chars() {
                assert!(!is_emoji(c as u32), "{lang:?} U+{:04X}", c as u32);
            }
        }
    }

    // --- line-mode console ---

    #[test]
    fn live_policy_and_hop_warning_persist_on_all_screens() {
        use crate::render::SecurityMode;
        for lang in [Lang::ZhCn, Lang::ZhTw, Lang::En] {
            for narrow in [false, true] {
                let mut state = ConsoleState::new(lang, true);
                state.narrow = narrow;
                state.security_mode = Some(SecurityMode::HopOnly);
                for view in [
                    ConsoleView::Menu,
                    ConsoleView::Service,
                    ConsoleView::Update,
                    ConsoleView::Notice,
                    ConsoleView::ConfigWizard,
                ] {
                    state.view = view;
                    let screen = state.screen("test").unwrap();
                    assert!(
                        screen.contains("PLAINTEXT AT CORE"),
                        "{lang:?}/{view:?}: {screen}"
                    );
                }
                state.security_mode = Some(SecurityMode::E2eRequired);
                assert!(
                    state
                        .screen("test")
                        .unwrap()
                        .contains("e2e-required (policy)")
                );
                state.security_mode = None;
                assert!(state.screen("test").unwrap().contains("unknown"));
            }
        }
    }

    #[test]
    fn config_wizard_is_reachable_and_stays_read_only() {
        let mut state = ConsoleState::new(Lang::En, false);
        state.selected = 8;
        state.apply("");
        assert_eq!(state.apply("4"), ConsoleEffect::ConfigWizard);
        assert_eq!(state.view, ConsoleView::ConfigWizard);
        let screen = state.screen("test").unwrap();
        assert!(screen.contains("Config check & endpoint candidate"));
        assert!(screen.contains("primary/backup"));
        assert_eq!(state.apply("2"), ConsoleEffect::None);
        assert_eq!(state.view, ConsoleView::Notice);
        assert!(
            state
                .notice_rows
                .iter()
                .any(|row| row.contains("requires Linux"))
        );
        // Neither a guessed save phrase nor arbitrary input can authorize writes.
        state.apply("SAVE");
        assert_eq!(state.view, ConsoleView::Menu);
        assert!(state.config_primary.is_none());
        assert!(state.config_backup.is_none());
    }

    #[test]
    fn config_wizard_cancel_and_non_tty_eof_are_harmless() {
        let mut state = ConsoleState::new(Lang::ZhCn, false);
        state.selected = 8;
        state.apply("");
        assert_eq!(state.apply("4"), ConsoleEffect::ConfigWizard);
        assert_eq!(state.apply("b"), ConsoleEffect::None);
        assert_eq!(state.view, ConsoleView::Service);
        assert!(state.config_primary.is_none());
        assert!(state.config_backup.is_none());
    }

    #[test]
    fn config_wizard_copy_is_trilingual_and_rejects_escape_in_rows() {
        for lang in [Lang::ZhCn, Lang::ZhTw, Lang::En] {
            let mut state = ConsoleState::new(lang, false);
            state.view = ConsoleView::ConfigWizard;
            let rendered = state.screen("test").unwrap();
            assert!(rendered.contains("primary/backup"));
            assert!(!rendered.as_bytes().contains(&0x1b));
        }
        let mut state = ConsoleState::new(Lang::En, false);
        state.view = ConsoleView::ConfigWizard;
        let _ = state.apply("\u{1b}[31mSAVE");
        assert_eq!(state.view, ConsoleView::Notice);
        assert!(state.notice_rows.iter().all(|row| !row.contains('\u{1b}')));
        assert_eq!(state.config_primary, None);
        assert_eq!(state.config_backup, None);
    }

    fn newer(channel: Channel, tag: &str) -> crate::update::CheckReport {
        crate::update::CheckReport {
            checked: true,
            release: Some(crate::update::CheckedRelease {
                channel,
                tag: tag.into(),
                status: crate::update::Status::Newer,
            }),
            rows: vec![tag.into()],
        }
    }

    #[test]
    fn update_confirms_only_the_checked_release_and_digest() {
        let mut state = ConsoleState::new(Lang::En, false);
        state.view = ConsoleView::Update;
        assert_eq!(state.apply("s"), ConsoleEffect::None);
        state.note_update_check(newer(Channel::Stable, "v1.2.0"));
        assert_eq!(state.apply("s"), ConsoleEffect::None);
        assert_eq!(state.view, ConsoleView::Confirm);
        assert_eq!(state.apply("update"), ConsoleEffect::None);
        assert_eq!(state.view, ConsoleView::Update);
        state.note_update_check(newer(Channel::Pre, "v1.3.0-pre.2"));
        state.apply("2");
        state.note_update_check(newer(Channel::Pre, "v1.3.0-pre.2"));
        state.apply("s");
        let digest = "ab".repeat(32);
        match state.apply(&format!("UPDATE {digest}")) {
            ConsoleEffect::ApplyUpdate(selection) => {
                assert_eq!(selection.channel, Channel::Pre);
                assert_eq!(selection.tag, "v1.3.0-pre.2");
                assert_eq!(selection.digest, digest);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn console_starts_on_the_menu_with_entry_one() {
        let state = ConsoleState::new(Lang::En, false);
        assert_eq!(state.view, ConsoleView::Menu);
        assert_eq!(state.selected, 1);
        assert!(!state.live);
        assert!(state.pending.is_none());
    }

    #[test]
    fn console_jk_and_digits_move_the_selection_without_running() {
        let mut state = ConsoleState::new(Lang::En, false);
        assert_eq!(state.apply("j"), ConsoleEffect::None);
        assert_eq!(state.selected, 2);
        state.apply("j");
        assert_eq!(state.selected, 3);
        state.apply("k");
        assert_eq!(state.selected, 2);
        for _ in 0..20 {
            state.apply("k");
        }
        assert_eq!(state.selected, 1, "selection clamps at 1");
        for _ in 0..20 {
            state.apply("j");
        }
        assert_eq!(state.selected, 9, "selection clamps at 9");

        assert_eq!(state.apply("6"), ConsoleEffect::None);
        assert_eq!(state.selected, 6);
        assert_eq!(state.view, ConsoleView::Menu, "a digit only jumps");
    }

    #[test]
    fn config_wizard_menu_routes_check_config_for_all_languages() {
        for (lang, expected) in [
            (Lang::ZhCn, "按 3 检查配置"),
            (Lang::ZhTw, "按 3 檢查設定"),
            (Lang::En, "3 to check config"),
        ] {
            let mut state = ConsoleState::new(lang, false);
            state.view = ConsoleView::ConfigWizard;
            assert!(state.screen("test").unwrap().contains(expected));
            assert_eq!(state.apply("3"), ConsoleEffect::CheckConfig);
        }
    }

    #[test]
    fn console_entries_without_backends_get_an_honest_notice() {
        let mut state = ConsoleState::new(Lang::En, false);
        state.selected = 1;
        assert_eq!(state.apply(""), ConsoleEffect::Telemetry);

        let mut state = ConsoleState::new(Lang::En, false);
        state.selected = 8;
        assert_eq!(state.apply(""), ConsoleEffect::None);
        assert_eq!(state.view, ConsoleView::Service);

        for (entry, section) in [
            (2, crate::console_inspect::Section::Identity),
            (3, crate::console_inspect::Section::Uplinks),
            (4, crate::console_inspect::Section::RoutesDns),
            (6, crate::console_inspect::Section::Security),
        ] {
            let mut state = ConsoleState::new(Lang::En, false);
            state.selected = entry;
            assert_eq!(state.apply(""), ConsoleEffect::Inspect(section));
        }
        let mut state = ConsoleState::new(Lang::En, false);
        state.selected = 5;
        assert_eq!(state.apply(""), ConsoleEffect::Doctor);
    }

    #[test]
    fn console_refuses_uninstall() {
        {
            let entry = 9u8;
            let mut state = ConsoleState::new(Lang::En, false);
            state.selected = entry;
            assert_eq!(state.apply(""), ConsoleEffect::None, "entry {entry}");
            assert_eq!(state.view, ConsoleView::Notice, "entry {entry}");
            assert!(
                state.notice_rows[0].contains("Refused"),
                "entry {entry}: {:?}",
                state.notice_rows
            );
            // Leaving the notice never runs the entry either.
            assert_eq!(state.apply(""), ConsoleEffect::None, "entry {entry}");
            assert_eq!(state.view, ConsoleView::Menu, "entry {entry}");
        }
    }

    #[test]
    fn console_service_start_needs_the_exact_phrase() {
        let mut state = ConsoleState::new(Lang::En, false);
        state.selected = 8;
        state.apply("");
        assert_eq!(state.apply("2"), ConsoleEffect::None);
        assert_eq!(state.view, ConsoleView::Confirm);
        assert_eq!(state.pending, Some(ServiceAction::Start));
        assert_eq!(state.apply("START"), ConsoleEffect::ServiceStart);
        assert!(state.pending.is_none());

        for wrong in ["start", " START", "START ", "STAR", "STOP"] {
            let mut state = ConsoleState::new(Lang::En, false);
            state.selected = 8;
            state.apply("");
            state.apply("2");
            assert_eq!(state.apply(wrong), ConsoleEffect::None, "{wrong:?}");
            assert_eq!(state.view, ConsoleView::Notice, "{wrong:?}");
            assert!(
                state.notice_rows[0].contains("Cancelled"),
                "{wrong:?}: {:?}",
                state.notice_rows
            );
            assert!(state.pending.is_none(), "{wrong:?}");
        }
    }

    #[test]
    fn console_service_stop_needs_the_exact_phrase() {
        let mut state = ConsoleState::new(Lang::En, false);
        state.selected = 8;
        state.apply("");
        assert_eq!(state.apply("3"), ConsoleEffect::None);
        assert_eq!(state.pending, Some(ServiceAction::Stop));
        assert_eq!(
            state.apply("START"),
            ConsoleEffect::None,
            "START is not STOP"
        );
        assert_eq!(state.view, ConsoleView::Notice);

        let mut state = ConsoleState::new(Lang::En, false);
        state.selected = 8;
        state.apply("");
        state.apply("3");
        assert_eq!(state.apply("STOP"), ConsoleEffect::ServiceStop);
    }

    #[test]
    fn console_confirm_screen_names_the_target_and_the_stop_risk() {
        let mut state = ConsoleState::new(Lang::ZhCn, true);
        state.selected = 8;
        state.service_name = "boreas-core".to_string();
        state.apply("");
        state.apply("3");

        let rows = state.confirm_rows();
        assert!(rows[0].contains("停止守护进程"), "{:?}", rows[0]);
        assert!(rows[0].contains("boreas-core"), "{:?}", rows[0]);
        assert!(rows[1].contains("中断"), "stop must warn: {:?}", rows[1]);
        assert!(rows[2].contains("STOP"), "{:?}", rows[2]);
        assert!(rows[3].contains("取消"), "{:?}", rows[3]);

        state.pending = Some(ServiceAction::Start);
        assert!(
            state.confirm_rows()[1].is_empty(),
            "a start has no such risk"
        );
    }

    #[test]
    fn console_without_a_known_unit_says_so() {
        let mut state = ConsoleState::new(Lang::En, false);
        state.selected = 8;
        state.apply("");
        state.apply("3");
        let rows = state.confirm_rows();
        assert!(rows[0].contains("(unknown)"), "{:?}", rows[0]);
    }

    #[test]
    fn saving_requires_preview_then_offer_then_exact_confirmation() {
        let mut state = ConsoleState::new(Lang::En, false);
        state.view = ConsoleView::ConfigWizard;
        state.config_step = ConfigWizardStep::Preview;
        state.config_primary = Some("host.example:443".into());
        assert_eq!(state.apply("s"), ConsoleEffect::None);
        assert_ne!(state.config_step, ConfigWizardStep::SaveConfirm);
        for phrase in ["save", "SAVE ", " SAVE", "SAV"] {
            state.view = ConsoleView::ConfigWizard;
            state.config_step = ConfigWizardStep::SaveConfirm;
            state.config_primary = Some("host.example:443".into());
            assert_eq!(state.apply(phrase), ConsoleEffect::None);
            assert!(state.config_primary.is_none());
        }
        state.view = ConsoleView::ConfigWizard;
        state.config_step = ConfigWizardStep::SaveOffer;
        state.config_primary = Some("host.example:443".into());
        assert_eq!(state.apply("s"), ConsoleEffect::None);
        assert_eq!(state.config_step, ConfigWizardStep::SaveConfirm);
        assert_eq!(
            state.apply("SAVE"),
            ConsoleEffect::ConfigWizardSave("host.example:443\n".into())
        );
    }

    #[test]
    fn wizard_back_and_quit_clear_candidate_state() {
        let mut state = ConsoleState::new(Lang::En, false);
        state.view = ConsoleView::ConfigWizard;
        state.config_step = ConfigWizardStep::Preview;
        state.config_primary = Some("candidate.example.net:443".into());
        state.config_backup = Some(Some("backup.example.net:443".into()));
        assert_eq!(state.apply("b"), ConsoleEffect::None);
        assert_eq!(state.config_primary, None);
        assert_eq!(state.config_backup, None);
        assert_eq!(state.config_step, ConfigWizardStep::Menu);

        state.config_step = ConfigWizardStep::Preview;
        state.config_primary = Some("candidate.example.net:443".into());
        assert_eq!(state.apply("q"), ConsoleEffect::Quit);
        assert_eq!(state.config_primary, None);
        assert_eq!(state.config_backup, None);
        assert_eq!(state.config_step, ConfigWizardStep::Menu);
    }

    #[test]
    fn console_quit_works_from_every_view() {
        for view in [
            ConsoleView::Menu,
            ConsoleView::Update,
            ConsoleView::Service,
            ConsoleView::Confirm,
            ConsoleView::Notice,
            ConsoleView::ConfigWizard,
        ] {
            let mut state = ConsoleState::new(Lang::En, false);
            state.view = view;
            assert_eq!(state.apply("q"), ConsoleEffect::Quit, "{view:?}");
        }
    }

    #[test]
    fn console_language_cycle_wraps_through_three() {
        let mut state = ConsoleState::new(Lang::ZhCn, false);
        state.apply("L");
        assert_eq!(state.lang, Lang::ZhTw);
        state.apply("L");
        assert_eq!(state.lang, Lang::En);
        state.apply("L");
        assert_eq!(state.lang, Lang::ZhCn);
    }

    #[test]
    fn console_source_is_visible_on_the_menu() {
        let mut state = ConsoleState::new(Lang::En, false);
        let offline = state.screen("1.11.0").expect("offline screen");
        assert!(offline.contains("offline"));

        state.live = true;
        state.node_name = "hub-us-c".to_string();
        let live = state.screen("1.11.0").expect("live screen");
        assert!(live.contains("hub-us-c"), "{live}");
        assert!(live.contains("live"), "{live}");
        for line in live.split('\n') {
            assert_eq!(display_width(line), BOX_WIDTH, "{line:?}");
        }
    }

    #[test]
    fn detail_screens_stay_18_by_77_in_every_language() {
        for lang in [Lang::ZhCn, Lang::ZhTw, Lang::En] {
            for view in [
                ConsoleView::Update,
                ConsoleView::Service,
                ConsoleView::Confirm,
                ConsoleView::Notice,
                ConsoleView::ConfigWizard,
            ] {
                let mut state = ConsoleState::new(lang, true);
                state.view = view;
                state.selected = 8;
                state.service_name = "boreas-core".to_string();
                state.pending = Some(ServiceAction::Stop);
                state.notice_rows = vec!["a".to_string(); DETAIL_ROWS];

                let rendered = state.screen("v-test").expect("screen");
                let lines: Vec<&str> = rendered.split('\n').collect();
                assert_eq!(lines.len(), MENU_LINES, "{lang:?}/{view:?}");
                for line in &lines {
                    assert_eq!(
                        display_width(line),
                        BOX_WIDTH,
                        "{lang:?}/{view:?}: {line:?}"
                    );
                    assert!(!line.as_bytes().contains(&0x1B), "{lang:?}/{view:?}");
                    for c in line.chars() {
                        assert!(!is_emoji(c as u32), "{lang:?} U+{:04X}", c as u32);
                    }
                }
            }
        }
    }

    #[test]
    fn narrow_detail_has_no_box_and_no_77_claim() {
        let mut state = ConsoleState::new(Lang::En, true);
        state.narrow = true;
        state.view = ConsoleView::Notice;
        state.notice_rows = vec!["row-one".to_string()];

        let rendered = state.screen("1.11.0").expect("narrow screen");
        for glyph in BOX_DRAWING {
            assert!(!rendered.contains(*glyph), "box glyph {glyph}");
        }
        assert!(rendered.contains("row-one"));
        assert!(rendered.lines().count() < MENU_LINES);
    }

    #[test]
    fn detail_rejects_injected_rows_headings_and_hints() {
        let base = MenuModel::offline("1.11.0", Lang::En);
        for hostile in [
            "line\nbreak".to_string(),
            "esc\u{1b}[31m".to_string(),
            "bell\u{07}".to_string(),
            "c1\u{9b}31m".to_string(),
        ] {
            assert_eq!(
                render_detail(&base, "ok", std::slice::from_ref(&hostile), "ok"),
                Err(MenuError::Injection),
                "{hostile:?}"
            );
            assert_eq!(
                render_detail(&base, &hostile, &[], "ok"),
                Err(MenuError::Injection),
                "{hostile:?}"
            );
            assert_eq!(
                render_detail(&base, "ok", &[], &hostile),
                Err(MenuError::Injection),
                "{hostile:?}"
            );
        }
        // Ordinary text (including brackets) still renders.
        assert!(render_detail(&base, "ok", &["a[b]".to_string()], "hint").is_ok());
    }

    #[test]
    fn sanitize_line_removes_every_control_character() {
        assert_eq!(sanitize_line("a\nb"), "a?b");
        assert_eq!(sanitize_line("a\u{1b}[0m"), "a?[0m");
        assert_eq!(sanitize_line("boreas-core"), "boreas-core");
    }
}
