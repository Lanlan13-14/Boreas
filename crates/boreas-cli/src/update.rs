//! Advisory and signed discovery, plus explicit operator-only updates. The
//! installed offline helper remains the only CLI path to service admission.

pub(crate) mod json;
mod offline;
#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
mod signed;
mod transport;

pub(crate) fn apply(args: &[String], lang: Lang) -> (u8, String, String) {
    offline::run(args, lang)
}

use std::cmp::Ordering;
use std::time::{Duration, Instant};

use crate::i18n::Lang;
use json::Value;
use transport::fetch;

const BUILD_VERSION: &str = env!("CARGO_PKG_VERSION");
const RELEASE_PAGE: &str = "https://github.com/Lanlan13-14/Boreas/releases";
const TOTAL: Duration = Duration::from_secs(5);
const STATIC_BUDGET: Duration = Duration::from_millis(1750);
const PAGE_SIZE: usize = 20;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Channel {
    #[default]
    Stable,
    Pre,
}

impl Channel {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "stable" => Some(Self::Stable),
            "pre" => Some(Self::Pre),
            _ => None,
        }
    }

    pub(crate) fn key(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Pre => "pre",
        }
    }

    pub(crate) fn matches(self, version: &Version<'_>) -> bool {
        (self == Self::Pre) == version.pre.is_some()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    Static,
    Api,
}

impl Source {
    fn url(self) -> &'static str {
        match self {
            Self::Static => {
                "https://raw.githubusercontent.com/Lanlan13-14/Boreas/refs/heads/release/release-manifest.json"
            }
            Self::Api => "https://api.github.com/repos/Lanlan13-14/Boreas/releases?per_page=20",
        }
    }

    fn key(self) -> &'static str {
        match self {
            Self::Static => "release-branch",
            Self::Api => "github-releases-list",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    NoCurl,
    Timeout,
    Connect,
    Tls,
    TooLarge,
    Transport,
    Http(u16),
    Invalid,
}

impl Issue {
    fn message(self, lang: Lang) -> String {
        match self {
            Self::NoCurl => localized(
                lang,
                "trusted system curl unavailable",
                "可信系统 curl 不可用",
                "可信系統 curl 無法使用",
            ),
            Self::Timeout => localized(lang, "time limit exceeded", "请求超时", "請求逾時"),
            Self::Connect => localized(
                lang,
                "DNS/connection failed (offline/restricted)",
                "DNS/连接失败（离线或受限）",
                "DNS/連線失敗（離線或受限）",
            ),
            Self::Tls => localized(
                lang,
                "TLS handshake or verification failed",
                "TLS 握手或证书验证失败",
                "TLS 握手或憑證驗證失敗",
            ),
            Self::TooLarge => localized(
                lang,
                "response exceeded byte limit",
                "响应超出字节上限",
                "回應超出位元組上限",
            ),
            Self::Transport => localized(
                lang,
                "HTTPS transport failed",
                "HTTPS 传输失败",
                "HTTPS 傳輸失敗",
            ),
            Self::Http(403) => localized(
                lang,
                "HTTP 403 (denied or rate limited)",
                "HTTP 403（拒绝或限流）",
                "HTTP 403（拒絕或限流）",
            ),
            Self::Http(429) => localized(
                lang,
                "HTTP 429 (rate limited)",
                "HTTP 429（限流）",
                "HTTP 429（限流）",
            ),
            Self::Http(status) => return format!("HTTP {status}"),
            Self::Invalid => localized(
                lang,
                "invalid discovery metadata",
                "发现元数据无效",
                "發現中繼資料無效",
            ),
        }
        .into()
    }
}

#[derive(Debug)]
pub(crate) struct Version<'a> {
    core: [&'a str; 3],
    pub(crate) pre: Option<&'a str>,
}

fn digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
}

fn number(value: &str) -> bool {
    digits(value) && (value.len() == 1 || !value.starts_with('0'))
}

fn numeric_cmp(a: &str, b: &str) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

impl<'a> Version<'a> {
    pub(crate) fn parse(raw: &'a str) -> Option<Self> {
        let identifiers = |value: &str, pre: bool| {
            value.split('.').all(|id| {
                !id.is_empty()
                    && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    && (!pre || !digits(id) || number(id))
            })
        };
        if raw.len() > 127 {
            return None;
        }
        let (plain, build) = raw.split_once('+').unwrap_or((raw, ""));
        if raw.contains('+') && !identifiers(build, false) {
            return None;
        }
        let (core, pre) = match plain.split_once('-') {
            Some((core, pre)) if identifiers(pre, true) => (core, Some(pre)),
            Some(_) => return None,
            None => (plain, None),
        };
        let mut parts = core.split('.');
        let core = [parts.next()?, parts.next()?, parts.next()?];
        (parts.next().is_none() && core.into_iter().all(number)).then_some(Self { core, pre })
    }

    pub(crate) fn tag(tag: &'a str) -> Option<Self> {
        Self::parse(tag.strip_prefix('v')?)
    }

    pub(crate) fn precedence(&self, other: &Self) -> Ordering {
        for (a, b) in self.core.iter().zip(&other.core) {
            let order = numeric_cmp(a, b);
            if order != Ordering::Equal {
                return order;
            }
        }
        match (self.pre, other.pre) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Greater,
            (Some(_), None) => Ordering::Less,
            (Some(a), Some(b)) => {
                let mut left = a.split('.');
                let mut right = b.split('.');
                loop {
                    let order = match (left.next(), right.next()) {
                        (None, None) => return Ordering::Equal,
                        (Some(_), None) => return Ordering::Greater,
                        (None, Some(_)) => return Ordering::Less,
                        (Some(a), Some(b)) => match (digits(a), digits(b)) {
                            (true, true) => numeric_cmp(a, b),
                            (true, false) => Ordering::Less,
                            (false, true) => Ordering::Greater,
                            (false, false) => a.cmp(b),
                        },
                    };
                    if order != Ordering::Equal {
                        return order;
                    }
                }
            }
        }
    }
}

// A bare Cargo version does not prove the binary was built from that Git tag.
// Release packaging may explicitly provide the build tag (not runtime input).
pub(crate) fn build_tag() -> Option<&'static str> {
    let tag = option_env!("BOREAS_BUILD_TAG")?;
    let tagged = Version::tag(tag)?;
    let package = Version::parse(BUILD_VERSION)?;
    (tagged.core == package.core && (package.pre.is_none() || package.pre == tagged.pre))
        .then_some(tag)
}

pub(crate) fn local_build() -> String {
    let sha = option_env!("BOREAS_BUILD_SHA").or(option_env!("GITHUB_SHA"));
    let short = sha.filter(|s| s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit()));
    match (build_tag(), short) {
        (Some(tag), Some(sha)) => format!("{tag} ({})", &sha[..12]),
        (Some(tag), None) => tag.to_string(),
        (None, Some(sha)) => format!("{BUILD_VERSION} (dev, {})", &sha[..12]),
        (None, None) => format!("{BUILD_VERSION} (dev, commit unknown)"),
    }
}

fn static_tag(root: &Value, channel: Channel) -> Result<Option<String>, Issue> {
    if root.get("product")?.string() != Some("boreas") || root.get("schema")? != &Value::One {
        return Err(Issue::Invalid);
    }
    let get_tag = |key, channel: Channel| match root.get(key)? {
        Value::Null => Ok(None),
        Value::String(tag) if Version::tag(tag).is_some_and(|v| channel.matches(&v)) => {
            Ok(Some(tag.clone()))
        }
        _ => Err(Issue::Invalid),
    };
    let stable = get_tag("stable", Channel::Stable)?;
    let pre = get_tag("prerelease", Channel::Pre)?;
    Ok(match channel {
        Channel::Stable => stable,
        Channel::Pre => pre,
    })
}

fn api_tag(root: &Value, channel: Channel) -> Result<Option<String>, Issue> {
    let Value::Array(releases) = root else {
        return Err(Issue::Invalid);
    };
    if releases.len() > PAGE_SIZE {
        return Err(Issue::Invalid);
    }
    let mut best: Option<(&str, Version<'_>)> = None;
    for release in releases {
        let draft = release.get("draft")?.boolean().ok_or(Issue::Invalid)?;
        let pre = release.get("prerelease")?.boolean().ok_or(Issue::Invalid)?;
        let tag = release.get("tag_name")?.string().ok_or(Issue::Invalid)?;
        if draft || pre != (channel == Channel::Pre) {
            continue;
        }
        if let Some(version) = Version::tag(tag)
            && channel.matches(&version)
            && best
                .as_ref()
                .is_none_or(|(_, v)| version.precedence(v).is_gt())
        {
            best = Some((tag, version));
        }
    }
    Ok(best.map(|(tag, _)| tag.to_string()))
}

fn discover(
    channel: Channel,
    start: Instant,
    mut get: impl FnMut(Source, Instant) -> Result<Vec<u8>, Issue>,
) -> Result<(Source, Option<String>), (Issue, Option<Issue>)> {
    let deadline = start + TOTAL;
    let static_result = get(Source::Static, start + STATIC_BUDGET)
        .and_then(|bytes| static_tag(&json::parse(&bytes)?, channel));
    let static_error = match static_result {
        Ok(tag) if Instant::now() < deadline => return Ok((Source::Static, tag)),
        Ok(_) => return Err((Issue::Timeout, None)),
        Err(Issue::NoCurl) => return Err((Issue::NoCurl, None)),
        Err(error) => error,
    };
    if Instant::now() >= deadline {
        return Err((static_error, Some(Issue::Timeout)));
    }
    let result =
        get(Source::Api, deadline).and_then(|bytes| api_tag(&json::parse(&bytes)?, channel));
    if Instant::now() >= deadline {
        return Err((static_error, Some(Issue::Timeout)));
    }
    result
        .map(|tag| (Source::Api, tag))
        .map_err(|error| (static_error, Some(error)))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Status {
    Newer,
    Same,
    Older,
    Uncompared,
}

fn compare(tag: &str, local: Option<&str>) -> Status {
    match local.and_then(Version::tag).zip(Version::tag(tag)) {
        Some((local, candidate)) => match candidate.precedence(&local) {
            Ordering::Greater => Status::Newer,
            Ordering::Equal => Status::Same,
            Ordering::Less => Status::Older,
        },
        None => Status::Uncompared,
    }
}

/// One checked channel the operator may look at. Checking never installs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CheckedRelease {
    pub channel: Channel,
    pub tag: String,
    pub status: Status,
}

/// What a successful advisory check found. Absence is not an offer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CheckReport {
    pub checked: bool,
    pub release: Option<CheckedRelease>,
    pub rows: Vec<String>,
}

/// Channel and tag chosen by the operator, plus the signed digest they approved.
///
/// The digest is not taken from advisory metadata. Apply still rechecks the
/// signature, hash, channel, anti-downgrade rule and helper privilege.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UpdateSelection {
    pub channel: Channel,
    pub tag: String,
    pub digest: String,
}

/// Why choosing or confirming an install stopped before any download.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChoiceError {
    /// No check has completed, or the last check found nothing selectable.
    NothingSelectable,
    /// The reported tag is not strictly newer on this channel.
    NotAnUpgrade,
    /// The operator asked for a different channel or tag than the last check.
    NotTheCheckedRelease,
    /// Confirmation was missing, or the digest was not 64 lowercase hex digits.
    NotConfirmed,
}

impl ChoiceError {
    pub(crate) fn message(self, lang: Lang) -> &'static str {
        match self {
            Self::NothingSelectable => localized(
                lang,
                "No checked update is available to select.",
                "没有已检查且可选择的更新。",
                "沒有已檢查且可選擇的更新。",
            ),
            Self::NotAnUpgrade => localized(
                lang,
                "Only a strictly newer tag on the checked channel can be selected.",
                "只能选择已检查通道上严格更新的标签。",
                "只能選擇已檢查通道上嚴格更新的標籤。",
            ),
            Self::NotTheCheckedRelease => localized(
                lang,
                "That channel or tag was not the release just checked.",
                "该通道或标签不是刚刚检查到的发布。",
                "該通道或標籤不是剛剛檢查到的發布。",
            ),
            Self::NotConfirmed => localized(
                lang,
                "Install cancelled: type UPDATE <64 lowercase sha256 hex digits>.",
                "安装已取消：请输入 UPDATE 加 64 位小写 sha256。",
                "安裝已取消：請輸入 UPDATE 加 64 位小寫 sha256。",
            ),
        }
    }
}

fn manifest_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

/// Select the checked release only when it is a strict upgrade on its channel.
pub(crate) fn select_checked(report: &CheckReport) -> Result<CheckedRelease, ChoiceError> {
    let Some(release) = report.release.clone() else {
        return Err(ChoiceError::NothingSelectable);
    };
    if release.status != Status::Newer || Version::tag(&release.tag).is_none() {
        return Err(ChoiceError::NotAnUpgrade);
    }
    if !release
        .channel
        .matches(&Version::tag(&release.tag).expect("tag just parsed"))
    {
        return Err(ChoiceError::NotAnUpgrade);
    }
    Ok(release)
}

/// Bind the typed confirmation to the checked release. `UPDATE <digest>` is the
/// only approval; the digest is the signed manifest hash, not a version tag.
pub(crate) fn confirm_selection(
    report: &CheckReport,
    phrase: &str,
) -> Result<UpdateSelection, ChoiceError> {
    let release = select_checked(report)?;
    let Some(digest) = phrase.strip_prefix("UPDATE ") else {
        return Err(ChoiceError::NotConfirmed);
    };
    if !manifest_digest(digest) {
        return Err(ChoiceError::NotConfirmed);
    }
    Ok(UpdateSelection {
        channel: release.channel,
        tag: release.tag,
        digest: digest.to_string(),
    })
}

pub(crate) fn localized(
    lang: Lang,
    en: &'static str,
    cn: &'static str,
    tw: &'static str,
) -> &'static str {
    match lang {
        Lang::En => en,
        Lang::ZhCn => cn,
        Lang::ZhTw => tw,
    }
}

pub(crate) fn inspect(channel: Channel, lang: Lang) -> CheckReport {
    let unavailable = localized(
        lang,
        "Update check unavailable",
        "无法检查更新",
        "無法檢查更新",
    );
    // Bound the terminal wait independently of process creation, DNS, pipe
    // I/O and metadata parsing. The transport separately terminates its child.
    let start = Instant::now();
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    if std::thread::Builder::new()
        .spawn(move || {
            let _ = sender.send(discover(channel, start, fetch));
        })
        .is_err()
    {
        return CheckReport {
            checked: false,
            release: None,
            rows: vec![unavailable.into(), Issue::Transport.message(lang)],
        };
    }
    let result =
        match receiver.recv_timeout((start + TOTAL).saturating_duration_since(Instant::now())) {
            Ok(result) => result,
            Err(error) => {
                let reason = match error {
                    std::sync::mpsc::RecvTimeoutError::Timeout => Issue::Timeout,
                    std::sync::mpsc::RecvTimeoutError::Disconnected => Issue::Transport,
                };
                return CheckReport {
                    checked: false,
                    release: None,
                    rows: vec![unavailable.into(), reason.message(lang)],
                };
            }
        };
    match result {
        Ok((source, tag)) => {
            let release = tag.as_ref().map(|tag| CheckedRelease {
                channel,
                tag: tag.clone(),
                status: compare(tag, build_tag()),
            });
            let mut rows = match release.as_ref() {
                Some(found) => {
                    let label = match found.status {
                        Status::Newer => localized(
                            lang,
                            "Newer tag reported",
                            "来源报告较新标签",
                            "來源回報較新標籤",
                        ),
                        Status::Same => {
                            localized(lang, "Same precedence", "版本优先级相同", "版本優先級相同")
                        }
                        Status::Older => localized(
                            lang,
                            "Only older tag reported",
                            "仅报告较旧标签",
                            "僅回報較舊標籤",
                        ),
                        Status::Uncompared => localized(
                            lang,
                            "Reported tag (dev build not compared)",
                            "报告标签（开发构建未比较）",
                            "回報標籤（開發組建未比較）",
                        ),
                    };
                    // Version::tag guarantees display-safe ASCII; use separate
                    // label and tag rows so a lengthy label cannot hide the tag.
                    vec![label.into(), found.tag.clone()]
                }
                None => vec![localized(
                    lang,
                    "No matching release in checked metadata.",
                    "已检查的元数据中无匹配发布。",
                    "已檢查的中繼資料中無相符發布。",
                )
                .into()],
            };
            rows.push(format!(
                "{}: {}",
                localized(
                    lang,
                    "Source (release signature not verified)",
                    "来源（未验证发布签名）",
                    "來源（未驗證發布簽章）"
                ),
                source.key()
            ));
            rows.push(RELEASE_PAGE.into());
            if release
                .as_ref()
                .is_some_and(|found| found.status == Status::Newer)
            {
                rows.push(
                    localized(
                        lang,
                        "Available to select. Check does not download or install.",
                        "可选择。检查不会下载或安装。",
                        "可選擇。檢查不會下載或安裝。",
                    )
                    .into(),
                );
            }
            CheckReport {
                checked: true,
                release,
                rows,
            }
        }
        Err((primary, fallback)) => {
            let mut rows = vec![
                unavailable.into(),
                format!("release-branch: {}", primary.message(lang)),
            ];
            if let Some(fallback) = fallback {
                rows.push(format!("GitHub list: {}", fallback.message(lang)));
            }
            CheckReport {
                checked: false,
                release: None,
                rows,
            }
        }
    }
}

pub(crate) fn check(channel: Channel, lang: Lang) -> (bool, Vec<String>) {
    let report = inspect(channel, lang);
    (report.checked, report.rows)
}

pub(crate) fn blocked(lang: Lang) -> &'static str {
    localized(
        lang,
        "Auto-update blocked: installation requires explicit administrator approval.",
        "自动更新已禁用：安装必须由管理员明确批准。",
        "自動更新已停用：安裝必須由管理員明確批准。",
    )
}

const USAGE: &str = "usage: boreas update-check [--channel stable|pre]\n       boreas update-check --signed-feed HTTPS_BASE_URL --trust-dir ABSOLUTE_PATH\n       boreas update --apply --channel stable|pre --tag TAG --confirm-manifest-sha256 SHA256 [--signed-feed HTTPS_BASE_URL]\n       --apply installs only after the signed digest is confirmed and the existing signature, hash, channel, and anti-downgrade checks pass. update-check never installs.";

pub(crate) fn run(args: &[String], lang: Lang) -> (u8, String, String) {
    if let [flag, base, trust_flag, trust_dir] = args
        && flag == "--signed-feed"
        && trust_flag == "--trust-dir"
    {
        #[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
        return signed::run(base, trust_dir, lang);
        #[cfg(not(all(target_os = "linux", feature = "openssl-inner-tls")))]
        {
            let _ = (base, trust_dir);
            return (
                1,
                String::new(),
                "Signed update check requires a Linux build with openssl-inner-tls (OpenSSL 3.5+)."
                    .into(),
            );
        }
    }
    if args.len() == 1 && args[0] == "--help" {
        return (0, USAGE.into(), String::new());
    }
    let channel = match args {
        [] => Some(Channel::default()),
        [flag, value] if flag == "--channel" => Channel::parse(value),
        [flag] => flag.strip_prefix("--channel=").and_then(Channel::parse),
        _ => None,
    };
    let Some(channel) = channel else {
        return (2, String::new(), USAGE.into());
    };
    let report = inspect(channel, lang);
    let mut output = vec![format!("Boreas {} / {}", local_build(), channel.key())];
    if select_checked(&report).is_ok() {
        output.push(localized(lang, "Selectable. Confirm UPDATE <manifest sha256> in the console, or pass --confirm-manifest-sha256 to update --apply. Neither downloads before verification.", "可选择。在控制台确认 UPDATE <清单 sha256>，或给 update --apply 传入 --confirm-manifest-sha256。两者都在验证前不下载。", "可選擇。在主控台確認 UPDATE <清單 sha256>，或給 update --apply 傳入 --confirm-manifest-sha256。兩者都在驗證前不下載。").into());
    }
    output.extend(report.rows);
    output.push(blocked(lang).into());
    (u8::from(!report.checked), output.join("\n"), String::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATIC: &[u8] =
        br#"{"product":"boreas","schema":1,"stable":"v1.0.0","prerelease":"v1.1.0-pre.40"}"#;
    const LIST: &[u8] = br#"[
        {"draft":false,"prerelease":true,"tag_name":"v1.1.0-pre.9"},
        {"draft":false,"prerelease":false,"tag_name":"v1.10.0"},
        {"draft":false,"prerelease":false,"tag_name":"v1.9.0"},
        {"draft":true,"prerelease":false,"tag_name":"v9.0.0"},
        {"draft":false,"prerelease":false,"tag_name":"v8.0.0-pre.9"},
        {"draft":false,"prerelease":true,"tag_name":"v7.0.0"},
        {"draft":false,"prerelease":true,"tag_name":"v1.1.0-pre.40"},
        {"draft":false,"prerelease":false,"tag_name":"agent-v99.0.0"},
        {"draft":false,"prerelease":false,"tag_name":"v99.0.0\u001b[31m"}
    ]"#;

    #[test]
    fn semver_precedence_is_numeric_and_ignores_build_metadata() {
        for (older, newer) in [
            ("v0.1.20-pre.9", "v0.1.20-pre.40"),
            ("v0.1.20-pre.40", "v0.1.20"),
            ("v0.9.0", "v0.10.0"),
            ("v1.0.0-9", "v1.0.0-alpha"),
            ("v1.0.0-alpha", "v1.0.0-alpha.1"),
            ("v1.0.0-alpha.2", "v1.0.0-alpha.999999999999999999999999"),
        ] {
            assert_eq!(compare(newer, Some(older)), Status::Newer);
            assert_eq!(compare(older, Some(newer)), Status::Older);
        }
        assert_eq!(compare("v1.0.0+next", Some("v1.0.0")), Status::Same);
        assert_eq!(compare("v1.0.0", None), Status::Uncompared);
        for tag in [
            "1.0.0",
            "v01.0.0",
            "v1.0.0-pre.01",
            "v1.0.0+",
            "v1.0.0-pre..1",
            "v1.0.0/1",
        ] {
            assert!(Version::tag(tag).is_none(), "accepted {tag}");
        }
    }

    #[test]
    fn channels_are_exclusive_and_drafts_foreign_tags_and_mismatches_are_ignored() {
        let data = json::parse(LIST).unwrap();
        assert_eq!(Channel::default(), Channel::Stable);
        assert_eq!(
            api_tag(&data, Channel::Stable).unwrap().as_deref(),
            Some("v1.10.0")
        );
        assert_eq!(
            api_tag(&data, Channel::Pre).unwrap().as_deref(),
            Some("v1.1.0-pre.40")
        );
        let pre_only = br#"[{"draft":false,"prerelease":true,"tag_name":"v1.0.0-pre.1"}]"#;
        assert_eq!(
            api_tag(&json::parse(pre_only).unwrap(), Channel::Stable),
            Ok(None)
        );
    }

    #[test]
    fn discovery_falls_back_only_on_static_failure_and_shares_deadline() {
        let start = Instant::now();
        let mut calls = Vec::new();
        let result = discover(Channel::Stable, start, |source, deadline| {
            calls.push((source, deadline));
            Ok(STATIC.to_vec())
        });
        assert_eq!(result, Ok((Source::Static, Some("v1.0.0".into()))));
        assert_eq!(calls, [(Source::Static, start + STATIC_BUDGET)]);

        calls.clear();
        let result = discover(Channel::Pre, start, |source, deadline| {
            calls.push((source, deadline));
            match source {
                Source::Static => Ok(b"broken".to_vec()),
                Source::Api => Ok(LIST.to_vec()),
            }
        });
        assert_eq!(result, Ok((Source::Api, Some("v1.1.0-pre.40".into()))));
        assert_eq!(
            calls,
            [
                (Source::Static, start + STATIC_BUDGET),
                (Source::Api, start + TOTAL)
            ]
        );
        let result = discover(Channel::Stable, Instant::now(), |source, _| match source {
            Source::Static => Err(Issue::Http(404)),
            Source::Api => Err(Issue::Http(429)),
        });
        assert_eq!(result, Err((Issue::Http(404), Some(Issue::Http(429)))));
    }

    #[test]
    fn discovery_rejects_duplicate_keys_invalid_schema_and_excessive_input() {
        assert_eq!(
            json::parse(br#"{"draft":false,"d\u0072aft":true}"#),
            Err(Issue::Invalid)
        );
        assert_eq!(json::parse(br#"["\uD800"]"#), Err(Issue::Invalid));
        assert_eq!(json::parse(b"[] []"), Err(Issue::Invalid));
        assert_eq!(
            json::parse(format!("{}0{}", "[".repeat(50), "]".repeat(50)).as_bytes()),
            Err(Issue::Invalid)
        );
        assert_eq!(
            json::parse(&vec![b' '; json::MAX_BYTES + 1]),
            Err(Issue::TooLarge)
        );
        let wrong = br#"{"product":"zephyr","schema":1,"stable":null,"prerelease":null}"#;
        assert_eq!(
            static_tag(&json::parse(wrong).unwrap(), Channel::Stable),
            Err(Issue::Invalid)
        );
        let wrong = br#"{"product":"boreas","schema":1,"stable":"v1.0.0-pre.1","prerelease":null}"#;
        assert_eq!(
            static_tag(&json::parse(wrong).unwrap(), Channel::Stable),
            Err(Issue::Invalid)
        );
        let empty = br#"{"product":"boreas","schema":1,"stable":null,"prerelease":null}"#;
        assert_eq!(
            static_tag(&json::parse(empty).unwrap(), Channel::Stable),
            Ok(None)
        );
    }

    #[test]
    fn signed_mode_is_explicit_and_cannot_select_a_channel_or_install() {
        let signed = [
            "--signed-feed",
            "https://candidate.example.test",
            "--trust-dir",
            "/pins",
        ];
        for args in [
            signed[..2].to_vec(),
            [&signed[..], &["--channel=pre"]].concat(),
            [&signed[..], &["--install"]].concat(),
        ] {
            let args: Vec<_> = args.into_iter().map(String::from).collect();
            assert_eq!(run(&args, Lang::En).0, 2);
        }
        assert!(run(&["--help".into()], Lang::En)
            .1
            .contains("--signed-feed"));
        #[cfg(not(all(target_os = "linux", feature = "openssl-inner-tls")))]
        {
            let (exit, out, error) = run(&signed.map(String::from), Lang::En);
            assert_eq!(exit, 1);
            assert!(out.is_empty());
            assert!(error.contains("OpenSSL"));
        }
    }

    fn report(channel: Channel, tag: &str, status: Status) -> CheckReport {
        CheckReport {
            checked: true,
            release: Some(CheckedRelease {
                channel,
                tag: tag.into(),
                status,
            }),
            rows: vec![tag.into()],
        }
    }

    #[test]
    fn selection_requires_the_checked_upgrade_and_exact_digest() {
        let stable = report(Channel::Stable, "v1.2.0", Status::Newer);
        let digest = "ab".repeat(32);
        let selected = confirm_selection(&stable, &format!("UPDATE {digest}")).unwrap();
        assert_eq!(
            selected,
            UpdateSelection {
                channel: Channel::Stable,
                tag: "v1.2.0".into(),
                digest: digest.clone()
            }
        );
        let pre = report(Channel::Pre, "v1.3.0-pre.2", Status::Newer);
        assert_eq!(
            confirm_selection(&pre, &format!("UPDATE {digest}"))
                .unwrap()
                .channel,
            Channel::Pre
        );
        assert_eq!(
            select_checked(&report(Channel::Stable, "v1.2.0-pre.1", Status::Newer)),
            Err(ChoiceError::NotAnUpgrade)
        );
        for bad in [
            "",
            "UPDATE",
            "update ",
            &format!("UPDATE {}", "AB".repeat(32)),
            &format!("UPDATE {}", "a".repeat(63)),
        ] {
            assert_eq!(
                confirm_selection(&stable, bad),
                Err(ChoiceError::NotConfirmed),
                "{bad}"
            );
        }
        for status in [Status::Same, Status::Older, Status::Uncompared] {
            assert_eq!(
                select_checked(&report(Channel::Stable, "v1.2.0", status)),
                Err(ChoiceError::NotAnUpgrade)
            );
        }
        assert_eq!(
            select_checked(&CheckReport {
                checked: false,
                release: None,
                rows: Vec::new()
            }),
            Err(ChoiceError::NothingSelectable)
        );
    }

    #[test]
    fn cli_rejects_invalid_channels_without_network() {
        for args in [
            vec!["--channel".into()],
            vec!["--channel=nightly".into()],
            vec!["--channel".into(), "pre".into(), "--install".into()],
        ] {
            let (exit, out, error) = run(&args, Lang::En);
            assert_eq!(exit, 2);
            assert!(out.is_empty());
            assert!(error.contains("stable|pre"));
        }
    }
}
