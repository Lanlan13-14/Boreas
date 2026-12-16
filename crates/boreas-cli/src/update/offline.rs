//! Operator-only bridge to the independently installed systemd helper.
//! This module takes no input from advisory discovery and performs no I/O
//! against the candidate paths itself, particularly not with administrator UID.

use crate::i18n::Lang;

const USAGE: &str = "usage: boreas update verify MANIFEST ARTIFACT ED25519_SIG MLDSA65_SIG\n       boreas update apply --confirm-manifest-sha256 SHA256 MANIFEST ARTIFACT ED25519_SIG MLDSA65_SIG\n       boreas update apply --confirm-manifest-sha256 SHA256 --signed-feed HTTPS_BASE_URL\n       Linux/systemd; local inputs must be absolute. Online apply requires OpenSSL 3.5+ and uses the installed release root.";

type Outcome = (u8, String, String);
const CONFIRM: &str = "--confirm-manifest-sha256";

fn approved_sha256(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn online_args(args: &[String]) -> Option<(&str, &str)> {
    match args {
        [mode, flag, hash, feed_flag, base]
            if mode == "apply"
                && flag == CONFIRM
                && approved_sha256(hash)
                && feed_flag == "--signed-feed" =>
        {
            Some((hash, base))
        }
        _ => None,
    }
}

/// `update --apply` names the channel and tag the operator selected.
///
/// The optional feed is the same HTTPS base the existing online handoff
/// accepts. Omitting it keeps the installed release root. This parser never
/// treats a bare check as approval and never accepts a second channel.
fn explicit_apply<'a>(args: &'a [String]) -> Option<ExplicitApply<'a>> {
    let rest = match args {
        [mode, flag, rest @ ..] if mode == "apply" && flag == "--apply" => rest,
        _ => return None,
    };
    let mut channel = None;
    let mut tag = None;
    let mut hash = None;
    let mut feed = None;
    let mut index = 0;
    while index < rest.len() {
        let value = match rest.get(index + 1) {
            Some(value) if !value.starts_with('-') => value.as_str(),
            _ => return None,
        };
        match rest[index].as_str() {
            "--channel" if channel.is_none() => channel = super::Channel::parse(value),
            "--tag" if tag.is_none() && super::Version::tag(value).is_some() => tag = Some(value),
            "--confirm-manifest-sha256" if hash.is_none() && approved_sha256(value) => {
                hash = Some(value)
            }
            "--signed-feed" if feed.is_none() => feed = Some(value),
            _ => return None,
        }
        if rest[index] == "--channel" && channel.is_none() {
            return None;
        }
        index += 2;
    }
    let channel = channel?;
    let tag = tag?;
    let parsed = super::Version::tag(tag)?;
    if !channel.matches(&parsed) {
        return None;
    }
    Some(ExplicitApply {
        channel,
        tag,
        hash,
        feed,
    })
}

struct ExplicitApply<'a> {
    channel: super::Channel,
    tag: &'a str,
    hash: Option<&'a str>,
    feed: Option<&'a str>,
}

fn absolute_inputs(args: &[String]) -> bool {
    args.len() == 4 && args.iter().all(|s| s.starts_with('/'))
}

fn valid_args(args: &[String]) -> bool {
    let Some((mode, rest)) = args.split_first() else {
        return false;
    };
    match (mode.as_str(), rest) {
        ("verify", files) => absolute_inputs(files),
        ("apply", [flag, hash, files @ ..]) => {
            flag == CONFIRM && approved_sha256(hash) && absolute_inputs(files)
        }
        _ => false,
    }
}

pub(super) fn run(args: &[String], lang: Lang) -> Outcome {
    if args.len() == 1 && args[0] == "--help" {
        return (0, USAGE.into(), String::new());
    }
    if let Some((hash, base)) = online_args(args) {
        #[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
        return super::signed::apply_online(base, hash, lang);
        #[cfg(not(all(target_os = "linux", feature = "openssl-inner-tls")))]
        {
            let _ = (hash, base, lang);
            return failed(
                "Online apply requires a Linux build with openssl-inner-tls (OpenSSL 3.5+).",
            );
        }
    }
    if let Some(choice) = explicit_apply(args) {
        return apply_explicit(choice, lang);
    }
    if !valid_args(args) {
        return (2, String::new(), USAGE.into());
    }
    run_installed(args)
}

/// Hand an explicitly confirmed selection to the existing verified apply path.
///
/// Missing confirmation, a channel/tag mismatch, or a build that cannot run
/// the signed handoff stops here. Nothing in this function downloads or
/// executes a candidate itself.
fn apply_explicit(choice: ExplicitApply<'_>, lang: Lang) -> Outcome {
    let Some(hash) = choice.hash else {
        return (
            2,
            String::new(),
            format!(
                "{}\n{}",
                super::ChoiceError::NotConfirmed.message(lang),
                "Refused before download: --apply requires --confirm-manifest-sha256 of the signed manifest. Update-check output is not approval."
            ),
        );
    };
    let local = super::build_tag();
    let Some(candidate) = super::Version::tag(choice.tag) else {
        return failed(super::ChoiceError::NotAnUpgrade.message(lang));
    };
    if !choice.channel.matches(&candidate) {
        return (
            2,
            String::new(),
            super::ChoiceError::NotTheCheckedRelease
                .message(lang)
                .into(),
        );
    }
    match local.and_then(super::Version::tag) {
        Some(installed) if candidate.precedence(&installed).is_gt() => {}
        Some(_) => {
            return (
                1,
                String::new(),
                format!(
                    "{}\nInstalled build {} is not strictly older than {} on channel {}.",
                    super::ChoiceError::NotAnUpgrade.message(lang),
                    local.unwrap_or("unknown"),
                    choice.tag,
                    choice.channel.key()
                ),
            );
        }
        None => {
            return (
                1,
                String::new(),
                format!(
                    "Refused: this binary has no packaged release tag ({}); a dev build cannot prove {} is an upgrade. No download was started.",
                    super::local_build(),
                    choice.tag
                ),
            );
        }
    }
    #[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
    {
        let base = choice.feed.unwrap_or(RELEASE_FEED);
        return super::signed::apply_selected(base, hash, choice.channel, choice.tag, lang);
    }
    #[cfg(not(all(target_os = "linux", feature = "openssl-inner-tls")))]
    {
        let _ = (hash, choice.feed);
        failed(
            "Refused before download: signed --apply requires a Linux build with openssl-inner-tls (OpenSSL 3.5+). The installed helper was not started.",
        )
    }
}

/// Installed release root used when the operator does not name another feed.
#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
const RELEASE_FEED: &str =
    "https://raw.githubusercontent.com/Lanlan13-14/Boreas/refs/heads/release";

pub(super) fn failed(message: impl Into<String>) -> Outcome {
    (1, String::new(), message.into())
}

#[cfg(not(target_os = "linux"))]
fn run_installed(_args: &[String]) -> Outcome {
    failed("Offline updates require the verified Linux/systemd deployment.")
}

#[cfg(target_os = "linux")]
fn run_installed(args: &[String]) -> Outcome {
    match installed_helper() {
        Ok(helper) => invoke(helper, args),
        Err(message) => failed(message),
    }
}

#[cfg(target_os = "linux")]
pub(super) fn installed_helper() -> Result<&'static std::path::Path, &'static str> {
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    // SAFETY: these calls only query process credentials.
    if unsafe { libc::geteuid() != 0 || libc::getuid() != 0 } {
        return Err(
            "Updates require administrator credentials. Use the independently installed trusted update tools (see boreas update --help). No elevation was attempted.",
        );
    }
    let helper = Path::new("/usr/local/libexec/boreas/stage-verified-release");
    for path in helper.ancestors() {
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return Err("The independently installed verified-release helper is missing.");
        };
        let correct_type = if path == helper {
            meta.is_file() && meta.mode() & 0o111 != 0
        } else {
            meta.is_dir()
        };
        if !correct_type || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err("The verified-release helper or its ancestry is not trusted.");
        }
    }
    Ok(helper)
}

#[cfg(target_os = "linux")]
pub(super) fn invoke(helper: &std::path::Path, args: &[String]) -> Outcome {
    use std::process::{Command, Stdio};

    match Command::new(helper)
        .args(args)
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .status()
    {
        Ok(status) => (u8::from(!status.success()), String::new(), String::new()),
        Err(err) => failed(format!("Cannot start the verified-release helper: {err}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_apply_requires_full_approval_and_four_local_files() {
        let files =
            ["/spool/manifest", "/spool/boreas", "/spool/ed", "/spool/pq"].map(String::from);
        let mut verify = vec![String::from("verify")];
        verify.extend(files.iter().cloned());
        assert!(valid_args(&verify));
        let mut args = vec![
            String::from("apply"),
            String::from("--confirm-manifest-sha256"),
            "a".repeat(64),
        ];
        args.extend(files.iter().cloned());
        assert!(valid_args(&args));
        args[3] = "https://example.invalid/release.json".into();
        assert_eq!(run(&args, Lang::En).0, 2);
        args[3] = files[0].clone();
        args[2] = "A".repeat(64);
        assert_eq!(run(&args, Lang::En).0, 2);
        let mut unapproved = vec![String::from("apply")];
        unapproved.extend(files);
        assert_eq!(run(&unapproved, Lang::En).0, 2);
        assert_eq!(run(&["--channel=pre".into()], Lang::En).0, 2);
    }

    #[test]
    fn explicit_apply_refuses_a_missing_or_mismatched_choice_before_download() {
        let hash = "a".repeat(64);
        let mut args = ["apply", "--apply", "--channel", "stable", "--tag", "v1.2.0"]
            .map(String::from)
            .to_vec();
        let (_code, out, err) = run(&args, Lang::En);
        assert!(out.is_empty());
        assert!(err.contains("Refused before download"));
        assert!(err.contains("--confirm-manifest-sha256"));

        args.extend(["--confirm-manifest-sha256".into(), hash.clone()]);
        let (code, out, err) = run(&args, Lang::En);
        assert_eq!(code, 1);
        assert!(out.is_empty());
        assert!(
            err.contains("dev build") || err.contains("not strictly older"),
            "{err}"
        );
        assert!(!err.contains("Cannot start"));

        args[3] = "pre".into();
        let (code, out, err) = run(&args, Lang::En);
        assert_eq!(code, 2, "stable tag on the pre channel is not a choice");
        assert!(out.is_empty());
        assert!(!err.is_empty());

        args[3] = "stable".into();
        args[5] = "v1.2.0-pre.1".into();
        assert_eq!(
            run(&args, Lang::En).0,
            2,
            "pre tag cannot be selected as stable"
        );

        args[5] = "v1.2.0".into();
        args.extend([
            "--signed-feed".into(),
            "https://updates.example.test/release".into(),
        ]);
        let (code, err) = {
            let (code, out, err) = run(&args, Lang::En);
            assert!(out.is_empty());
            (code, err)
        };
        assert_eq!(code, 1);
        assert!(
            err.contains("dev build") || err.contains("not strictly older"),
            "{err}"
        );

        args.push("--trust-dir".into());
        assert_eq!(
            run(&args, Lang::En).0,
            2,
            "operator trust override is not part of --apply"
        );
        for phrase in ["update", "UPDATE", "--install"] {
            assert!(explicit_apply(&[phrase.into()]).is_none());
        }
    }

    #[test]
    fn online_apply_requires_explicit_feed_and_full_approval_without_overrides() {
        let base = "https://example.test/release";
        let mut args = ["apply", CONFIRM, &"a".repeat(64), "--signed-feed", base]
            .map(String::from)
            .to_vec();
        assert_eq!(online_args(&args), Some((args[2].as_str(), base)));
        assert!(!valid_args(&args));
        #[cfg(not(all(target_os = "linux", feature = "openssl-inner-tls")))]
        assert_eq!(run(&args, Lang::En).0, 1);
        assert_eq!(run(&args[..2], Lang::En).0, 2);
        args.extend(["--trust-dir".into(), "/operator-root".into()]);
        assert_eq!(run(&args, Lang::En).0, 2);
        args.truncate(5);
        args[2].pop();
        assert_eq!(run(&args, Lang::En).0, 2);
    }
}
