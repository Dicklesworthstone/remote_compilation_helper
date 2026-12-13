//! Prepare a complete bounded request before connecting to the edge. Oversized
//! or non-Unicode environment values may still permit a names-only observation.
use super::{InvocationKind, MAX_REQUEST_BYTES, json_string};
use std::ffi::OsString;

pub(super) struct RequestFrame {
    pub(super) text: String,
    pub(super) live: bool,
}

/// Bounded safe consult correlation identity (optional, opt-in via `RABS_CONSULT_ID`).
pub(super) fn is_valid_consult_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'"' && byte != b'\\')
}

#[cfg(test)]
pub(super) fn prepare<I>(
    kind: InvocationKind,
    args: &[String],
    cwd: &str,
    environment: impl Fn() -> I,
) -> Option<RequestFrame>
where
    I: Iterator<Item = (OsString, OsString)>,
{
    prepare_with_consult_id(kind, args, cwd, environment, None)
}

pub(super) fn prepare_with_consult_id<I>(
    kind: InvocationKind,
    args: &[String],
    cwd: &str,
    environment: impl Fn() -> I,
    consult_id: Option<&str>,
) -> Option<RequestFrame>
where
    I: Iterator<Item = (OsString, OsString)>,
{
    let consult_id = consult_id.filter(|id| is_valid_consult_id(id));
    for live in [true, false] {
        // Native actions need complete inputs and environment. A names-only
        // rustc observation cannot represent an archive request.
        if !live && kind != InvocationKind::Rustc {
            break;
        }
        if let Some(text) = encode(kind, args, cwd, &environment, live, consult_id) {
            return Some(RequestFrame { text, live });
        }
    }
    None
}

fn push(frame: &mut String, value: &str) -> Option<()> {
    (value.len() <= MAX_REQUEST_BYTES - frame.len()).then_some(())?;
    frame.push_str(value);
    Some(())
}

fn quoted(frame: &mut String, value: &str) -> Option<()> {
    // Check the unescaped length first. A large value must not allocate a
    // temporary escaped copy just to discover that neither will fit.
    let remaining = (MAX_REQUEST_BYTES - frame.len()).checked_sub(2)?;
    (value.len() <= remaining).then_some(())?;
    let extra: usize = value
        .bytes()
        .map(|byte| match byte {
            b'"' | b'\\' | b'\n' | b'\r' | b'\t' => 1,
            0x00..=0x1f => 5,
            _ => 0,
        })
        .sum();
    (extra <= remaining - value.len()).then_some(())?;
    if extra == 0 {
        frame.push('"');
        frame.push_str(value);
        frame.push('"');
        Some(())
    } else {
        push(frame, &json_string(value))
    }
}

fn encode<I>(
    kind: InvocationKind,
    args: &[String],
    cwd: &str,
    environment: &impl Fn() -> I,
    live: bool,
    consult_id: Option<&str>,
) -> Option<String>
where
    I: Iterator<Item = (OsString, OsString)>,
{
    let mut frame = String::from(match (kind, live) {
        (InvocationKind::Rustc, true) => "{\"kind\":\"rustc-request\",\"argv\":[",
        (InvocationKind::NativeArchive, true) => {
            "{\"kind\":\"native-request\",\"native_protocol\":1,\"tool\":\"ar\",\"argv\":["
        }
        (InvocationKind::NativeC, true) => {
            "{\"kind\":\"native-request\",\"native_protocol\":1,\"tool\":\"cc\",\"argv\":["
        }
        (InvocationKind::NativeCxx, true) => {
            "{\"kind\":\"native-request\",\"native_protocol\":1,\"tool\":\"cxx\",\"argv\":["
        }
        (InvocationKind::NativeLink, true) => {
            "{\"kind\":\"native-request\",\"native_protocol\":1,\"tool\":\"link\",\"argv\":["
        }
        (_, false) => "{\"kind\":\"consult\",\"argv\":[",
    });
    for (index, arg) in args.iter().enumerate() {
        if index != 0 {
            push(&mut frame, ",")?;
        }
        quoted(&mut frame, arg)?;
    }
    push(&mut frame, "],\"cwd\":")?;
    quoted(&mut frame, cwd)?;
    let env_field = if live {
        ",\"env\":["
    } else {
        ",\"env_names\":["
    };
    push(&mut frame, env_field)?;
    let mut first = true;
    for (name, value) in environment() {
        let name = if live {
            name.to_str()?
        } else {
            let Some(name) = name
                .to_str()
                .filter(|name| name.starts_with("CARGO") || name.starts_with("RUSTC"))
            else {
                continue;
            };
            name
        };
        if !first {
            push(&mut frame, ",")?;
        }
        first = false;
        if live {
            push(&mut frame, "[")?;
            quoted(&mut frame, name)?;
            push(&mut frame, ",")?;
            quoted(&mut frame, value.to_str()?)?;
            push(&mut frame, "]")?;
        } else {
            quoted(&mut frame, name)?;
        }
    }
    let trailer = match (kind, live) {
        (InvocationKind::Rustc, true) => {
            "],\"wait_for_inflight\":true,\"remote_protocol\":1,\"metadata_protocol\":1"
        }
        (
            InvocationKind::NativeArchive
            | InvocationKind::NativeC
            | InvocationKind::NativeCxx
            | InvocationKind::NativeLink,
            true,
        ) => "],\"wait_for_inflight\":true",
        (_, false) => "]",
    };
    push(&mut frame, trailer)?;
    if let Some(id) = consult_id {
        push(&mut frame, ",\"consult_id\":")?;
        quoted(&mut frame, id)?;
    }
    push(&mut frame, "}")?;
    Some(frame)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reply_json;

    #[test]
    fn full_frame_includes_exact_values_and_shadow_omits_them() {
        let args = ["rustc".to_owned(), "--cfg=π\n\"\\".to_owned()];
        let env = || [("CARGO_FOO".into(), "secret\nvalue".into())].into_iter();
        let live = prepare(InvocationKind::Rustc, &args, "/work", env).unwrap();
        assert!(live.live);
        let reply = reply_json::parse(&live.text).unwrap();
        let argv = reply.get("argv").unwrap().as_array().unwrap();
        assert_eq!(argv[1].as_str(), Some(args[1].as_str()));
        let vars = reply.get("env").unwrap().as_array().unwrap();
        let pair = vars[0].as_array().unwrap();
        assert_eq!(pair[1].as_str(), Some("secret\nvalue"));

        let huge = || [("CARGO_FOO".into(), "x".repeat(MAX_REQUEST_BYTES).into())].into_iter();
        let shadow = prepare(InvocationKind::Rustc, &args, "/work", huge).unwrap();
        assert!(!shadow.live);
        let reply = reply_json::parse(&shadow.text).unwrap();
        assert!(reply.get("env").is_none());
        let names = reply.get("env_names").unwrap().as_array().unwrap();
        assert_eq!(names[0].as_str(), Some("CARGO_FOO"));
    }

    #[test]
    fn a_non_unicode_value_permits_only_a_names_only_observation() {
        use std::os::unix::ffi::OsStringExt;

        let env = || {
            [
                ("RUSTC_DATA".into(), OsString::from_vec(vec![0xff])),
                (OsString::from_vec(vec![0xff]), "other".into()),
            ]
            .into_iter()
        };
        let shadow = prepare(InvocationKind::Rustc, &[], "/", env).unwrap();
        assert!(!shadow.live);
        let reply = reply_json::parse(&shadow.text).unwrap();
        let names = reply.get("env_names").unwrap().as_array().unwrap();
        assert_eq!(names.len(), 1);
        assert_eq!(names[0].as_str(), Some("RUSTC_DATA"));
    }

    #[test]
    fn exact_limit_uses_wire_bytes_for_both_request_kinds() {
        let empty = || std::iter::empty::<(OsString, OsString)>();
        let huge = || [("RUSTC_TEST".into(), "x".repeat(MAX_REQUEST_BYTES).into())].into_iter();
        let live_overhead = prepare(InvocationKind::Rustc, &[String::new()], "/", empty)
            .unwrap()
            .text
            .len();
        let args = ["a".repeat(MAX_REQUEST_BYTES - live_overhead)];
        let live = prepare(InvocationKind::Rustc, &args, "/", empty).unwrap();
        assert!(live.live);
        assert_eq!(live.text.len(), MAX_REQUEST_BYTES);

        let shadow_overhead = prepare(InvocationKind::Rustc, &[String::new()], "/", huge)
            .unwrap()
            .text
            .len();
        let mut args = ["a".repeat(MAX_REQUEST_BYTES - shadow_overhead - 6)];
        args[0].push('\0'); // Encoded as six ASCII bytes.
        let shadow = prepare(InvocationKind::Rustc, &args, "/", huge).unwrap();
        assert!(!shadow.live);
        assert_eq!(shadow.text.len(), MAX_REQUEST_BYTES);
        args[0].push('x');
        assert!(prepare(InvocationKind::Rustc, &args, "/", huge).is_none());
        let name = "CARGO".repeat(MAX_REQUEST_BYTES / 5 + 1);
        let huge_names = || [(name.clone().into(), "".into())].into_iter();
        assert!(prepare(InvocationKind::Rustc, &[], "/", huge_names).is_none());
    }

    #[test]
    fn native_archive_frame_preserves_arguments_and_complete_environment() {
        let args = [
            "/__rabs/toolchain/bin/llvm-ar",
            "rcsD",
            "lib example.a",
            "one.o",
            "two.o",
        ]
        .map(str::to_owned);
        let env = || [("OUT_DIR".into(), "/__rabs/out/cargo/build/out".into())].into_iter();
        let request = prepare(
            InvocationKind::NativeArchive,
            &args,
            "/__rabs/workspace",
            env,
        )
        .unwrap();
        assert!(request.live);
        let frame = reply_json::parse(&request.text).unwrap();
        assert_eq!(
            frame.get("kind").and_then(reply_json::Value::as_str),
            Some("native-request")
        );
        assert_eq!(
            frame.get("tool").and_then(reply_json::Value::as_str),
            Some("ar")
        );
        assert!(matches!(frame.get("native_protocol"),
            Some(reply_json::Value::Number(version)) if version == "1"));
        assert_eq!(
            frame
                .get("wait_for_inflight")
                .and_then(reply_json::Value::as_bool),
            Some(true)
        );
        let encoded = frame.get("argv").unwrap().as_array().unwrap();
        assert_eq!(
            encoded
                .iter()
                .map(|arg| arg.as_str().unwrap())
                .collect::<Vec<_>>(),
            args
        );
        let pair = frame.get("env").unwrap().as_array().unwrap()[0]
            .as_array()
            .unwrap();
        assert_eq!(pair[1].as_str(), Some("/__rabs/out/cargo/build/out"));
        assert!(frame.get("remote_protocol").is_none());
        assert!(frame.get("metadata_protocol").is_none());
    }

    #[test]
    fn unrepresentable_native_environment_stays_local_without_shadow_downgrade() {
        use std::os::unix::ffi::OsStringExt;

        let huge = || [("CARGO_INPUT".into(), "x".repeat(MAX_REQUEST_BYTES).into())].into_iter();
        assert!(prepare(InvocationKind::NativeArchive, &[], "/", huge).is_none());
        let raw = || [("CARGO_INPUT".into(), OsString::from_vec(vec![0xff]))].into_iter();
        assert!(prepare(InvocationKind::NativeArchive, &[], "/", raw).is_none());
        let empty = || std::iter::empty::<(OsString, OsString)>();
        let overhead = prepare(InvocationKind::NativeArchive, &[String::new()], "/", empty)
            .unwrap()
            .text
            .len();
        let mut args = ["a".repeat(MAX_REQUEST_BYTES - overhead)];
        assert_eq!(
            prepare(InvocationKind::NativeArchive, &args, "/", empty)
                .unwrap()
                .text
                .len(),
            MAX_REQUEST_BYTES
        );
        args[0].push('x');
        assert!(prepare(InvocationKind::NativeArchive, &args, "/", empty).is_none());
    }

    #[test]
    fn native_link_frame_encodes_tool_link_and_arguments() {
        let args = [
            "/usr/bin/ld.lld",
            "-o",
            "target/app",
            "main.o",
            "-T",
            "layout.ld",
        ]
        .map(str::to_owned);
        let env = || [("PATH".into(), "/usr/bin:/bin".into())].into_iter();
        let request = prepare(InvocationKind::NativeLink, &args, "/work", env).unwrap();
        assert!(request.live);
        let frame = reply_json::parse(&request.text).unwrap();
        assert_eq!(
            frame.get("kind").and_then(reply_json::Value::as_str),
            Some("native-request")
        );
        assert_eq!(
            frame.get("tool").and_then(reply_json::Value::as_str),
            Some("link")
        );
        assert_eq!(
            frame
                .get("wait_for_inflight")
                .and_then(reply_json::Value::as_bool),
            Some(true)
        );
    }

    #[test]
    fn consult_id_encodes_in_live_and_shadow_frames_and_rejects_invalid_ids() {
        let args = [
            "/tc/rustc".to_owned(),
            "--crate-name".to_owned(),
            "fx".to_owned(),
        ];
        let env = || [("CARGO_PKG_NAME".into(), "demo".into())].into_iter();
        let live =
            prepare_with_consult_id(InvocationKind::Rustc, &args, "/work", env, Some("soak-001"))
                .unwrap();
        assert!(live.live);
        let parsed = reply_json::parse(&live.text).unwrap();
        assert_eq!(
            parsed.get("consult_id").and_then(reply_json::Value::as_str),
            Some("soak-001")
        );

        // Force names-only shadow fallback via oversized env value.
        let huge = "x".repeat(MAX_REQUEST_BYTES);
        let huge_env = || [("OTHER_BIG".into(), OsString::from(huge.clone()))].into_iter();
        let shadow = prepare_with_consult_id(
            InvocationKind::Rustc,
            &args,
            "/work",
            huge_env,
            Some("shadow-42"),
        )
        .unwrap();
        assert!(!shadow.live);
        let parsed = reply_json::parse(&shadow.text).unwrap();
        assert_eq!(
            parsed.get("kind").and_then(reply_json::Value::as_str),
            Some("consult")
        );
        assert_eq!(
            parsed.get("consult_id").and_then(reply_json::Value::as_str),
            Some("shadow-42")
        );

        // Invalid IDs (empty, spaces, quotes, backslashes, >128 bytes) are omitted cleanly.
        for bad in [
            "",
            "has space",
            "bad\"quote",
            "bad\\slash",
            &"a".repeat(129),
        ] {
            assert!(!is_valid_consult_id(bad), "must reject {bad:?}");
            let frame =
                prepare_with_consult_id(InvocationKind::Rustc, &args, "/work", env, Some(bad))
                    .unwrap();
            let parsed = reply_json::parse(&frame.text).unwrap();
            assert!(parsed.get("consult_id").is_none(), "omitted for {bad:?}");
        }
    }
}
