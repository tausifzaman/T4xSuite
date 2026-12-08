use super::*;

#[test]
fn crt_shapes_scope_and_keys() {
    for key in KEYS {
        let json = format!("{{\"{key}\":\"*.A.example.com.\\nb.example.com\\nforeign.test\"}}");
        assert_eq!(
            parse_domains(json.as_bytes(), "example.com", 10),
            Some((vec!["a.example.com".into(), "b.example.com".into()], false))
        );
    }
    for input in [
        "[\"a.example.com\"]",
        "{\"sub\":\"a.example.com\"}\n{}",
        "*.A.example.com.\n",
    ] {
        assert_eq!(
            parse_domains(input.as_bytes(), "example.com", 10),
            Some((vec!["a.example.com".into()], false))
        );
    }
}

#[test]
fn crt_unknown_arrays_preserve_key_filtering() {
    for input in [
        r#"{"ignored":["sub.example.com"]}"#,
        r#"{"ignored":[["sub.example.com"]]}"#,
        r#"{"domains":{"ignored":["sub.example.com"]}}"#,
    ] {
        assert_eq!(
            parse_domains(input.as_bytes(), "example.com", 1),
            Some((vec![], false))
        );
    }
    for key in KEYS {
        let input = format!(r#"{{"ignored":["bad.example.com"],"{key}":[["sub.example.com"]]}}"#);
        assert_eq!(
            parse_domains(input.as_bytes(), "example.com", 10),
            Some((vec!["sub.example.com".into()], false))
        );
    }
}

#[test]
fn crt_split_utf8_at_byte_cap() {
    for (prefix, suffix) in [
        (br#"[{"sub":"a.example.com"},""#.as_slice(), "é\"]"),
        (
            b"{\"sub\":\"a.example.com\"}\n{\"ignored\":\"".as_slice(),
            "é\"}",
        ),
    ] {
        let mut input = prefix.to_vec();
        input.resize(MAX_JSON - 1, b' ');
        input.extend_from_slice(suffix.as_bytes());
        assert_eq!(
            parse_domains(&input, "example.com", 10),
            Some((vec!["a.example.com".into()], true))
        );
    }
}

#[test]
fn crt_strict_failures_and_early_cap() {
    for bad in ["[{", "[]garbage", "[1,]", "{\"sub\":\"bad\\q\"}"] {
        assert_eq!(parse_domains(bad.as_bytes(), "example.com", 10), None);
    }
    assert_eq!(
        parse_domains(b"[]", "example.com", 10),
        Some((vec![], false))
    );
    assert_eq!(
        parse_domains(b"[\"a.example.com\",broken", "example.com", 1),
        Some((vec!["a.example.com".into()], true))
    );
    assert_eq!(
        parse_domains(
            b"[{\"sub\":\"a.example.com\\nb.example.com\\n",
            "example.com",
            1
        ),
        Some((vec!["a.example.com".into()], true))
    );
    assert_eq!(parse_domains(&[0xff], "example.com", 10), None);
    assert_eq!(
        parse_domains(b"[{\"sub\":\"a.example.com", "example.com", 1),
        None
    );
    assert_eq!(parse_domains(b"[]", "example.com", 0), None);
}

#[test]
fn crt_byte_cap_and_depth() {
    let mut input = b"a.example.com\n".to_vec();
    input.resize(MAX_JSON + 1, b' ');
    assert_eq!(
        parse_domains(&input, "example.com", 10),
        Some((vec!["a.example.com".into()], true))
    );
    let deep = format!("{}0{}", "[".repeat(26), "]".repeat(26));
    assert_eq!(parse_domains(deep.as_bytes(), "example.com", 10), None);
}

#[test]
fn regex_bytes_and_literals() {
    assert_eq!(
        replace(&[0x80, 0xff], "[\\x80-\\xFF]", "é", false, true, 2),
        Some(vec![0xe9, 0xe9])
    );
    assert_eq!(
        replace(b"aa", "a", "$1/$0", false, false, 10),
        Some(b"$1/$0$1/$0".to_vec())
    );
    assert_eq!(
        replace(b"AbA", "a", "x", true, false, 3),
        Some(b"xbx".to_vec())
    );
    assert_eq!(replace(b"", "", "x", false, false, 1), Some(b"x".to_vec()));
}

#[test]
fn regex_fallback_and_budget() {
    assert_eq!(replace(b"aaa", "a*", "X", false, true, 10), None);
    for (pattern, replacement) in [
        ("(a)", "$1"),
        ("a(?=b)", "x"),
        ("(a)\\1", "x"),
        ("a", "\\$"),
    ] {
        assert_eq!(replace(b"aa", pattern, replacement, false, true, 10), None);
    }
    assert_eq!(replace(b"aa", "a", "xxx", false, false, 5), None);
    assert_eq!(
        replace(b"aa", "a", "xxx", false, false, 6),
        Some(b"xxxxxx".to_vec())
    );
}

#[test]
fn spool_missing_invalid_and_truncated() -> std::io::Result<()> {
    let path = std::env::temp_dir().join(format!("t4x-core-{}.bin", std::process::id()));
    std::fs::write(&path, b"HELLO--hello--other")?;
    let name = path.to_string_lossy();
    assert_eq!(
        search(&name, "hello", &[0, 7, 14, -1, i64::MAX], &[5, 5, 5, 2, 4]),
        vec![0, 1]
    );
    assert_eq!(search(&name, "", &[0, 7], &[5, 5]), vec![0, 1]);
    std::fs::write(&path, b"HE")?;
    assert!(search(&name, "he", &[0, 7], &[5, 5]).is_empty());
    std::fs::remove_file(&path)?;
    assert!(search(&name, "", &[0], &[0]).is_empty());
    Ok(())
}
