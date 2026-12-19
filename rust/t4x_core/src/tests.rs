use super::*;

#[test]
fn unwind_returns_the_jni_failure_value_and_releases_locals() {
    let value = Rc::new(());
    let status = jni_guard(-1, || {
        let _temporary = value.clone();
        std::panic::resume_unwind(Box::new("test unwind"))
    });
    assert_eq!(status, -1);
    assert_eq!(Rc::strong_count(&value), 1);
    assert_eq!(jni_guard(-1, || 47), 47);
}

#[test]
fn all_jni_exports_guard_the_entire_call() -> Result<(), String> {
    for source in [
        include_str!("lib.rs"),
        include_str!("vpn_engine.rs"),
        include_str!("codec_fixtures.rs"),
        include_str!("protocols.rs"),
        include_str!("reactor_bridge.rs"),
    ] {
        for export in source.split("extern \"system\" fn Java_").skip(1) {
            let (signature, body) = export.split_once('{').ok_or("missing body")?;
            let first = body.trim_start().trim_start_matches("crate::");
            assert!(
                first.starts_with("jni_guard("),
                "unguarded JNI export {signature}"
            );
        }
    }
    Ok(())
}

#[test]
fn protocol_fixtures_survive_arbitrary_chunk_boundaries() -> Result<(), Box<dyn std::error::Error>>
{
    for chunk in [1, 2, 3, 5, 7, 16, 4096] {
        assert_eq!(codec_fixtures::h2(chunk)?, b"/fixture 204");
        assert_eq!(
            codec_fixtures::websocket(chunk)?,
            b"caf\xc3\xa9\x03\xe8done"
        );
        assert_eq!(
            codec_fixtures::sse(chunk)?,
            "data: café\n\ndata: tail\n\n".as_bytes()
        );
        assert_eq!(
            codec_fixtures::grpc(chunk)?,
            [11, 16, 42, 12, 24, 150, 1, 34, 2, 111, 107, 42, 1, 255]
        );
    }
    Ok(())
}

#[test]
fn sse_recovers_at_a_new_event_boundary() -> Result<(), t4x_sse_core::SseError> {
    use t4x_sse_core::{items_to_wire_bytes, SseError, SseParser};
    let mut parser = SseParser::with_limits(64, 12);
    assert_eq!(
        parser.push_chunk(b"data: too long\n\n"),
        Err(SseError::EventTooLarge)
    );
    parser.skip_oversized_event();
    let items = parser.push_chunk(b"data: ok\n\n")?;
    assert_eq!(items_to_wire_bytes(&items), b"data: ok\n\n");
    assert_eq!(parser.stats().events_emitted, 1);
    Ok(())
}

#[test]
fn websocket_rfc_example_and_post_close_validation() -> Result<(), t4x_ws_core::WsError> {
    use t4x_ws_core::{
        compute_accept_key, verify_accept_key, Direction, WsConfig, WsEngine, WsError,
    };
    let key = "dGhlIHNhbXBsZSBub25jZQ==";
    let accept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
    assert_eq!(compute_accept_key(key), accept);
    assert!(verify_accept_key(key, accept));
    let mut engine = WsEngine::new(Direction::ServerToClient, WsConfig::default());
    let bytes = b"\x88\x00\x81\x01x";
    assert_eq!(engine.feed(bytes)?, bytes.len());
    assert!(engine.next_event()?.is_some());
    assert!(engine.is_closed());
    assert_eq!(engine.next_event(), Err(WsError::ProtocolViolation));
    Ok(())
}

#[test]
fn grpc_status_and_malformed_groups() {
    use t4x_grpc_core::{
        decode_grpc_message, encode_grpc_message, extract_grpc_status, ProtoMessage,
    };
    let text = "50% café";
    let encoded = encode_grpc_message(text);
    assert_eq!(decode_grpc_message(&encoded), text);
    let headers = [
        ("grpc-message".into(), encoded),
        ("grpc-status".into(), "3".into()),
    ];
    assert_eq!(
        extract_grpc_status(&headers),
        Some((3, "INVALID_ARGUMENT", Some(text.into())))
    );
    for invalid in [&[0x0b][..], &[0x0c], &[0x0b, 0x14]] {
        assert!(ProtoMessage::decode(invalid).is_err());
    }
}

#[test]
fn local_core_crates_link() {
    use t4x_grpc_core::GrpcFrameDecoder;
    use t4x_h2_core::Config as H2Config;
    use t4x_net_core::Config as NetConfig;
    use t4x_sse_core::SseParser;
    use t4x_ws_core::WsConfig;

    // Keep the constructors reachable even in the LTO release test binary.
    std::hint::black_box((
        NetConfig::default(),
        H2Config::default(),
        WsConfig::default(),
        SseParser::default(),
        GrpcFrameDecoder::default(),
    ));
}

#[test]
fn ipv6_stateless_fast_reject_headers_checksums_and_bounds() -> Result<(), String> {
    fn checksum_ok(bytes: &[u8]) -> bool {
        let mut sum = 0u32;
        for pair in bytes.chunks(2) {
            sum += (u32::from(pair[0]) << 8) + u32::from(*pair.get(1).unwrap_or(&0));
        }
        while sum > 65535 {
            sum = (sum & 65535) + (sum >> 16);
        }
        sum == 65535
    }
    for (proto, payload_len) in [(6, 20usize), (17, 8), (17, 9), (17, 1460)] {
        let mut packet = vec![0; 40 + payload_len];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
        packet[6] = proto;
        packet[7] = 37;
        packet[8..24]
            .copy_from_slice(&[0xfd, 0, 0x74, 0x34, 0, 0x78, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        packet[24..40].copy_from_slice(&[
            0x26, 6, 0x47, 0, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
        ]);
        packet[40..44].copy_from_slice(&[0xcf, 8, 1, 0xbb]);
        if proto == 6 {
            packet[44..48].fill(255); // sequence wraparound
            packet[52] = 0x50;
            packet[53] = 2;
        } else {
            packet[44..46].copy_from_slice(&(payload_len as u16).to_be_bytes());
        }
        let reply = vpn_engine::reject_ipv6(&packet).ok_or("missing IPv6 refusal")?;
        assert_eq!(
            reply.len(),
            if proto == 6 {
                60
            } else {
                48 + packet.len().min(1232)
            }
        );
        assert_eq!(&reply[..4], &[0x60, 0, 0, 0]);
        assert_eq!(
            u16::from_be_bytes([reply[4], reply[5]]) as usize,
            reply.len() - 40
        );
        assert_eq!(reply[7], 64);
        assert_eq!(&reply[8..24], &packet[24..40]);
        assert_eq!(&reply[24..40], &packet[8..24]);
        let mut pseudo = reply[8..40].to_vec();
        pseudo.extend_from_slice(&((reply.len() - 40) as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, reply[6]]);
        pseudo.extend_from_slice(&reply[40..]);
        assert!(checksum_ok(&pseudo));
        if proto == 6 {
            assert_eq!(reply[6], 6);
            assert_eq!(&reply[40..44], &[1, 0xbb, 0xcf, 8]);
            assert_eq!(&reply[44..52], &[0; 8]);
            assert_eq!(&reply[52..56], &[0x50, 0x14, 0, 0]);
        } else {
            assert_eq!(reply[6], 58);
            assert_eq!(&reply[40..42], &[1, 4]);
            assert_eq!(&reply[44..48], &[0; 4]);
            assert_eq!(&reply[48..], &packet[..packet.len().min(1232)]);
        }
        for n in 0..40 + if proto == 6 { 20 } else { 8 } {
            assert!(vpn_engine::reject_ipv6(&packet[..n]).is_none());
        }
        for next in [0, 43, 44, 58, 60] {
            let mut bad = packet.clone();
            bad[6] = next;
            assert!(vpn_engine::reject_ipv6(&bad).is_none());
        }
        let mut bad = packet.clone();
        bad[4..6].copy_from_slice(&65535u16.to_be_bytes());
        assert!(vpn_engine::reject_ipv6(&bad).is_none());
        if proto == 6 {
            for flags in [0x10, 0x12, 0x04] {
                let mut bad = packet.clone();
                bad[53] = flags;
                assert!(vpn_engine::reject_ipv6(&bad).is_none());
            }
            for offset in [0x40, 0x60] {
                let mut bad = packet.clone();
                bad[52] = offset;
                assert!(vpn_engine::reject_ipv6(&bad).is_none());
            }
        } else {
            for length in [0u16, 7, 65535] {
                let mut bad = packet.clone();
                bad[44..46].copy_from_slice(&length.to_be_bytes());
                assert!(vpn_engine::reject_ipv6(&bad).is_none());
            }
        }
    }
    Ok(())
}

#[test]
fn bounded_brotli_and_zstd_decoding() {
    let expected = br#"{"ok":true}"#;
    let brotli = [
        0x0b, 0x05, 0x80, 0x7b, 0x22, 0x6f, 0x6b, 0x22, 0x3a, 0x74, 0x72, 0x75, 0x65, 0x7d, 0x03,
    ];
    let zstd = [
        0x28, 0xb5, 0x2f, 0xfd, 0x04, 0x58, 0x59, 0x00, 0x00, 0x7b, 0x22, 0x6f, 0x6b, 0x22, 0x3a,
        0x74, 0x72, 0x75, 0x65, 0x7d, 0x6a, 0xbe, 0x13, 0xc7,
    ];
    assert_eq!(
        decompress(&brotli, 64, true).as_deref(),
        Some(expected.as_slice())
    );
    assert_eq!(
        decompress(&zstd, 64, false).as_deref(),
        Some(expected.as_slice())
    );
    assert!(decompress(&brotli, 4, true).is_none());
    assert!(decompress(&zstd, 4, false).is_none());
    assert!(decompress(&brotli[..8], 64, true).is_none());
    assert!(decompress(&zstd[..8], 64, false).is_none());
    assert!(decompress(&[], 64, true).is_none());
    assert!(decompress(&brotli, 0, true).is_none());
    let html = b"<html><p>safe</p></html>";
    let brotli_html = [
        0x1b, 0x17, 0x00, 0x00, 0x04, 0x3c, 0x64, 0xb9, 0xd8, 0x53, 0x17, 0xc8, 0x36, 0x39, 0x08,
        0x21, 0xf8, 0x24, 0x95, 0xaa, 0x55, 0x12, 0x06, 0x8d, 0xbb, 0xb9, 0x18, 0xa5,
    ];
    let zstd_html = [
        0x28, 0xb5, 0x2f, 0xfd, 0x04, 0x58, 0xc1, 0x00, 0x00, 0x3c, 0x68, 0x74, 0x6d, 0x6c, 0x3e,
        0x3c, 0x70, 0x3e, 0x73, 0x61, 0x66, 0x65, 0x3c, 0x2f, 0x70, 0x3e, 0x3c, 0x2f, 0x68, 0x74,
        0x6d, 0x6c, 0x3e, 0x0d, 0x66, 0xce, 0x8d,
    ];
    assert_eq!(
        decompress(&brotli_html, 64, true).as_deref(),
        Some(html.as_slice())
    );
    assert_eq!(
        decompress(&zstd_html, 64, false).as_deref(),
        Some(html.as_slice())
    );
    let brotli_bomb = [
        0x5b, 0x00, 0x00, 0x08, 0x40, 0x02, 0x2f, 0x1e, 0x0b, 0x44, 0xf7, 0xfe, 0x00,
    ];
    let zstd_bomb = [
        0x28, 0xb5, 0x2f, 0xfd, 0xa4, 0x01, 0x00, 0x08, 0x00, 0x54, 0x00, 0x00, 0x10, 0x78, 0x78,
        0x01, 0x00, 0xfb, 0xff, 0x39, 0xc0, 0x02, 0x02, 0x00, 0x10, 0x78, 0x02, 0x00, 0x10, 0x78,
        0x02, 0x00, 0x10, 0x78, 0x09, 0x00, 0x00, 0x78, 0x27, 0x06, 0x39, 0xab,
    ];
    assert!(decompress(&brotli_bomb, 512 * 1024, true).is_none());
    assert!(decompress(&zstd_bomb, 512 * 1024, false).is_none());
    assert_eq!(
        decompress(&brotli_bomb, 512 * 1024 + 1, true).map(|v| v.len()),
        Some(512 * 1024 + 1)
    );
    assert_eq!(
        decompress(&zstd_bomb, 512 * 1024 + 1, false).map(|v| v.len()),
        Some(512 * 1024 + 1)
    );
    // Checksums, every truncated prefix, invalid inputs and trailing garbage fail closed.
    for (input, is_brotli) in [(&brotli[..], true), (&zstd[..], false)] {
        for end in 0..input.len() {
            assert!(decompress(&input[..end], 64, is_brotli).is_none());
        }
        for limit in [0, -1] {
            assert!(decompress(input, limit, is_brotli).is_none());
        }
        assert_eq!(
            decompress(input, expected.len() as i32, is_brotli).as_deref(),
            Some(expected.as_slice())
        );
        let mut trailing = input.to_vec();
        trailing.push(0xff);
        assert!(decompress(&trailing, 64, is_brotli).is_none());
        assert!(decompress(&vec![0; MAX_SPAN + 1], 64, is_brotli).is_none());
    }
    let mut bad_checksum = zstd;
    bad_checksum[23] ^= 1;
    assert!(decompress(&bad_checksum, 64, false).is_none());
    let mut huge_window = zstd;
    huge_window[5] = 0xff;
    assert!(decompress(&huge_window, i32::MAX, false).is_none());
    let concatenated = [zstd.as_slice(), zstd.as_slice()].concat();
    assert_eq!(
        decompress(&concatenated, 64, false),
        Some([expected.as_slice(), expected.as_slice()].concat())
    );
    assert!(decompress(&concatenated, expected.len() as i32, false).is_none());
}

#[test]
fn bounded_prefix_decoders_stop_before_truncated_or_trailing_tails() {
    let brotli = [
        0x5b, 0x00, 0x00, 0x08, 0x40, 0x02, 0x2f, 0x1e, 0x0b, 0x44, 0xf7, 0xfe, 0x00,
    ];
    let zstd = [
        0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x58, 0x02, 0x00, 0x10, 0x78, 0x02, 0x00, 0x10, 0x78, 0x02,
        0x00, 0x10, 0x78, 0x0b, 0x00, 0x00, 0x78,
    ];
    let brotli_incremental = [
        0x8b, 0x07, 0x80, 0x1d, 0x66, 0xaf, 0xf8, 0x46, 0x8f, 0xd8, 0x26, 0x6f, 0xb8, 0x06, 0x4f,
        0x98, 0xe1, 0x2f, 0x78, 0x03,
    ];
    assert_eq!(
        decompress_brotli_prefix(&brotli_incremental[..19], 4),
        Some(vec![29, 102, 175, 248])
    );
    // A small complete frame must finish before the larger budget reaches its malformed tail.
    let small_zstd = [0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x58, 0x0b, 0x00, 0x00, b'x'];
    assert_eq!(decompress_prefix(&small_zstd, 256, false), Some(vec![b'x']));
    for tail in [&[0x28, 0xb5][..], &[0x28, 0xb5, 0x2f, 0xfd, 0x00][..]] {
        let mut truncated_tail = small_zstd.to_vec();
        truncated_tail.extend_from_slice(tail);
        assert_eq!(
            decompress_prefix(&truncated_tail, 256, false),
            Some(vec![b'x'])
        );
    }
    for (input, is_brotli) in [(&brotli[..], true), (&zstd[..], false)] {
        let prefix = decompress_prefix(input, 256 * 1024, is_brotli).unwrap_or_default();
        assert_eq!(prefix.len(), 256 * 1024);
        assert!(prefix.iter().all(|byte| *byte == b'x'));
        let truncated = &input[..input.len() - 1];
        let partial = decompress_prefix(truncated, 256 * 1024, is_brotli);
        assert!(partial
            .as_ref()
            .is_none_or(|bytes| bytes.len() <= 256 * 1024));
        assert!(decompress_prefix(&[1, 2, 3], 256 * 1024, is_brotli).is_none());
    }
}

#[test]
fn decoder_hard_caps_and_workspace() {
    // Reference libbrotli vectors expanding to exactly 2 MiB, 2 MiB+1 and 16 MiB+1.
    let exact = [
        0x9f, 0xff, 0xff, 0x1f, 0x00, 0x24, 0xf0, 0xe2, 0xb1, 0x40, 0x72, 0xef, 0x3f, 0x00,
    ];
    let over = [
        0x9f, 0x00, 0x00, 0x20, 0x00, 0x24, 0xf0, 0xe2, 0xb1, 0x40, 0x74, 0xef, 0x3f, 0x00,
    ];
    let workspace_bomb = [
        0xcf, 0xff, 0xff, 0x7f, 0x00, 0x24, 0xf0, 0xe2, 0xb1, 0x40, 0x72, 0xef, 0xff, 0x01, 0x00,
        0x10, 0x78, 0x03,
    ];
    assert_eq!(
        decompress(&exact, i32::MAX, true).map(|v| v.len()),
        Some(MAX_SPAN)
    );
    assert!(decompress(&over, i32::MAX, true).is_none());
    assert!(decompress(&workspace_bomb, i32::MAX, true).is_none());
    // Unknown-size streaming Zstd RLE frames exercise the read cap, not header preflight.
    for size in [MAX_SPAN, MAX_SPAN + 1] {
        let mut frame = vec![0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x58];
        let mut remaining = size;
        while remaining > 0 {
            let count = remaining.min(128 * 1024);
            remaining -= count;
            let block = ((count as u32) << 3) | 2 | u32::from(remaining == 0);
            frame.extend_from_slice(&block.to_le_bytes()[..3]);
            frame.push(b'x');
        }
        assert_eq!(
            decompress(&frame, i32::MAX, false).map(|v| v.len()),
            (size <= MAX_SPAN).then_some(size)
        );
    }
}

#[test]
fn malformed_decoder_inputs_fail_without_panicking() {
    let mut seed = 0x1234_5678u32;
    for len in 1..256 {
        let bytes: Vec<u8> = (0..len)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                seed as u8
            })
            .collect();
        for brotli in [true, false] {
            let result = decompress(&bytes, 8192, brotli);
            assert!(result.is_none_or(|v| v.len() <= 8192));
        }
    }
}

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
