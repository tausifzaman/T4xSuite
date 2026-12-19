//! Fixed, in-memory interoperability vectors for Rust and the Linux JVM suite.
//! No socket, caller-supplied traffic, or persistent native state.

use std::error::Error;

type FixtureResult = Result<Vec<u8>, Box<dyn Error>>;

pub(super) fn h2(chunk: usize) -> FixtureResult {
    use t4x_h2_core::{
        h2_headers_to_http1, http1_to_h2_headers, Config, Connection, H2Event, Http1Head, Role,
    };

    let config = Config {
        strict_validation: false,
        initial_window_size: 1_048_576,
        ..Config::default()
    };
    let mut client = Connection::new(Role::Client, config)?;
    let mut server = Connection::new(Role::Server, config)?;
    let head = Http1Head {
        method: Some("GET".into()),
        scheme: Some("https".into()),
        target: Some("/fixture".into()),
        headers: vec![
            ("Host".into(), "example.invalid".into()),
            ("x-label".into(), "café".into()),
        ],
        ..Default::default()
    };
    client.send_headers(1, &http1_to_h2_headers(&head)?, true)?;
    for bytes in client.take_outbound_bytes().chunks(chunk) {
        server.recv_bytes(bytes)?;
    }
    let Some(H2Event::RequestHeaders {
        stream_id: 1,
        headers,
    }) = server.poll_event()
    else {
        return Err("missing request headers".into());
    };
    let decoded = h2_headers_to_http1(&headers)?;
    if decoded != head || server.poll_event() != Some(H2Event::RequestEnd { stream_id: 1 }) {
        return Err("HTTP/2 request round trip failed".into());
    }
    let response = Http1Head {
        status: Some(204),
        ..Default::default()
    };
    server.send_headers(1, &http1_to_h2_headers(&response)?, true)?;
    for bytes in server.take_outbound_bytes().chunks(chunk) {
        client.recv_bytes(bytes)?;
    }
    let Some(H2Event::ResponseHeaders {
        stream_id: 1,
        headers,
    }) = client.poll_event()
    else {
        return Err("missing response headers".into());
    };
    if client.poll_event() != Some(H2Event::ResponseEnd { stream_id: 1 }) {
        return Err("missing response end".into());
    }
    let status = h2_headers_to_http1(&headers)?
        .status
        .ok_or("missing status")?;
    Ok(format!("{} {status}", decoded.target.ok_or("missing target")?).into_bytes())
}

pub(super) fn websocket(chunk: usize) -> FixtureResult {
    use t4x_ws_core::{
        encode_close_frame, encode_fragmented_message, Direction, Opcode, WsConfig, WsEngine,
        WsEvent,
    };
    let mut wire = Vec::new();
    encode_fragmented_message(
        Opcode::Text,
        false,
        "café".as_bytes(),
        2,
        || None,
        &mut wire,
    )?;
    encode_close_frame(Some(1000), "done", None, &mut wire)?;
    let mut engine = WsEngine::new(Direction::ServerToClient, WsConfig::default());
    let mut output = Vec::new();
    for bytes in wire.chunks(chunk) {
        if engine.feed(bytes)? != bytes.len() {
            return Err("short WebSocket feed".into());
        }
        while let Some(event) = engine.next_event()? {
            match event {
                WsEvent::Message(message) => output.extend_from_slice(message.payload),
                WsEvent::Frame(frame) => {
                    if let Some(close) = frame.close_info() {
                        let close = close?;
                        output.extend_from_slice(
                            &close.code.ok_or("missing close code")?.to_be_bytes(),
                        );
                        output.extend_from_slice(close.reason.as_bytes());
                    }
                }
            }
        }
    }
    let stats = engine.stats();
    if !stats.close_received
        || stats.frames_decoded != 4
        || stats.messages_decoded != 1
        || stats.wire_bytes != wire.len() as u64
    {
        return Err("incorrect WebSocket counters".into());
    }
    Ok(output)
}

pub(super) fn sse(chunk: usize) -> FixtureResult {
    use t4x_sse_core::{items_to_wire_bytes, SseConfig, SseParser};
    let mut parser = SseParser::with_config(SseConfig {
        emit_unterminated_on_eof: true,
        ..SseConfig::default()
    });
    let mut output = Vec::new();
    for bytes in "data: café\r\n\r\ndata: tail".as_bytes().chunks(chunk) {
        output.extend(items_to_wire_bytes(&parser.push_chunk(bytes)?));
    }
    if parser.stats().events_emitted != 1 {
        return Err("unexpected SSE count before EOF".into());
    }
    output.extend(items_to_wire_bytes(&parser.flush_eof()?));
    let stats = parser.stats();
    if stats.events_emitted != 2 || !stats.had_unterminated_tail {
        return Err("missing SSE tail".into());
    }
    Ok(output)
}

pub(super) fn grpc(chunk: usize) -> FixtureResult {
    use t4x_grpc_core::{
        detect_grpc_mode, encode_grpc_web_text, try_encode_grpc_frame, GrpcFrame, GrpcFrameDecoder,
        ProtoMessage, ProtoValue, DEFAULT_MAX_MESSAGE_BYTES,
    };
    let mode = detect_grpc_mode("application/grpc-web-text+proto").ok_or("missing gRPC mode")?;
    let mut decoder = GrpcFrameDecoder::from_mode(mode, DEFAULT_MAX_MESSAGE_BYTES);
    // Field 1 is a legacy group containing the varint 42. The unpadded final
    // Base64 quantum requires finish() before the frame can be drained.
    let wire = try_encode_grpc_frame(false, &[0x0b, 0x10, 42, 0x0c, 0x18, 1])?;
    let text = encode_grpc_web_text(&wire);
    for bytes in text
        .strip_suffix(b"=")
        .ok_or("missing fixture padding")?
        .chunks(chunk)
    {
        decoder.feed(bytes);
    }
    if decoder.next_frame()?.is_some() {
        return Err("unexpected frame before EOF".into());
    }
    decoder.finish()?;
    let Some(GrpcFrame::Message {
        compressed: false,
        payload,
    }) = decoder.next_frame()?
    else {
        return Err("missing gRPC frame".into());
    };
    if decoder.next_frame()?.is_some() || decoder.stats().messages_decoded != 1 {
        return Err("bad gRPC frame count".into());
    }
    let mut message = ProtoMessage::decode(&payload)?;
    let Some(ProtoValue::Group(group)) = message.first_field(1) else {
        return Err("missing group".into());
    };
    if group.first_field(2) != Some(&ProtoValue::Varint(42)) || message.remove_field(3) != 1 {
        return Err("unexpected protobuf fields".into());
    }
    message.set_varint(3, 150);
    message.set_string(4, "ok".into());
    message.set_bytes(5, vec![0xff]);
    let encoded = message.try_to_bytes()?;
    if ProtoMessage::decode(&encoded)? != message {
        return Err("protobuf round trip failed".into());
    }
    Ok(encoded)
}

#[cfg(target_os = "linux")]
#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_tests_CodecFixtures_nativeRun(
    env: jni::JNIEnv,
    _this: jni::objects::JObject,
    vector: jni::sys::jint,
    chunk: jni::sys::jint,
) -> jni::sys::jbyteArray {
    crate::jni_guard(std::ptr::null_mut(), || {
        if !(1..=4096).contains(&chunk) {
            return std::ptr::null_mut();
        }
        let chunk = chunk as usize;
        let result = match vector {
            0 => h2(chunk),
            1 => websocket(chunk),
            2 => sse(chunk),
            3 => grpc(chunk),
            // Exercise the release cdylib's real JNI boundary without a panic hook.
            4 => std::panic::resume_unwind(Box::new("fixture unwind")),
            _ => return std::ptr::null_mut(),
        };
        result
            .ok()
            .and_then(|bytes| env.byte_array_from_slice(&bytes).ok())
            .map_or(std::ptr::null_mut(), |array| array.into_raw())
    })
}
