//! JNI session bridge for the four Sans-I/O protocol crates.
//!
//! Sessions live in a process-wide registry keyed by an opaque `jlong`. Every
//! entry is removed by its explicit `destroy` export. A JNI call never keeps a
//! `DirectByteBuffer` address across the boundary: inputs are copied once and
//! decoded events are packed into one owned `byte[]` per feed. All exports are
//! wrapped by the crate's `jni_guard`, so a panic in a codec cannot cross JNI.

use crate::jni_guard;
use jni::objects::{JByteArray, JObject, JString};
use jni::sys::{jboolean, jbyteArray, jint, jlong, jlongArray, jstring};
use jni::JNIEnv;
use std::collections::BTreeMap;
use std::ptr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use t4x_grpc_core::{
    detect_grpc_mode, extract_grpc_status, GrpcError, GrpcFrame, GrpcFrameDecoder, GrpcMode, ProtoField,
    ProtoMessage, ProtoValue, DEFAULT_MAX_MESSAGE_BYTES,
};
use t4x_h2_core::{Config as H2Config, Connection, H2Event, Header, Http1Head, Indexing, Role};
use t4x_sse_core::{items_to_wire_bytes, SseConfig, SseItem, SseParser};
use t4x_ws_core::{
    compute_accept_key, encode_client_frame, encode_close_frame, encode_fragmented_message,
    encode_server_frame, verify_accept_key, Direction, Opcode, WsConfig, WsEngine, WsError, WsEvent,
};

// ---------------------------------------------------------------------------
// Session registry
// ---------------------------------------------------------------------------

enum Session {
    H2(Box<Connection>),
    Ws(Box<WsEngine>),
    Sse(Box<SseParser>),
    Grpc(Box<GrpcFrameDecoder>),
}

type Slot = Arc<Mutex<Session>>;
/// Fail closed instead of growing without bound if a host leaks a handle. The
/// JVM proxy caps concurrent clients far below this, so honest traffic never
/// reaches the limit.
const SESSION_LIMIT: usize = 4096;
static NEXT_HANDLE: AtomicI64 = AtomicI64::new(1);
static SESSIONS: OnceLock<Mutex<BTreeMap<i64, Slot>>> = OnceLock::new();

fn registry() -> &'static Mutex<BTreeMap<i64, Slot>> {
    SESSIONS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn registry_lock() -> MutexGuard<'static, BTreeMap<i64, Slot>> {
    match registry().lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn register(session: Session) -> i64 {
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    if handle <= 0 {
        return 0;
    }
    let mut sessions = registry_lock();
    if sessions.len() >= SESSION_LIMIT {
        return 0;
    }
    sessions.insert(handle, Arc::new(Mutex::new(session)));
    handle
}

fn slot(handle: i64) -> Option<Slot> {
    registry_lock().get(&handle).cloned()
}

fn destroy(handle: i64) {
    if handle > 0 {
        registry_lock().remove(&handle);
    }
}

fn session_lock(slot: &Slot) -> MutexGuard<'_, Session> {
    match slot.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn with_session<T>(handle: i64, fallback: T, call: impl FnOnce(&mut Session) -> T) -> T {
    let Some(slot) = slot(handle) else {
        return fallback;
    };
    let mut guard = session_lock(&slot);
    jni_guard(fallback, || call(&mut guard))
}

// ---------------------------------------------------------------------------
// Packed event encoding (big-endian, length-prefixed)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Pack(Vec<u8>);

impl Pack {
    fn byte(&mut self, value: u8) {
        self.0.push(value);
    }

    fn u32(&mut self, value: u32) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    fn u64(&mut self, value: u64) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    fn bytes(&mut self, value: &[u8]) {
        self.u32(u32::try_from(value.len()).unwrap_or(u32::MAX));
        self.0.extend_from_slice(value);
    }

    fn string(&mut self, value: &str) {
        self.bytes(value.as_bytes());
    }

    fn opt_string(&mut self, value: Option<&str>) {
        match value {
            Some(text) => {
                self.byte(1);
                self.string(text);
            }
            None => self.byte(0),
        }
    }
}

struct Unpack<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> Unpack<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }

    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let end = self.offset.checked_add(count)?;
        let slice = self.data.get(self.offset..end)?;
        self.offset = end;
        Some(slice)
    }

    fn byte(&mut self) -> Option<u8> {
        Some(*self.take(1)?.first()?)
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }

    fn bytes(&mut self) -> Option<Vec<u8>> {
        let count = usize::try_from(self.u32()?).ok()?;
        Some(self.take(count)?.to_vec())
    }

    fn string(&mut self) -> Option<String> {
        String::from_utf8(self.bytes()?).ok()
    }

    fn opt_string(&mut self) -> Option<Option<String>> {
        match self.byte()? {
            0 => Some(None),
            1 => Some(Some(self.string()?)),
            _ => None,
        }
    }
}

fn pack_error(pack: &mut Pack, kind: u8, code: u32, message: &str) {
    pack.byte(kind);
    pack.u32(code);
    pack.string(message);
}

fn pack_headers_blob(pack: &mut Pack, headers: &[Header]) {
    let mut inner = Pack::default();
    pack_headers(&mut inner, headers);
    pack.bytes(&inner.0);
}

fn pack_headers(pack: &mut Pack, headers: &[Header]) {
    pack.u32(u32::try_from(headers.len()).unwrap_or(u32::MAX));
    for header in headers {
        pack.bytes(&header.name);
        pack.bytes(&header.value);
        pack.byte(match header.indexing {
            Indexing::Incremental => 0,
            Indexing::Without => 1,
            Indexing::Never => 2,
        });
    }
}

fn unpack_headers(data: &[u8]) -> Option<Vec<Header>> {
    let mut input = Unpack::new(data);
    let count = usize::try_from(input.u32()?).ok()?;
    if count > 65_536 {
        return None;
    }
    let mut headers = Vec::new();
    headers.try_reserve(count).ok()?;
    for _ in 0..count {
        let name = input.bytes()?;
        let value = input.bytes()?;
        let indexing = match input.byte()? {
            0 => Indexing::Incremental,
            1 => Indexing::Without,
            2 => Indexing::Never,
            _ => return None,
        };
        headers.push(Header {
            name,
            value,
            indexing,
        });
    }
    (input.offset == input.data.len()).then_some(headers)
}

fn pack_http1_head(head: &Http1Head) -> Vec<u8> {
    let mut pack = Pack::default();
    pack.opt_string(head.method.as_deref());
    pack.opt_string(head.target.as_deref());
    pack.opt_string(head.scheme.as_deref());
    pack.opt_string(head.protocol.as_deref());
    match head.status {
        Some(status) => {
            pack.byte(1);
            pack.u32(u32::from(status));
        }
        None => pack.byte(0),
    }
    pack.u32(u32::try_from(head.headers.len()).unwrap_or(u32::MAX));
    for (name, value) in &head.headers {
        pack.string(name);
        pack.string(value);
    }
    let mut never: Vec<&String> = head.never_index.iter().collect();
    never.sort();
    pack.u32(u32::try_from(never.len()).unwrap_or(u32::MAX));
    for name in never {
        pack.string(name);
    }
    pack.0
}

fn unpack_http1_head(data: &[u8]) -> Option<Http1Head> {
    let mut input = Unpack::new(data);
    let mut head = Http1Head {
        method: input.opt_string()?,
        target: input.opt_string()?,
        scheme: input.opt_string()?,
        protocol: input.opt_string()?,
        status: match input.byte()? {
            0 => None,
            1 => Some(u16::try_from(input.u32()?).ok()?),
            _ => return None,
        },
        ..Http1Head::default()
    };
    let count = usize::try_from(input.u32()?).ok()?;
    if count > 65_536 {
        return None;
    }
    head.headers.try_reserve(count).ok()?;
    for _ in 0..count {
        head.headers.push((input.string()?, input.string()?));
    }
    let never = usize::try_from(input.u32()?).ok()?;
    if never > 65_536 {
        return None;
    }
    for _ in 0..never {
        head.never_index.insert(input.string()?);
    }
    (input.offset == input.data.len()).then_some(head)
}

// ---------------------------------------------------------------------------
// JNI helpers
// ---------------------------------------------------------------------------

fn jbyte_array(env: &mut JNIEnv, bytes: &[u8]) -> jbyteArray {
    match env.byte_array_from_slice(bytes) {
        Ok(array) => array.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

fn jstring_or_null(env: &mut JNIEnv, value: &str) -> jstring {
    match env.new_string(value) {
        Ok(text) => text.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

fn read_string(env: &mut JNIEnv, value: &JString) -> Option<String> {
    env.get_string(value).ok().map(Into::into)
}

fn read_bytes(env: &mut JNIEnv, value: &JByteArray) -> Option<Vec<u8>> {
    env.convert_byte_array(value).ok()
}

fn jlong_array(env: &mut JNIEnv, values: &[i64]) -> jlongArray {
    match env.new_long_array(values.len() as i32) {
        Ok(array) => {
            if env.set_long_array_region(&array, 0, values).is_err() {
                return ptr::null_mut();
            }
            array.into_raw()
        }
        Err(_) => ptr::null_mut(),
    }
}

// ---------------------------------------------------------------------------
// HTTP/2
// ---------------------------------------------------------------------------

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeH2Create(
    _env: JNIEnv,
    _this: JObject,
    client: jboolean,
) -> jlong {
    jni_guard(0, || {
        let role = if client != 0 {
            Role::Client
        } else {
            Role::Server
        };
        let config = H2Config {
            strict_validation: false,
            initial_window_size: 1_048_576,
            ..H2Config::default()
        };
        match Connection::new(role, config) {
            Ok(connection) => register(Session::H2(Box::new(connection))),
            Err(_) => 0,
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeH2Feed(
    mut env: JNIEnv,
    _this: JObject,
    handle: jlong,
    input: JByteArray,
) -> jbyteArray {
    jni_guard(ptr::null_mut(), || {
        let Some(bytes) = read_bytes(&mut env, &input) else {
            return ptr::null_mut();
        };
        let packed = with_session(handle, None, |session| {
            let Session::H2(connection) = session else {
                return None;
            };
            let mut pack = Pack::default();
            if let Err(error) = connection.recv_bytes(&bytes) {
                pack_error(&mut pack, 12, error.code(), &error.to_string());
                return Some(pack.0);
            }
            while let Some(event) = connection.poll_event() {
                pack_h2_event(&mut pack, event);
            }
            Some(pack.0)
        });
        match packed {
            Some(bytes) => jbyte_array(&mut env, &bytes),
            None => ptr::null_mut(),
        }
    })
}

fn pack_h2_event(pack: &mut Pack, event: H2Event) {
    match event {
        H2Event::RequestHeaders { stream_id, headers } => {
            pack.byte(1);
            pack.u32(stream_id);
            pack_headers_blob(pack, &headers);
        }
        H2Event::RequestData {
            stream_id,
            payload,
            flow_len,
        } => {
            pack.byte(2);
            pack.u32(stream_id);
            pack.u32(flow_len);
            pack.bytes(&payload);
        }
        H2Event::RequestEnd { stream_id } => {
            pack.byte(3);
            pack.u32(stream_id);
        }
        H2Event::ResponseHeaders { stream_id, headers } => {
            pack.byte(4);
            pack.u32(stream_id);
            pack_headers_blob(pack, &headers);
        }
        H2Event::ResponseData {
            stream_id,
            payload,
            flow_len,
        } => {
            pack.byte(5);
            pack.u32(stream_id);
            pack.u32(flow_len);
            pack.bytes(&payload);
        }
        H2Event::ResponseEnd { stream_id } => {
            pack.byte(6);
            pack.u32(stream_id);
        }
        H2Event::Trailers { stream_id, headers } => {
            pack.byte(7);
            pack.u32(stream_id);
            pack_headers_blob(pack, &headers);
        }
        H2Event::StreamReset {
            stream_id,
            error_code,
        } => {
            pack.byte(8);
            pack.u32(stream_id);
            pack.u32(error_code);
        }
        H2Event::PushPromise {
            stream_id,
            promised_id,
            headers,
        } => {
            pack.byte(9);
            pack.u32(stream_id);
            pack.u32(promised_id);
            pack_headers_blob(pack, &headers);
        }
        H2Event::Goaway {
            last_stream_id,
            error_code,
        } => {
            pack.byte(10);
            pack.u32(last_stream_id);
            pack.u32(error_code);
        }
        H2Event::DiscardedData { stream_id, flow_len } => {
            pack.byte(11);
            pack.u32(stream_id);
            pack.u32(flow_len);
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeH2SendHeaders(
    mut env: JNIEnv,
    _this: JObject,
    handle: jlong,
    stream_id: jint,
    headers: JByteArray,
    end: jboolean,
) -> jboolean {
    jni_guard(0, || {
        let Some(headers) = read_bytes(&mut env, &headers) else {
            return 0;
        };
        let Some(headers) = unpack_headers(&headers) else {
            return 0;
        };
        let Some(stream_id) = u32::try_from(stream_id).ok() else {
            return 0;
        };
        with_session(handle, 0, |session| {
            let Session::H2(connection) = session else {
                return 0;
            };
            u8::from(connection.send_headers(stream_id, &headers, end != 0).is_ok())
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeH2SendData(
    mut env: JNIEnv,
    _this: JObject,
    handle: jlong,
    stream_id: jint,
    payload: JByteArray,
    end: jboolean,
) -> jboolean {
    jni_guard(0, || {
        let Some(payload) = read_bytes(&mut env, &payload) else {
            return 0;
        };
        let Some(stream_id) = u32::try_from(stream_id).ok() else {
            return 0;
        };
        with_session(handle, 0, |session| {
            let Session::H2(connection) = session else {
                return 0;
            };
            u8::from(connection.send_data(stream_id, &payload, end != 0).is_ok())
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeH2SendRst(
    _env: JNIEnv,
    _this: JObject,
    handle: jlong,
    stream_id: jint,
    error_code: jint,
) -> jboolean {
    jni_guard(0, || {
        let (Ok(stream_id), Ok(error_code)) =
            (u32::try_from(stream_id), u32::try_from(error_code))
        else {
            return 0;
        };
        with_session(handle, 0, |session| {
            let Session::H2(connection) = session else {
                return 0;
            };
            u8::from(connection.send_rst_stream(stream_id, error_code).is_ok())
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeH2SendGoaway(
    _env: JNIEnv,
    _this: JObject,
    handle: jlong,
    last_stream_id: jint,
    error_code: jint,
) -> jboolean {
    jni_guard(0, || {
        let (Ok(last_stream_id), Ok(error_code)) =
            (u32::try_from(last_stream_id), u32::try_from(error_code))
        else {
            return 0;
        };
        with_session(handle, 0, |session| {
            let Session::H2(connection) = session else {
                return 0;
            };
            u8::from(connection.send_goaway(last_stream_id, error_code).is_ok())
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeH2ConsumeWindow(
    _env: JNIEnv,
    _this: JObject,
    handle: jlong,
    stream_id: jint,
    bytes: jint,
) -> jboolean {
    jni_guard(0, || {
        let (Ok(stream_id), Ok(bytes)) = (u32::try_from(stream_id), u32::try_from(bytes)) else {
            return 0;
        };
        with_session(handle, 0, |session| {
            let Session::H2(connection) = session else {
                return 0;
            };
            u8::from(connection.consume_window(stream_id, bytes).is_ok())
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeH2TakeOutbound(
    mut env: JNIEnv,
    _this: JObject,
    handle: jlong,
) -> jbyteArray {
    jni_guard(ptr::null_mut(), || {
        let pack = with_session(handle, None, |session| {
            let Session::H2(connection) = session else {
                return None;
            };
            Some(connection.take_outbound_bytes())
        });
        match pack {
            Some(bytes) => jbyte_array(&mut env, &bytes),
            None => ptr::null_mut(),
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeH2Pending(
    _env: JNIEnv,
    _this: JObject,
    handle: jlong,
) -> jint {
    jni_guard(0, || {
        with_session(handle, 0, |session| {
            let Session::H2(connection) = session else {
                return 0;
            };
            jint::try_from(connection.pending_bytes()).unwrap_or(jint::MAX)
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeH2StreamState(
    _env: JNIEnv,
    _this: JObject,
    handle: jlong,
    stream_id: jint,
) -> jint {
    jni_guard(-1, || {
        let Ok(stream_id) = u32::try_from(stream_id) else {
            return -1;
        };
        with_session(handle, -1, |session| {
            let Session::H2(connection) = session else {
                return -1;
            };
            match connection.stream_state(stream_id) {
                t4x_h2_core::StreamState::Idle => 0,
                t4x_h2_core::StreamState::ReservedLocal => 1,
                t4x_h2_core::StreamState::ReservedRemote => 2,
                t4x_h2_core::StreamState::Open => 3,
                t4x_h2_core::StreamState::HalfClosedLocal => 4,
                t4x_h2_core::StreamState::HalfClosedRemote => 5,
                t4x_h2_core::StreamState::Closed => 6,
            }
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeH2PeerConnect(
    _env: JNIEnv,
    _this: JObject,
    handle: jlong,
) -> jboolean {
    jni_guard(0, || {
        with_session(handle, 0, |session| {
            let Session::H2(connection) = session else {
                return 0;
            };
            u8::from(connection.peer_enable_connect_protocol())
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeH2Destroy(
    _env: JNIEnv,
    _this: JObject,
    handle: jlong,
) {
    jni_guard((), || destroy(handle))
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeH2HeadersToHttp1(
    mut env: JNIEnv,
    _this: JObject,
    headers: JByteArray,
) -> jbyteArray {
    jni_guard(ptr::null_mut(), || {
        let Some(bytes) = read_bytes(&mut env, &headers) else {
            return ptr::null_mut();
        };
        let Some(headers) = unpack_headers(&bytes) else {
            return ptr::null_mut();
        };
        match t4x_h2_core::h2_headers_to_http1(&headers) {
            Ok(head) => jbyte_array(&mut env, &pack_http1_head(&head)),
            Err(_) => ptr::null_mut(),
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeH2Http1ToHeaders(
    mut env: JNIEnv,
    _this: JObject,
    head: JByteArray,
    raw: jboolean,
) -> jbyteArray {
    jni_guard(ptr::null_mut(), || {
        let Some(bytes) = read_bytes(&mut env, &head) else {
            return ptr::null_mut();
        };
        let Some(head) = unpack_http1_head(&bytes) else {
            return ptr::null_mut();
        };
        let result = if raw != 0 {
            t4x_h2_core::http1_to_h2_headers_raw(&head)
        } else {
            t4x_h2_core::http1_to_h2_headers(&head)
        };
        match result {
            Ok(headers) => {
                let mut pack = Pack::default();
                pack_headers(&mut pack, &headers);
                jbyte_array(&mut env, &pack.0)
            }
            Err(_) => ptr::null_mut(),
        }
    })
}

// ---------------------------------------------------------------------------
// WebSocket
// ---------------------------------------------------------------------------

fn opcode_byte(opcode: Opcode) -> u8 {
    match opcode {
        Opcode::Continuation => 0,
        Opcode::Text => 1,
        Opcode::Binary => 2,
        Opcode::Close => 8,
        Opcode::Ping => 9,
        Opcode::Pong => 10,
    }
}

fn parse_opcode(value: jint) -> Option<Opcode> {
    Opcode::try_from(u8::try_from(value).ok()?).ok()
}

fn ws_error_code(error: WsError) -> u32 {
    match error {
        WsError::ProtocolViolation => 1,
        WsError::InvalidUtf8 => 2,
        WsError::PayloadTooLarge => 3,
        WsError::AllocationFailed => 4,
    }
}

fn drain_ws(pack: &mut Pack, engine: &mut WsEngine) -> Result<(), WsError> {
    loop {
        match engine.next_event() {
            Ok(Some(WsEvent::Frame(frame))) => {
                pack.byte(1);
                pack.byte(u8::from(frame.fin));
                pack.byte(u8::from(frame.rsv1));
                pack.byte(opcode_byte(frame.opcode));
                pack.byte(u8::from(frame.masked));
                pack.bytes(frame.payload);
            }
            Ok(Some(WsEvent::Message(message))) => {
                pack.byte(2);
                pack.byte(opcode_byte(message.opcode));
                pack.byte(u8::from(message.rsv1));
                pack.bytes(message.payload);
            }
            Ok(None) => return Ok(()),
            Err(error) => return Err(error),
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeWsCreate(
    _env: JNIEnv,
    _this: JObject,
    server_to_client: jboolean,
) -> jlong {
    jni_guard(0, || {
        let direction = if server_to_client != 0 {
            Direction::ServerToClient
        } else {
            Direction::ClientToServer
        };
        register(Session::Ws(Box::new(WsEngine::new(
            direction,
            WsConfig::default(),
        ))))
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeWsFeed(
    mut env: JNIEnv,
    _this: JObject,
    handle: jlong,
    input: JByteArray,
) -> jbyteArray {
    jni_guard(ptr::null_mut(), || {
        let Some(bytes) = read_bytes(&mut env, &input) else {
            return ptr::null_mut();
        };
        let packed = with_session(handle, None, |session| {
            let Session::Ws(engine) = session else {
                return None;
            };
            let mut pack = Pack::default();
            let mut offset = 0usize;
            let mut guard = 0usize;
            while offset < bytes.len() {
                guard = guard.saturating_add(1);
                if guard > bytes.len().saturating_add(4) {
                    pack_error(&mut pack, 3, 3, "WebSocket feed made no progress");
                    break;
                }
                match engine.feed(&bytes[offset..]) {
                    Ok(0) => {
                        let before = pack.0.len();
                        if let Err(error) = drain_ws(&mut pack, engine) {
                            pack_error(&mut pack, 3, ws_error_code(error), &error.to_string());
                            break;
                        }
                        if pack.0.len() == before {
                            pack_error(&mut pack, 3, 1, "WebSocket buffer is full");
                            break;
                        }
                    }
                    Ok(count) => {
                        offset = offset.saturating_add(count);
                        if let Err(error) = drain_ws(&mut pack, engine) {
                            pack_error(&mut pack, 3, ws_error_code(error), &error.to_string());
                            break;
                        }
                    }
                    Err(error) => {
                        pack_error(&mut pack, 3, ws_error_code(error), &error.to_string());
                        break;
                    }
                }
            }
            Some(pack.0)
        });
        match packed {
            Some(bytes) => jbyte_array(&mut env, &bytes),
            None => ptr::null_mut(),
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeWsStats(
    mut env: JNIEnv,
    _this: JObject,
    handle: jlong,
) -> jlongArray {
    jni_guard(ptr::null_mut(), || {
        let stats = with_session(handle, None, |session| {
            let Session::Ws(engine) = session else {
                return None;
            };
            let stats = engine.stats();
            Some([
                i64::try_from(stats.frames_decoded).unwrap_or(i64::MAX),
                i64::try_from(stats.messages_decoded).unwrap_or(i64::MAX),
                i64::try_from(stats.wire_bytes).unwrap_or(i64::MAX),
                i64::try_from(stats.payload_bytes).unwrap_or(i64::MAX),
                i64::try_from(stats.pings).unwrap_or(i64::MAX),
                i64::try_from(stats.pongs).unwrap_or(i64::MAX),
                i64::from(stats.close_received),
            ])
        });
        match stats {
            Some(values) => jlong_array(&mut env, &values),
            None => ptr::null_mut(),
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeWsIsClosed(
    _env: JNIEnv,
    _this: JObject,
    handle: jlong,
) -> jboolean {
    jni_guard(0, || {
        with_session(handle, 0, |session| {
            let Session::Ws(engine) = session else {
                return 0;
            };
            u8::from(engine.is_closed())
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeWsDestroy(
    _env: JNIEnv,
    _this: JObject,
    handle: jlong,
) {
    jni_guard((), || destroy(handle))
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeWsAcceptKey(
    mut env: JNIEnv,
    _this: JObject,
    key: JString,
) -> jstring {
    jni_guard(ptr::null_mut(), || {
        let Some(key) = read_string(&mut env, &key) else {
            return ptr::null_mut();
        };
        jstring_or_null(&mut env, &compute_accept_key(&key))
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeWsVerifyAcceptKey(
    mut env: JNIEnv,
    _this: JObject,
    key: JString,
    accept: JString,
) -> jboolean {
    jni_guard(0, || {
        match (
            read_string(&mut env, &key),
            read_string(&mut env, &accept),
        ) {
            (Some(key), Some(accept)) => u8::from(verify_accept_key(&key, &accept)),
            _ => 0,
        }
    })
}

fn key_from(bytes: &[u8]) -> Option<[u8; 4]> {
    bytes.try_into().ok()
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeWsEncodeClientFrame(
    mut env: JNIEnv,
    _this: JObject,
    opcode: jint,
    fin: jboolean,
    rsv1: jboolean,
    payload: JByteArray,
    key: JByteArray,
) -> jbyteArray {
    jni_guard(ptr::null_mut(), || {
        let Some(opcode) = parse_opcode(opcode) else {
            return ptr::null_mut();
        };
        let (Some(payload), Some(key)) = (
            read_bytes(&mut env, &payload),
            read_bytes(&mut env, &key),
        ) else {
            return ptr::null_mut();
        };
        let Some(key) = key_from(&key) else {
            return ptr::null_mut();
        };
        let mut out = Vec::new();
        if encode_client_frame(opcode, fin != 0, rsv1 != 0, &payload, key, &mut out).is_err() {
            return ptr::null_mut();
        }
        jbyte_array(&mut env, &out)
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeWsEncodeServerFrame(
    mut env: JNIEnv,
    _this: JObject,
    opcode: jint,
    fin: jboolean,
    rsv1: jboolean,
    payload: JByteArray,
) -> jbyteArray {
    jni_guard(ptr::null_mut(), || {
        let Some(opcode) = parse_opcode(opcode) else {
            return ptr::null_mut();
        };
        let Some(payload) = read_bytes(&mut env, &payload) else {
            return ptr::null_mut();
        };
        let mut out = Vec::new();
        if encode_server_frame(opcode, fin != 0, rsv1 != 0, &payload, &mut out).is_err() {
            return ptr::null_mut();
        }
        jbyte_array(&mut env, &out)
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeWsEncodeCloseFrame(
    mut env: JNIEnv,
    _this: JObject,
    code: jint,
    reason: JString,
    mask: jboolean,
    key: JByteArray,
) -> jbyteArray {
    jni_guard(ptr::null_mut(), || {
        let Some(reason) = read_string(&mut env, &reason) else {
            return ptr::null_mut();
        };
        let key = match read_bytes(&mut env, &key).and_then(|bytes| key_from(&bytes)) {
            Some(key) if mask != 0 => Some(key),
            None if mask == 0 => None,
            _ => return ptr::null_mut(),
        };
        let status = if code < 0 {
            None
        } else {
            match u16::try_from(code).ok() {
                Some(status) => Some(status),
                None => return ptr::null_mut(),
            }
        };
        let mut out = Vec::new();
        if encode_close_frame(status, &reason, key, &mut out).is_err() {
            return ptr::null_mut();
        }
        jbyte_array(&mut env, &out)
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeWsEncodeFragmented(
    mut env: JNIEnv,
    _this: JObject,
    opcode: jint,
    rsv1: jboolean,
    payload: JByteArray,
    max_fragment: jint,
    keys: JByteArray,
) -> jbyteArray {
    jni_guard(ptr::null_mut(), || {
        let Some(opcode) = parse_opcode(opcode) else {
            return ptr::null_mut();
        };
        let (Some(payload), Some(keys)) = (
            read_bytes(&mut env, &payload),
            read_bytes(&mut env, &keys),
        ) else {
            return ptr::null_mut();
        };
        let Some(max_fragment) = usize::try_from(max_fragment).ok().filter(|n| *n > 0) else {
            return ptr::null_mut();
        };
        let frames = payload.len().div_ceil(max_fragment).max(1);
        let required = frames.saturating_mul(4);
        if !keys.is_empty() && keys.len() != required {
            return ptr::null_mut();
        }
        let (chunks, _) = keys.as_chunks::<4>();
        let mut chunks = chunks.iter().copied();
        let mut out = Vec::new();
        let result = encode_fragmented_message(
            opcode,
            rsv1 != 0,
            &payload,
            max_fragment,
            || chunks.next(),
            &mut out,
        );
        match result {
            Ok(_) => jbyte_array(&mut env, &out),
            Err(_) => ptr::null_mut(),
        }
    })
}

// ---------------------------------------------------------------------------
// Server-Sent Events
// ---------------------------------------------------------------------------

fn pack_sse_items(pack: &mut Pack, items: &[SseItem]) {
    for item in items {
        match item {
            SseItem::Event(event) => {
                pack.byte(1);
                pack.opt_string(event.id.as_deref());
                pack.opt_string(event.event_type.as_deref());
                pack.string(&event.data);
                match event.retry_ms {
                    Some(retry) => {
                        pack.byte(1);
                        pack.u64(retry);
                    }
                    None => pack.byte(0),
                }
            }
            SseItem::Comment(text) => {
                pack.byte(2);
                pack.string(text);
            }
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeSseCreate(
    _env: JNIEnv,
    _this: JObject,
    emit_unterminated: jboolean,
) -> jlong {
    jni_guard(0, || {
        let parser = SseParser::with_config(SseConfig {
            emit_unterminated_on_eof: emit_unterminated != 0,
            ..SseConfig::default()
        });
        register(Session::Sse(Box::new(parser)))
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeSseFeed(
    mut env: JNIEnv,
    _this: JObject,
    handle: jlong,
    input: JByteArray,
) -> jbyteArray {
    jni_guard(ptr::null_mut(), || {
        let Some(bytes) = read_bytes(&mut env, &input) else {
            return ptr::null_mut();
        };
        let packed = with_session(handle, None, |session| {
            let Session::Sse(parser) = session else {
                return None;
            };
            let mut pack = Pack::default();
            match parser.push_chunk(&bytes) {
                Ok(items) => pack_sse_items(&mut pack, &items),
                Err(error) => pack_error(&mut pack, 3, 1, &error.to_string()),
            }
            Some(pack.0)
        });
        match packed {
            Some(bytes) => jbyte_array(&mut env, &bytes),
            None => ptr::null_mut(),
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeSseFlush(
    mut env: JNIEnv,
    _this: JObject,
    handle: jlong,
) -> jbyteArray {
    jni_guard(ptr::null_mut(), || {
        let packed = with_session(handle, None, |session| {
            let Session::Sse(parser) = session else {
                return None;
            };
            let mut pack = Pack::default();
            match parser.flush_eof() {
                Ok(items) => pack_sse_items(&mut pack, &items),
                Err(error) => pack_error(&mut pack, 3, 1, &error.to_string()),
            }
            Some(pack.0)
        });
        match packed {
            Some(bytes) => jbyte_array(&mut env, &bytes),
            None => ptr::null_mut(),
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeSseSkipOversized(
    _env: JNIEnv,
    _this: JObject,
    handle: jlong,
) {
    jni_guard((), || {
        with_session(handle, (), |session| {
            if let Session::Sse(parser) = session {
                parser.skip_oversized_event();
            }
        })
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeSseStats(
    mut env: JNIEnv,
    _this: JObject,
    handle: jlong,
) -> jlongArray {
    jni_guard(ptr::null_mut(), || {
        let stats = with_session(handle, None, |session| {
            let Session::Sse(parser) = session else {
                return None;
            };
            let stats = parser.stats();
            Some([
                i64::try_from(stats.bytes_received).unwrap_or(i64::MAX),
                i64::try_from(stats.events_emitted).unwrap_or(i64::MAX),
                i64::try_from(stats.comments_emitted).unwrap_or(i64::MAX),
                i64::from(stats.had_unterminated_tail),
            ])
        });
        match stats {
            Some(values) => jlong_array(&mut env, &values),
            None => ptr::null_mut(),
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeSseDestroy(
    _env: JNIEnv,
    _this: JObject,
    handle: jlong,
) {
    jni_guard((), || destroy(handle))
}

fn unpack_sse_items(data: &[u8]) -> Option<Vec<SseItem>> {
    let mut input = Unpack::new(data);
    let count = usize::try_from(input.u32()?).ok()?;
    if count > 65_536 {
        return None;
    }
    let mut items = Vec::new();
    items.try_reserve(count).ok()?;
    for _ in 0..count {
        match input.byte()? {
            1 => {
                let id = input.opt_string()?;
                let event_type = input.opt_string()?;
                let data = input.string()?;
                let retry_ms = match input.byte()? {
                    0 => None,
                    1 => Some(input.u64()?),
                    _ => return None,
                };
                items.push(SseItem::Event(t4x_sse_core::SseEvent {
                    id: id.map(Into::into),
                    event_type,
                    data,
                    retry_ms,
                }));
            }
            2 => items.push(SseItem::Comment(input.string()?)),
            _ => return None,
        }
    }
    (input.offset == input.data.len()).then_some(items)
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeSseEncode(
    mut env: JNIEnv,
    _this: JObject,
    items: JByteArray,
) -> jbyteArray {
    jni_guard(ptr::null_mut(), || {
        let Some(bytes) = read_bytes(&mut env, &items) else {
            return ptr::null_mut();
        };
        let Some(items) = unpack_sse_items(&bytes) else {
            return ptr::null_mut();
        };
        let wire = items_to_wire_bytes(&items);
        jbyte_array(&mut env, &wire)
    })
}

// ---------------------------------------------------------------------------
// gRPC and Protobuf
// ---------------------------------------------------------------------------

fn mode_name(mode: GrpcMode) -> &'static str {
    match mode {
        GrpcMode::GrpcProto => "grpc",
        GrpcMode::GrpcJson => "grpc-json",
        GrpcMode::GrpcWebProto => "grpc-web",
        GrpcMode::GrpcWebJson => "grpc-web-json",
        GrpcMode::GrpcWebText => "grpc-web-text",
    }
}

fn grpc_error_code(error: GrpcError) -> u32 {
    match error {
        GrpcError::InvalidFrameFlags(_) => 1,
        GrpcError::MessageTooLarge { .. } => 2,
        GrpcError::InvalidBase64 => 3,
        GrpcError::InvalidTrailers => 4,
        GrpcError::UnexpectedEof => 5,
        GrpcError::MalformedVarint => 6,
        GrpcError::InvalidWireType => 7,
        GrpcError::DepthLimitExceeded => 8,
        GrpcError::AllocationFailed => 9,
    }
}

fn pack_trailers(pack: &mut Pack, trailers: &[(String, String)]) {
    pack.u32(u32::try_from(trailers.len()).unwrap_or(u32::MAX));
    for (name, value) in trailers {
        pack.string(name);
        pack.string(value);
    }
}

fn drain_grpc(pack: &mut Pack, decoder: &mut GrpcFrameDecoder) -> Option<GrpcError> {
    loop {
        match decoder.next_frame() {
            Ok(Some(GrpcFrame::Message {
                compressed,
                payload,
            })) => {
                pack.byte(1);
                pack.byte(u8::from(compressed));
                pack.bytes(&payload);
            }
            Ok(Some(GrpcFrame::Trailers { headers })) => {
                pack.byte(2);
                pack_trailers(pack, &headers);
            }
            Ok(Some(GrpcFrame::CompressedTrailers { payload })) => {
                pack.byte(3);
                pack.bytes(&payload);
            }
            Ok(None) => return None,
            Err(error) => return Some(error),
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeGrpcCreate(
    mut env: JNIEnv,
    _this: JObject,
    content_type: JString,
    max_bytes: jint,
) -> jlong {
    jni_guard(0, || {
        let Some(content_type) = read_string(&mut env, &content_type) else {
            return 0;
        };
        let Some(mode) = detect_grpc_mode(&content_type) else {
            return 0;
        };
        let limit = usize::try_from(max_bytes)
            .ok()
            .filter(|n| *n > 0)
            .unwrap_or(DEFAULT_MAX_MESSAGE_BYTES);
        register(Session::Grpc(Box::new(GrpcFrameDecoder::from_mode(
            mode,
            limit,
        ))))
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeGrpcFeed(
    mut env: JNIEnv,
    _this: JObject,
    handle: jlong,
    input: JByteArray,
) -> jbyteArray {
    jni_guard(ptr::null_mut(), || {
        let Some(bytes) = read_bytes(&mut env, &input) else {
            return ptr::null_mut();
        };
        let packed = with_session(handle, None, |session| {
            let Session::Grpc(decoder) = session else {
                return None;
            };
            let mut pack = Pack::default();
            decoder.feed(&bytes);
            if let Some(error) = drain_grpc(&mut pack, decoder) {
                pack_error(&mut pack, 4, grpc_error_code(error), &error.to_string());
            }
            Some(pack.0)
        });
        match packed {
            Some(bytes) => jbyte_array(&mut env, &bytes),
            None => ptr::null_mut(),
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeGrpcFinish(
    mut env: JNIEnv,
    _this: JObject,
    handle: jlong,
) -> jbyteArray {
    jni_guard(ptr::null_mut(), || {
        let packed = with_session(handle, None, |session| {
            let Session::Grpc(decoder) = session else {
                return None;
            };
            let mut pack = Pack::default();
            let finish_error = decoder.finish().err();
            let drain_error = drain_grpc(&mut pack, decoder);
            if let Some(error) = finish_error.or(drain_error) {
                pack_error(&mut pack, 4, grpc_error_code(error), &error.to_string());
            }
            Some(pack.0)
        });
        match packed {
            Some(bytes) => jbyte_array(&mut env, &bytes),
            None => ptr::null_mut(),
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeGrpcStats(
    mut env: JNIEnv,
    _this: JObject,
    handle: jlong,
) -> jlongArray {
    jni_guard(ptr::null_mut(), || {
        let stats = with_session(handle, None, |session| {
            let Session::Grpc(decoder) = session else {
                return None;
            };
            let stats = decoder.stats();
            Some([
                i64::try_from(stats.frames_decoded).unwrap_or(i64::MAX),
                i64::try_from(stats.messages_decoded).unwrap_or(i64::MAX),
                i64::try_from(stats.trailers_decoded).unwrap_or(i64::MAX),
                i64::try_from(stats.compressed_frames).unwrap_or(i64::MAX),
                i64::try_from(stats.wire_bytes).unwrap_or(i64::MAX),
            ])
        });
        match stats {
            Some(values) => jlong_array(&mut env, &values),
            None => ptr::null_mut(),
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeGrpcDestroy(
    _env: JNIEnv,
    _this: JObject,
    handle: jlong,
) {
    jni_guard((), || destroy(handle))
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeGrpcDetectMode(
    mut env: JNIEnv,
    _this: JObject,
    content_type: JString,
) -> jstring {
    jni_guard(ptr::null_mut(), || {
        let Some(content_type) = read_string(&mut env, &content_type) else {
            return ptr::null_mut();
        };
        match detect_grpc_mode(&content_type) {
            Some(mode) => jstring_or_null(&mut env, mode_name(mode)),
            None => ptr::null_mut(),
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeGrpcDecodeMessage(
    mut env: JNIEnv,
    _this: JObject,
    message: JString,
) -> jstring {
    jni_guard(ptr::null_mut(), || {
        let Some(message) = read_string(&mut env, &message) else {
            return ptr::null_mut();
        };
        match t4x_grpc_core::try_decode_grpc_message(&message) {
            Ok(decoded) => jstring_or_null(&mut env, &decoded),
            Err(_) => ptr::null_mut(),
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeGrpcEncodeMessage(
    mut env: JNIEnv,
    _this: JObject,
    message: JString,
) -> jstring {
    jni_guard(ptr::null_mut(), || {
        let Some(message) = read_string(&mut env, &message) else {
            return ptr::null_mut();
        };
        match t4x_grpc_core::try_encode_grpc_message(&message) {
            Ok(encoded) => jstring_or_null(&mut env, &encoded),
            Err(_) => ptr::null_mut(),
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeGrpcStatus(
    mut env: JNIEnv,
    _this: JObject,
    trailers: JByteArray,
) -> jbyteArray {
    jni_guard(ptr::null_mut(), || {
        let Some(bytes) = read_bytes(&mut env, &trailers) else {
            return ptr::null_mut();
        };
        let Some(trailers) = unpack_trailers(&bytes) else {
            return ptr::null_mut();
        };
        let Some((code, name, message)) = extract_grpc_status(&trailers) else {
            return ptr::null_mut();
        };
        let mut pack = Pack::default();
        pack.u32(code);
        pack.string(name);
        pack.opt_string(message.as_deref());
        jbyte_array(&mut env, &pack.0)
    })
}

fn unpack_trailers(data: &[u8]) -> Option<Vec<(String, String)>> {
    let mut input = Unpack::new(data);
    let count = usize::try_from(input.u32()?).ok()?;
    if count > 65_536 {
        return None;
    }
    let mut trailers = Vec::new();
    trailers.try_reserve(count).ok()?;
    for _ in 0..count {
        trailers.push((input.string()?, input.string()?));
    }
    (input.offset == input.data.len()).then_some(trailers)
}

fn pack_message(pack: &mut Pack, message: &ProtoMessage) {
    pack.u32(u32::try_from(message.fields.len()).unwrap_or(u32::MAX));
    for ProtoField {
        field_number,
        value,
    } in &message.fields
    {
        pack.u32(*field_number);
        match value {
            ProtoValue::Varint(value) => {
                pack.byte(0);
                pack.u64(*value);
            }
            ProtoValue::Fixed64(value) => {
                pack.byte(1);
                pack.u64(*value);
            }
            ProtoValue::String(value) => {
                pack.byte(2);
                pack.string(value);
            }
            ProtoValue::Embedded(value) => {
                pack.byte(3);
                pack_message(pack, value);
            }
            ProtoValue::Bytes(value) => {
                pack.byte(4);
                pack.bytes(value);
            }
            ProtoValue::Group(value) => {
                pack.byte(5);
                pack_message(pack, value);
            }
            ProtoValue::Fixed32(value) => {
                pack.byte(6);
                pack.u32(*value);
            }
        }
    }
}

fn unpack_message(input: &mut Unpack<'_>, depth: usize) -> Option<ProtoMessage> {
    if depth > 32 {
        return None;
    }
    let count = usize::try_from(input.u32()?).ok()?;
    if count > 65_536 {
        return None;
    }
    let mut message = ProtoMessage::default();
    message.fields.try_reserve(count).ok()?;
    for _ in 0..count {
        let field_number = input.u32()?;
        let value = match input.byte()? {
            0 => ProtoValue::Varint(input.u64()?),
            1 => ProtoValue::Fixed64(input.u64()?),
            2 => ProtoValue::String(input.string()?),
            3 => ProtoValue::Embedded(unpack_message(input, depth + 1)?),
            4 => ProtoValue::Bytes(input.bytes()?),
            5 => ProtoValue::Group(unpack_message(input, depth + 1)?),
            6 => ProtoValue::Fixed32(input.u32()?),
            _ => return None,
        };
        message.fields.push(ProtoField {
            field_number,
            value,
        });
    }
    Some(message)
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeProtoDecode(
    mut env: JNIEnv,
    _this: JObject,
    bytes: JByteArray,
) -> jbyteArray {
    jni_guard(ptr::null_mut(), || {
        let Some(bytes) = read_bytes(&mut env, &bytes) else {
            return ptr::null_mut();
        };
        let Ok(message) = ProtoMessage::decode(&bytes) else {
            return ptr::null_mut();
        };
        let mut pack = Pack::default();
        pack_message(&mut pack, &message);
        jbyte_array(&mut env, &pack.0)
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeProtoEncode(
    mut env: JNIEnv,
    _this: JObject,
    packed: JByteArray,
) -> jbyteArray {
    jni_guard(ptr::null_mut(), || {
        let Some(bytes) = read_bytes(&mut env, &packed) else {
            return ptr::null_mut();
        };
        let mut input = Unpack::new(&bytes);
        let Some(message) = unpack_message(&mut input, 0) else {
            return ptr::null_mut();
        };
        if input.offset != input.data.len() {
            return ptr::null_mut();
        }
        match message.try_to_bytes() {
            Ok(wire) => jbyte_array(&mut env, &wire),
            Err(_) => ptr::null_mut(),
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeProtoEdit(
    mut env: JNIEnv,
    _this: JObject,
    input_bytes: JByteArray,
    operations: JByteArray,
) -> jbyteArray {
    jni_guard(ptr::null_mut(), || {
        let (Some(input_bytes), Some(operations)) = (
            read_bytes(&mut env, &input_bytes),
            read_bytes(&mut env, &operations),
        ) else {
            return ptr::null_mut();
        };
        let Ok(mut message) = ProtoMessage::decode(&input_bytes) else {
            return ptr::null_mut();
        };
        let mut input = Unpack::new(&operations);
        let Some(count) = input.u32() else {
            return ptr::null_mut();
        };
        for _ in 0..count {
            let Some(_op) = input.byte() else {
                return ptr::null_mut();
            };
            let Some(field) = input.u32() else {
                return ptr::null_mut();
            };
            let applied = match _op {
                1 => input.u64().map(|value| message.set_varint(field, value)),
                2 => input
                    .string()
                    .map(|value| message.set_string(field, value)),
                3 => input.bytes().map(|value| message.set_bytes(field, value)),
                4 => {
                    message.remove_field(field);
                    Some(())
                }
                _ => None,
            };
            if applied.is_none() {
                return ptr::null_mut();
            }
        }
        if input.offset != input.data.len() {
            return ptr::null_mut();
        }
        match message.try_to_bytes() {
            Ok(wire) => jbyte_array(&mut env, &wire),
            Err(_) => ptr::null_mut(),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_headers() -> Vec<Header> {
        vec![
            Header {
                name: b":method".to_vec(),
                value: b"GET".to_vec(),
                indexing: Indexing::Without,
            },
            Header {
                name: b"x-label".to_vec(),
                value: "café".as_bytes().to_vec(),
                indexing: Indexing::Never,
            },
        ]
    }

    #[test]
    fn header_pack_round_trip_preserves_indexing_and_octets() -> Result<(), String> {
        let headers = sample_headers();
        let mut pack = Pack::default();
        pack_headers(&mut pack, &headers);
        let decoded = unpack_headers(&pack.0).ok_or("header unpack failed")?;
        if decoded != headers {
            return Err("header round trip changed fields".into());
        }
        if unpack_headers(&[0, 0, 0, 1]).is_some() {
            return Err("truncated headers accepted".into());
        }
        Ok(())
    }

    #[test]
    fn http1_head_pack_round_trip_preserves_connect_protocol() -> Result<(), String> {
        let mut head = Http1Head {
            method: Some("CONNECT".into()),
            scheme: Some("https".into()),
            target: Some("example.invalid".into()),
            protocol: Some("websocket".into()),
            ..Http1Head::default()
        };
        head.headers
            .push(("Host".into(), "example.invalid".into()));
        head.headers.push(("x-bit".into(), "\u{00ff}".into()));
        head.never_index.insert("authorization".into());
        let decoded = unpack_http1_head(&pack_http1_head(&head)).ok_or("head unpack failed")?;
        if decoded != head {
            return Err("HTTP/1.1 head round trip changed fields".into());
        }
        Ok(())
    }

    #[test]
    fn protobuf_pack_round_trip_keeps_groups_and_repeated_fields(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut message = ProtoMessage::default();
        message.set_varint(1, 42);
        message.set_string(2, "café".into());
        message.set_bytes(3, vec![0xff, 0x00]);
        let group = ProtoMessage {
            fields: vec![ProtoField {
                field_number: 4,
                value: ProtoValue::Fixed64(7),
            }],
        };
        message.fields.push(ProtoField {
            field_number: 5,
            value: ProtoValue::Group(group),
        });
        let mut pack = Pack::default();
        pack_message(&mut pack, &message);
        let mut input = Unpack::new(&pack.0);
        let decoded = unpack_message(&mut input, 0).ok_or("message unpack failed")?;
        if decoded != message || input.offset != input.data.len() {
            return Err("protobuf pack round trip failed".into());
        }
        if ProtoMessage::decode(&message.try_to_bytes()?)? != message {
            return Err("protobuf wire round trip failed".into());
        }
        Ok(())
    }

    /// Registry tests share one process-wide map, so they must not overlap.
    static REGISTRY_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn session_registry_is_explicitly_destroyed() {
        let _serial = REGISTRY_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let handle = register(Session::Sse(Box::new(SseParser::new())));
        assert!(handle > 0);
        assert!(slot(handle).is_some());
        destroy(handle);
        assert!(slot(handle).is_none());
        destroy(0);
        destroy(-1);
    }

    #[test]
    fn session_registry_is_bounded_and_concurrent_destroy_is_idempotent() {
        let _serial = REGISTRY_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut handles = Vec::new();
        let mut rejected = 0usize;
        for _ in 0..=SESSION_LIMIT {
            let handle = register(Session::Sse(Box::new(SseParser::new())));
            if handle > 0 {
                handles.push(handle);
            } else {
                rejected += 1;
            }
        }
        assert!(handles.len() <= SESSION_LIMIT);
        assert!(rejected > 0, "registry must fail closed at the hard cap");

        let shared = Arc::new(handles);
        let mut workers = Vec::new();
        for _ in 0..4 {
            let handles = shared.clone();
            workers.push(std::thread::spawn(move || {
                for handle in handles.iter() {
                    destroy(*handle);
                }
            }));
        }
        for worker in workers {
            assert!(worker.join().is_ok());
        }
        for handle in shared.iter() {
            assert!(slot(*handle).is_none());
        }
        // Capacity is available again after an orderly drain.
        let reused = register(Session::Sse(Box::new(SseParser::new())));
        assert!(reused > 0);
        destroy(reused);
    }
}
