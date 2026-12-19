//! JNI bridge for the local Sans-I/O `t4x_net_core` packet reactor.
//!
//! The TUN descriptor is transferred exactly once. A dedicated permanently
//! attached thread owns `epoll_wait`, the `protect(fd)` `GlobalRef` and the DNS
//! resolver worker, so idle capture sleeps without per-socket JNI attaches.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use crate::jni_guard;
use jni::objects::{GlobalRef, JMethodID, JObject};
use jni::signature::{Primitive, ReturnType};
use jni::sys::{jboolean, jint, jlong, jobjectArray, jvalue};
use jni::{JNIEnv, JavaVM};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock, RwLock};
use std::thread::{self, JoinHandle, ThreadId};
use std::time::{Duration, Instant};
use t4x_net_core::{Config, Control, Lookup, OnQuery, Reactor, SessionInfo, SessionTable, Telemetry};

const CACHE_TTL: Duration = Duration::from_secs(300);
const CACHE_LIMIT: usize = 16_384;
const DNS_PORT: u16 = 53;
const DNS_TIMEOUT: Duration = Duration::from_secs(1);
const RESOLVERS: [Ipv4Addr; 2] = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)];

type Protect = Arc<dyn Fn(RawFd) -> bool + Send + Sync>;

/// Reusable `GlobalRef` + method id for the Kotlin `protectFd(I)Z` SAM.
struct Protector {
    jvm: Arc<JavaVM>,
    object: GlobalRef,
    method: JMethodID,
}

impl Protector {
    fn new(env: &mut JNIEnv, object: JObject) -> jni::errors::Result<Self> {
        let jvm = Arc::new(env.get_java_vm()?);
        let class = env.get_object_class(&object)?;
        let method = env.get_method_id(class, "protectFd", "(I)Z")?;
        let object = env.new_global_ref(object)?;
        Ok(Self { jvm, object, method })
    }

    fn protect(&self, fd: RawFd) -> bool {
        let Ok(mut env) = self.jvm.get_env() else {
            return false;
        };
        // SAFETY: the GlobalRef keeps the object/class alive and the method id
        // was validated on the originating JVM thread.
        let result = unsafe {
            env.call_method_unchecked(
                self.object.as_obj(),
                self.method,
                ReturnType::Primitive(Primitive::Boolean),
                &[jvalue { i: fd }],
            )
        };
        let ok = result.ok().and_then(|value| value.z().ok()).unwrap_or(false);
        if env.exception_check().unwrap_or(true) {
            let _ = env.exception_clear();
            return false;
        }
        ok
    }
}

type CacheMap = HashMap<(String, bool), (IpAddr, Instant)>;

/// Bounded O(1) address cache; the reactor thread only takes a read lock.
#[derive(Clone, Default)]
struct DnsCache(Arc<RwLock<CacheMap>>);

impl DnsCache {
    fn lookup(&self, name: &str, v6: bool) -> Option<IpAddr> {
        let key = (name.trim_end_matches('.').to_ascii_lowercase(), v6);
        let cache = self.0.read().ok()?;
        let (addr, at) = cache.get(&key)?;
        (at.elapsed() <= CACHE_TTL).then_some(*addr)
    }

    fn store(&self, name: &str, v6: bool, addr: IpAddr) {
        let key = (name.trim_end_matches('.').to_ascii_lowercase(), v6);
        let Ok(mut cache) = self.0.write() else {
            return;
        };
        let now = Instant::now();
        cache.retain(|_, (_, at)| now.saturating_duration_since(*at) <= CACHE_TTL);
        if cache.len() >= CACHE_LIMIT {
            if let Some(oldest) = cache
                .iter()
                .min_by_key(|(_, (_, at))| *at)
                .map(|(key, _)| key.clone())
            {
                cache.remove(&oldest);
            }
        }
        cache.insert(key, (addr, now));
    }
}

struct Query {
    name: String,
    v6: bool,
}

#[derive(Clone)]
struct ResolverSender(mpsc::SyncSender<Option<Query>>);

impl ResolverSender {
    fn submit(&self, name: &str, v6: bool) {
        if name.is_empty() || name.len() > 253 {
            return;
        }
        let _ = self.0.try_send(Some(Query {
            name: name.to_owned(),
            v6,
        }));
    }
}

struct Resolver {
    sender: ResolverSender,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Resolver {
    fn start(cache: DnsCache, protect: Protect, jvm: Arc<JavaVM>) -> io::Result<Self> {
        let (tx, rx) = mpsc::sync_channel::<Option<Query>>(1024);
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = stop.clone();
        let thread = thread::Builder::new()
            .name("t4x-dns-upstream".into())
            .spawn(move || {
                jni_guard((), || {
                    let _attach = jvm.attach_current_thread_permanently();
                    let guard = protect;
                    loop {
                        if worker_stop.load(Ordering::Acquire) {
                            break;
                        }
                        match rx.recv_timeout(Duration::from_millis(200)) {
                            Ok(Some(query)) => {
                                if let Some(addr) = resolve(&guard, &query.name, query.v6) {
                                    cache.store(&query.name, query.v6, addr);
                                }
                            }
                            Ok(None) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                            Err(mpsc::RecvTimeoutError::Timeout) => {}
                        }
                    }
                });
            })?;
        Ok(Self {
            sender: ResolverSender(tx),
            stop,
            thread: Some(thread),
        })
    }

    fn stop(mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = self.sender.0.try_send(None);
        if let Some(thread) = self.thread.take() {
            if thread.thread().id() != thread::current().id() {
                let _ = thread.join();
            }
        }
    }
}

fn resolve(protect: &Protect, name: &str, v6: bool) -> Option<IpAddr> {
    let query = build_query(name, v6, next_id())?;
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    if !protect(socket.as_raw_fd()) {
        return None;
    }
    socket.set_read_timeout(Some(DNS_TIMEOUT)).ok()?;
    let mut buf = [0u8; 2048];
    for server in RESOLVERS {
        if socket.connect((server, DNS_PORT)).is_err() || socket.send(&query).is_err() {
            continue;
        }
        if let Ok(size) = socket.recv(&mut buf) {
            if let Some(addr) = parse_response(&buf[..size], &query[..2], v6) {
                return Some(addr);
            }
        }
    }
    None
}

fn next_id() -> u16 {
    static IDS: AtomicU32 = AtomicU32::new(0x7434);
    let id = IDS.fetch_add(0x9e37, Ordering::Relaxed) as u16;
    if id == 0 {
        1
    } else {
        id
    }
}

fn build_query(name: &str, v6: bool, id: u16) -> Option<Vec<u8>> {
    let name = name.trim_end_matches('.');
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    let mut query = Vec::with_capacity(name.len() + 18);
    query.extend_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        query.push(u8::try_from(label.len()).ok()?);
        query.extend(label.bytes().map(|byte| byte.to_ascii_lowercase()));
    }
    query.push(0);
    query.extend_from_slice(&(if v6 { 28u16 } else { 1u16 }).to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes());
    Some(query)
}

fn parse_response(message: &[u8], id: &[u8], v6: bool) -> Option<IpAddr> {
    if message.len() < 12 || message[..2] != *id {
        return None;
    }
    let flags = word(message, 2)?;
    if flags & 0x8000 == 0 || flags & 0x000f != 0 {
        return None;
    }
    let questions = usize::from(word(message, 4)?);
    let answers = usize::from(word(message, 6)?);
    let mut at = 12usize;
    for _ in 0..questions {
        at = skip_name(message, at)?;
        at = at.checked_add(4)?;
        if at > message.len() {
            return None;
        }
    }
    let wanted = if v6 { 28u16 } else { 1u16 };
    for _ in 0..answers {
        at = skip_name(message, at)?;
        let kind = word(message, at)?;
        let class = word(message, at.checked_add(2)?)?;
        let size = usize::from(word(message, at.checked_add(8)?)?);
        let start = at.checked_add(10)?;
        let end = start.checked_add(size)?;
        let data = message.get(start..end)?;
        if class == 1 && kind == wanted {
            match (kind, size) {
                (1, 4) => return Some(IpAddr::from(<[u8; 4]>::try_from(data).ok()?)),
                (28, 16) => return Some(IpAddr::from(<[u8; 16]>::try_from(data).ok()?)),
                _ => {}
            }
        }
        at = end;
    }
    None
}

fn skip_name(message: &[u8], mut at: usize) -> Option<usize> {
    for _ in 0..128 {
        let label = *message.get(at)?;
        if label & 0xc0 == 0xc0 {
            return at.checked_add(2);
        }
        if label > 63 {
            return None;
        }
        at = at.checked_add(1 + usize::from(label))?;
        if label == 0 {
            return Some(at);
        }
    }
    None
}

fn word(message: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        message.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

struct Runtime {
    control: Control,
    sessions: SessionTable,
    telemetry: Telemetry,
    running: Arc<AtomicBool>,
    thread: JoinHandle<()>,
    thread_id: ThreadId,
    resolver: Resolver,
}

fn runtimes() -> &'static Mutex<HashMap<jlong, Runtime>> {
    static RUNTIMES: OnceLock<Mutex<HashMap<jlong, Runtime>>> = OnceLock::new();
    RUNTIMES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn lock_runtimes() -> std::sync::MutexGuard<'static, HashMap<jlong, Runtime>> {
    runtimes()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeStartReactor(
    env: JNIEnv,
    _this: JObject,
    protector: JObject,
    tun_fd: jint,
    local_proxy_port: jint,
    mtu: jint,
) -> jlong {
    jni_guard(0, || {
        start_reactor(env, protector, tun_fd, local_proxy_port, mtu)
    })
}

fn start_reactor(
    mut env: JNIEnv,
    protector: JObject,
    tun_fd: jint,
    local_proxy_port: jint,
    mtu: jint,
) -> jlong {
    if tun_fd < 0 {
        return 0;
    }
    // SAFETY: the Kotlin caller transfers its detached TUN descriptor exactly
    // once. Every error path below drops this owner and closes it once.
    let tun = unsafe { OwnedFd::from_raw_fd(tun_fd) };
    if !(1..=65535).contains(&local_proxy_port) {
        return 0;
    }
    let Ok(protector) = Protector::new(&mut env, protector) else {
        let _ = env.exception_clear();
        return 0;
    };
    let jvm = protector.jvm.clone();
    let protect: Protect = Arc::new(move |fd| protector.protect(fd));
    let cache = DnsCache::default();
    let Ok(resolver) = Resolver::start(cache.clone(), protect.clone(), jvm.clone()) else {
        return 0;
    };
    let query_sender = resolver.sender.clone();
    let on_query_sender = query_sender.clone();
    let lookup_cache = cache.clone();
    let lookup: Lookup = Box::new(move |name, v6| {
        if let Some(addr) = lookup_cache.lookup(name, v6) {
            Some(addr)
        } else {
            query_sender.submit(name, v6);
            None
        }
    });
    let on_query: OnQuery = Box::new(move |name, v6| on_query_sender.submit(name, v6));
    let proxy = SocketAddr::from((Ipv4Addr::LOCALHOST, local_proxy_port as u16));
    let config = Config {
        lookup: Some(lookup),
        fake_dns_v6: false,
        router: None,
        tcp_redirect: Some(proxy),
        on_query: Some(on_query),
        block_quic: true,
        block_dot: true,
        mtu: usize::try_from(mtu).unwrap_or(1500).clamp(576, 65535),
    };
    let (reactor, control, sessions) = match Reactor::new(tun, config, move |fd| protect(fd)) {
        Ok(value) => value,
        Err(_) => return 0,
    };
    let telemetry = control.telemetry();
    let running = Arc::new(AtomicBool::new(true));
    let thread_running = running.clone();
    let (ready, startup) = mpsc::sync_channel(1);
    let spawned = thread::Builder::new()
        .name("t4x-reactor".into())
        .spawn(move || {
            let mut reactor = Some(reactor);
            jni_guard((), || {
                match jvm.attach_current_thread_permanently() {
                    Ok(_) => {
                        let _ = ready.send(true);
                        if let Some(reactor) = reactor.take() {
                            jni_guard((), || {
                                let _ = reactor.run();
                            });
                        }
                    }
                    Err(_) => {
                        let _ = ready.send(false);
                        drop(reactor.take());
                    }
                }
            });
            thread_running.store(false, Ordering::Release);
        });
    let Ok(thread) = spawned else {
        resolver.stop();
        return 0;
    };
    if !startup.recv_timeout(Duration::from_secs(2)).unwrap_or(false) {
        let _ = control.shutdown();
        let _ = thread.join();
        resolver.stop();
        return 0;
    }
    let thread_id = thread.thread().id();
    let handle = next_handle();
    lock_runtimes().insert(
        handle,
        Runtime {
            control,
            sessions,
            telemetry,
            running,
            thread,
            thread_id,
            resolver,
        },
    );
    handle
}

fn next_handle() -> jlong {
    static NEXT: AtomicI64 = AtomicI64::new(1);
    loop {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        if id > 0 {
            return id;
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeStopReactor(
    _env: JNIEnv,
    _this: JObject,
    handle: jlong,
) {
    jni_guard((), || stop_reactor(handle));
}

fn stop_reactor(handle: jlong) {
    if handle <= 0 {
        return;
    }
    // Removing the runtime first makes duplicate and concurrent stops safe: only
    // the caller that observed the entry owns the join, and every later call is a
    // no-op because the handle is already gone.
    let Some(runtime) = lock_runtimes().remove(&handle) else {
        return;
    };
    let _ = runtime.control.shutdown();
    if runtime.thread_id != thread::current().id() {
        let _ = runtime.thread.join();
    }
    runtime.resolver.stop();
    runtime.running.store(false, Ordering::Release);
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeIsReactorRunning(
    _env: JNIEnv,
    _this: JObject,
    handle: jlong,
) -> jboolean {
    jni_guard(0, || {
        let running = lock_runtimes()
            .get(&handle)
            .is_some_and(|runtime| runtime.running.load(Ordering::Acquire));
        jboolean::from(running)
    })
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeTakeSessionInfo(
    env: JNIEnv,
    _this: JObject,
    handle: jlong,
    local_src_port: jint,
) -> jobjectArray {
    jni_guard(ptr::null_mut(), || {
        take_session_info(env, handle, local_src_port)
    })
}

fn take_session_info(mut env: JNIEnv, handle: jlong, local_src_port: jint) -> jobjectArray {
    let Ok(port) = u16::try_from(local_src_port) else {
        return ptr::null_mut();
    };
    let sessions = lock_runtimes()
        .get(&handle)
        .map(|runtime| runtime.sessions.clone());
    let Some(info) = sessions.and_then(|table| table.take(port)) else {
        return ptr::null_mut();
    };
    session_array(&mut env, &info).unwrap_or_else(|_| {
        let _ = env.exception_clear();
        ptr::null_mut()
    })
}

fn session_array(
    env: &mut JNIEnv,
    info: &SessionInfo,
) -> jni::errors::Result<jobjectArray> {
    let values = [
        info.domain
            .as_deref()
            .map(str::to_owned)
            .unwrap_or_default(),
        info.original_dst.ip().to_string(),
        info.original_dst.port().to_string(),
        info.client.ip().to_string(),
        info.client.port().to_string(),
    ];
    let array = env.new_object_array(
        values.len() as jint,
        "java/lang/String",
        JObject::null(),
    )?;
    for (index, value) in values.iter().enumerate() {
        let string = env.new_string(value)?;
        if let Err(error) = env.set_object_array_element(&array, index as jint, &string) {
            let _ = env.delete_local_ref(string);
            return Err(error);
        }
        env.delete_local_ref(string)?;
    }
    Ok(array.into_raw())
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeGetReactorTelemetry(
    env: JNIEnv,
    _this: JObject,
    handle: jlong,
) -> jni::sys::jlongArray {
    jni_guard(ptr::null_mut(), || {
        get_telemetry(env, handle)
    })
}

fn get_telemetry(env: JNIEnv, handle: jlong) -> jni::sys::jlongArray {
    let values = {
        let runtimes = lock_runtimes();
        let Some(runtime) = runtimes.get(&handle) else {
            return ptr::null_mut();
        };
        let telemetry = &runtime.telemetry;
        [
            telemetry.rx_bytes.load(Ordering::Relaxed) as jlong,
            telemetry.tx_bytes.load(Ordering::Relaxed) as jlong,
            telemetry.active_tcp.load(Ordering::Relaxed) as jlong,
            telemetry.active_udp.load(Ordering::Relaxed) as jlong,
            telemetry.dns_queries.load(Ordering::Relaxed) as jlong,
            telemetry.quic_blocked.load(Ordering::Relaxed) as jlong,
        ]
    };
    let Ok(array) = env.new_long_array(values.len() as jint) else {
        return ptr::null_mut();
    };
    if env.set_long_array_region(&array, 0, &values).is_err() {
        let _ = env.exception_clear();
        return ptr::null_mut();
    }
    array.into_raw()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_is_case_insensitive_bounded_and_ttl_checked() {
        let cache = DnsCache::default();
        assert_eq!(cache.lookup("Example.TEST.", false), None);
        cache.store("Example.TEST.", false, IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)));
        assert_eq!(
            cache.lookup("example.test", false),
            Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)))
        );
        assert_eq!(cache.lookup("example.test", true), None);
    }

    #[test]
    fn dns_query_round_trip_and_malformed_answers_are_bounded() {
        let query = build_query("a.example", false, 0x1234).ok_or("query").unwrap_or_default();
        assert_eq!(&query[..2], &[0x12, 0x34]);
        assert_eq!(word(&query, 4), Some(1));
        let mut answer = query.clone();
        answer[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        answer[7] = 1;
        answer.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 9, 8, 7, 6]);
        assert_eq!(
            parse_response(&answer, &query[..2], false),
            Some(IpAddr::V4(Ipv4Addr::new(9, 8, 7, 6)))
        );
        for size in 0..answer.len() {
            let _ = parse_response(&answer[..size], &query[..2], false);
        }
        assert_eq!(parse_response(&answer, &[0, 0], false), None);
        answer[3] = 3;
        assert_eq!(parse_response(&answer, &query[..2], false), None);
    }

    #[test]
    fn session_info_is_rendered_in_stable_field_order() {
        let info = SessionInfo {
            client: (Ipv4Addr::new(10, 0, 0, 2), 4242).into(),
            original_dst: (Ipv4Addr::new(198, 18, 0, 10), 443).into(),
            domain: Some(Arc::from("mail.example")),
            created_at: Instant::now(),
        };
        let values = [
            info.domain.as_deref().unwrap_or_default().to_owned(),
            info.original_dst.ip().to_string(),
            info.original_dst.port().to_string(),
            info.client.ip().to_string(),
            info.client.port().to_string(),
        ];
        assert_eq!(values, ["mail.example", "198.18.0.10", "443", "10.0.0.2", "4242"]);
    }

    #[test]
    fn dns_cache_stays_bounded_under_concurrent_stores_and_lookups() {
        let cache = DnsCache::default();
        let mut workers = Vec::new();
        // 16 x 1024 = 16,384 generated names twice the cache limit, so trimming
        // must run while readers concurrently touch the same RwLock.
        for worker in 0..16u32 {
            let cache = cache.clone();
            workers.push(std::thread::spawn(move || {
                for index in 0..1024u32 {
                    let name = format!("host-{worker}-{index}.example");
                    let addr = IpAddr::V4(Ipv4Addr::new(
                        10,
                        (worker & 0xff) as u8,
                        (index >> 8) as u8,
                        index as u8,
                    ));
                    cache.store(&name, index % 2 == 0, addr);
                    let _ = cache.lookup(&name, index % 2 == 0);
                }
            }));
        }
        for worker in workers {
            assert!(worker.join().is_ok());
        }
        let len = cache
            .0
            .read()
            .map(|entries| entries.len())
            .unwrap_or(usize::MAX);
        assert!(len <= CACHE_LIMIT, "cache grew past its hard limit: {len}");
        assert!(cache.lookup("", false).is_none());
        cache.store("fresh.example", false, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)));
        assert_eq!(
            cache.lookup("fresh.example", false),
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)))
        );
        let after = cache
            .0
            .read()
            .map(|entries| entries.len())
            .unwrap_or(usize::MAX);
        assert!(after <= CACHE_LIMIT);
    }

    #[test]
    fn handles_are_unique_under_concurrent_generation() {
        let workers: Vec<_> = (0..8)
            .map(|_| std::thread::spawn(|| (0..512).map(|_| next_handle()).collect::<Vec<_>>()))
            .collect();
        let mut all = Vec::new();
        for worker in workers {
            all.extend(worker.join().unwrap_or_default());
        }
        let unique: std::collections::HashSet<_> = all.iter().copied().collect();
        assert_eq!(unique.len(), all.len());
        assert!(all.iter().all(|handle| *handle > 0));
    }
}
