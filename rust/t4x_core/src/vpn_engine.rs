//! One owner for the detached TUN, packet state and protected nonblocking sockets.
//! Payloads stay native: borrowed parsing, owned lazy chunks, shared retransmit slices,
//! and writev headers + payload (no JNI packet copies or concatenated relay packets).
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use crate::jni_guard;
#[cfg(target_os = "linux")]
use jni::objects::JByteArray;
use jni::objects::{GlobalRef, JMethodID, JObject};
use jni::signature::{Primitive, ReturnType};
use jni::sys::{jboolean, jint, jlong, jvalue};
#[cfg(target_os = "linux")]
use jni::sys::{jbyteArray, jintArray};
use jni::{JNIEnv, JavaVM};
use mio::net::{TcpStream, UdpSocket};
use mio::unix::SourceFd;
use mio::{Events, Interest, Poll, Registry, Token, Waker};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicPtr, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const TUN: Token = Token(0);
const WAKE: Token = Token(1);
const CAP: usize = 256 * 1024;
const MSS: usize = 1400;
const HELLO_CAP: usize = 8192;
const HELLO_WAIT: Duration = Duration::from_millis(500);
const SYN: u8 = 2;
const ACK: u8 = 16;
const FIN: u8 = 1;
const RST: u8 = 4;

struct Control {
    id: i64,
    stop: Arc<AtomicBool>,
    waker: Arc<Waker>,
}
// Stable hazard-reader slots make stop bounded and lock-free, including stale or
// duplicate handles. Only the exiting worker waits for readers before reclaiming.
struct Slot {
    control: AtomicPtr<Control>,
    readers: AtomicUsize,
}
static ENGINES: [Slot; 32] = [const {
    Slot {
        control: AtomicPtr::new(ptr::null_mut()),
        readers: AtomicUsize::new(0),
    }
}; 32];
static IDS: AtomicI64 = AtomicI64::new(1);
fn retire(slot: usize) {
    let s = &ENGINES[slot];
    let old = s.control.swap(ptr::null_mut(), Ordering::SeqCst);
    while s.readers.load(Ordering::SeqCst) != 0 {
        std::thread::yield_now();
    }
    // SAFETY: unpublishing precedes the reader-zero check; new readers can only
    // see null/a new allocation, and all readers of old have completed.
    if !old.is_null() {
        unsafe {
            drop(Box::from_raw(old));
        }
    }
}

struct Protector {
    object: GlobalRef,
    method: JMethodID,
}
impl Protector {
    fn protect(&self, env: &mut JNIEnv, fd: RawFd) -> bool {
        // SAFETY: method and signature were checked on the calling JVM thread;
        // GlobalRef keeps its class/object alive through the worker's last call.
        let result = unsafe {
            env.call_method_unchecked(
                self.object.as_obj(),
                self.method,
                ReturnType::Primitive(Primitive::Boolean),
                &[jvalue { i: fd }],
            )
        };
        let ok = result.ok().and_then(|v| v.z().ok()).unwrap_or(false);
        if env.exception_check().unwrap_or(true) {
            let _ = env.exception_clear();
            return false;
        }
        ok
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeStartVpnEngine(
    env: JNIEnv,
    _this: JObject,
    protector: JObject,
    tun_fd: jint,
    port: jint,
) -> jlong {
    jni_guard(0, || start_vpn_engine(env, protector, tun_fd, port))
}

fn start_vpn_engine(mut env: JNIEnv, protector: JObject, tun_fd: jint, port: jint) -> jlong {
    if tun_fd < 0 {
        return 0;
    }
    // Nonblocking BEFORE SourceFd registration; TUN draining may never block Poll.
    let flags = unsafe { libc::fcntl(tun_fd, libc::F_GETFL) };
    if flags < 0 {
        return 0;
    }
    // SAFETY: F_GETFL validated the caller's exclusively transferred descriptor.
    let tun = unsafe { OwnedFd::from_raw_fd(tun_fd) };
    if unsafe { libc::fcntl(tun_fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
        || !(1..=65535).contains(&port)
    {
        return 0;
    }
    let setup = (|| -> jni::errors::Result<_> {
        let jvm = env.get_java_vm()?;
        let class = env.get_object_class(&protector)?;
        let method = env.get_method_id(class, "protectFd", "(I)Z")?;
        let object = env.new_global_ref(protector)?;
        Ok((jvm, Protector { object, method }))
    })();
    let Ok((jvm, protector)) = setup else {
        let _ = env.exception_clear();
        return 0;
    };
    let Ok(poll) = Poll::new() else {
        return 0;
    };
    if poll
        .registry()
        .register(&mut SourceFd(&tun_fd), TUN, Interest::READABLE)
        .is_err()
    {
        return 0;
    }
    let Ok(waker) = Waker::new(poll.registry(), WAKE).map(Arc::new) else {
        return 0;
    };
    let stop = Arc::new(AtomicBool::new(false));
    let id = IDS.fetch_add(1, Ordering::Relaxed);
    if id <= 0 {
        return 0;
    }
    let control = Box::into_raw(Box::new(Control {
        id,
        stop: stop.clone(),
        waker: waker.clone(),
    }));
    let slot = ENGINES.iter().position(|s| {
        s.control
            .compare_exchange(ptr::null_mut(), control, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    });
    let Some(slot) = slot else {
        unsafe {
            drop(Box::from_raw(control));
        }
        return 0;
    };
    let (ready, startup) = std::sync::mpsc::sync_channel(1);
    let spawned = std::thread::Builder::new()
        .name("t4xsuite-vpn-rust".into())
        .spawn(move || {
            run_worker(jvm, protector, tun, poll, port as u16, stop, waker, ready);
            retire(slot);
        });
    if spawned.is_err() {
        retire(slot);
        return 0;
    }
    if startup.recv().unwrap_or(false) {
        id
    } else {
        0
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeStopVpnEngine(
    _env: JNIEnv,
    _this: JObject,
    handle: jlong,
) {
    jni_guard((), || stop_vpn_engine(handle))
}

fn stop_vpn_engine(handle: jlong) {
    // No join, socket disposal, JVM callback, or worker completion wait on this caller.
    for slot in &ENGINES {
        slot.readers.fetch_add(1, Ordering::SeqCst);
        let ptr = slot.control.load(Ordering::SeqCst);
        // SAFETY: this reader pins any published Control until its final access.
        if let Some(control) = unsafe { ptr.as_ref() } {
            if control.id == handle {
                control.stop.store(true, Ordering::Release);
                let _ = control.waker.wake();
            }
        }
        slot.readers.fetch_sub(1, Ordering::SeqCst);
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeIsVpnEngineRunning(
    _env: JNIEnv,
    _this: JObject,
    handle: jlong,
) -> jboolean {
    jni_guard(0, || is_vpn_engine_running(handle))
}

fn is_vpn_engine_running(handle: jlong) -> jboolean {
    let mut running = false;
    for slot in &ENGINES {
        slot.readers.fetch_add(1, Ordering::SeqCst);
        let ptr = slot.control.load(Ordering::SeqCst);
        // SAFETY: same hazard-reader protocol as stop; no JNI refs are accessed.
        if let Some(control) = unsafe { ptr.as_ref() } {
            running |= control.id == handle && !control.stop.load(Ordering::Acquire);
        }
        slot.readers.fetch_sub(1, Ordering::SeqCst);
    }
    jboolean::from(running)
}

#[allow(clippy::too_many_arguments)]
fn run_worker(
    jvm: JavaVM,
    protector: Protector,
    tun: OwnedFd,
    poll: Poll,
    port: u16,
    stop: Arc<AtomicBool>,
    _waker: Arc<Waker>,
    ready: std::sync::mpsc::SyncSender<bool>,
) {
    let Ok(mut env) = jvm.attach_current_thread_as_daemon() else {
        drop(tun);
        drop(protector);
        let _ = ready.send(false);
        return;
    };
    let mut engine = Engine::new(tun.as_raw_fd(), poll, port);
    let _ = ready.send(true);
    engine.run(&mut env, &protector, &stop);
    // Socket maps MUST die before TUN; the GlobalRef dies while still attached.
    drop(engine);
    drop(tun);
    drop(protector);
    // Daemon attachment is detached by jni's thread-local guard on pthread exit.
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
struct Tuple {
    src: u32,
    dst: u32,
    sport: u16,
    dport: u16,
}
impl Tuple {
    fn remote(self) -> SocketAddr {
        SocketAddrV4::new(Ipv4Addr::from(self.dst), self.dport).into()
    }
}
fn u16_at(b: &[u8], p: usize) -> u16 {
    b.get(p..p + 2)
        .map(|v| u16::from_be_bytes([v[0], v[1]]))
        .unwrap_or(0)
}
fn u32_at(b: &[u8], p: usize) -> u32 {
    b.get(p..p + 4)
        .map(|v| u32::from_be_bytes([v[0], v[1], v[2], v[3]]))
        .unwrap_or(0)
}
fn put16(b: &mut [u8], p: usize, n: u16) {
    if let Some(v) = b.get_mut(p..p + 2) {
        v.copy_from_slice(&n.to_be_bytes());
    }
}
fn put32(b: &mut [u8], p: usize, n: u32) {
    if let Some(v) = b.get_mut(p..p + 4) {
        v.copy_from_slice(&n.to_be_bytes());
    }
}
fn sum(b: &[u8]) -> u32 {
    b.chunks(2)
        .map(|v| ((v[0] as u32) << 8) | u32::from(*v.get(1).unwrap_or(&0)))
        .sum()
}
fn finish_sum(mut n: u32) -> u16 {
    while n > 65535 {
        n = (n & 65535) + (n >> 16);
    }
    !(n as u16)
}
fn checksum(b: &[u8]) -> u16 {
    finish_sum(sum(b))
}
fn transport_sum(src: u32, dst: u32, proto: u8, len: usize) -> u32 {
    (src >> 16) + (src & 65535) + (dst >> 16) + (dst & 65535) + proto as u32 + len as u32
}

/// Stateless refusal only: extension headers and all other IPv6 traffic are dropped.
pub(crate) fn reject_ipv6(packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() < 40 || packet[0] >> 4 != 6 {
        return None;
    }
    let n = 40 + usize::from(u16_at(packet, 4));
    let original = packet.get(..n)?;
    let segment = original.get(40..)?;
    let (proto, payload, field) = match packet[6] {
        6 if segment.len() >= 20
            && segment[13] & (SYN | ACK) == SYN
            && (segment[12] >> 4) >= 5
            && usize::from(segment[12] >> 4) * 4 <= segment.len() =>
        {
            let mut tcp = vec![0; 20];
            put16(&mut tcp, 0, u16_at(segment, 2));
            put16(&mut tcp, 2, u16_at(segment, 0));
            put32(&mut tcp, 8, u32_at(segment, 4).wrapping_add(1));
            tcp[12] = 0x50;
            tcp[13] = RST | ACK;
            (6, tcp, 16)
        }
        17 if segment.len() >= 8
            && usize::from(u16_at(segment, 4)) >= 8
            && usize::from(u16_at(segment, 4)) <= segment.len() =>
        {
            let mut icmp = vec![1, 4, 0, 0, 0, 0, 0, 0];
            icmp.extend_from_slice(&original[..n.min(1280 - 48)]);
            (58, icmp, 2)
        }
        _ => return None,
    };
    let mut reply = vec![0; 40];
    reply[0] = 0x60;
    put16(&mut reply, 4, payload.len() as u16);
    reply[6] = proto;
    reply[7] = 64;
    reply[8..24].copy_from_slice(&packet[24..40]);
    reply[24..40].copy_from_slice(&packet[8..24]);
    let c =
        finish_sum(sum(&reply[8..40]) + payload.len() as u32 + u32::from(proto) + sum(&payload));
    reply.extend_from_slice(&payload);
    put16(&mut reply, 40 + field, c);
    Some(reply)
}
fn before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}
fn after(a: u32, b: u32) -> bool {
    before(b, a)
}

struct Ip<'a> {
    tuple: Tuple,
    proto: u8,
    header: usize,
    packet: &'a [u8],
    segment: &'a [u8],
}
fn parse_ip(b: &[u8]) -> Option<Ip<'_>> {
    if b.len() < 20 || b[0] >> 4 != 4 {
        return None;
    }
    let h = (b[0] & 15) as usize * 4;
    let n = u16_at(b, 2) as usize;
    if h < 20 || n < h || n > b.len() || u16_at(b, 6) & 0x3fff != 0 || checksum(b.get(..h)?) != 0 {
        return None;
    }
    let proto = b[9];
    let s = b.get(h..n)?;
    if s.len() < if proto == 6 { 20 } else { 8 } {
        return None;
    }
    let tuple = Tuple {
        src: u32_at(b, 12),
        dst: u32_at(b, 16),
        sport: u16_at(s, 0),
        dport: u16_at(s, 2),
    };
    if proto == 6 {
        let th = (s[12] >> 4) as usize * 4;
        if th < 20
            || th > s.len()
            || finish_sum(transport_sum(tuple.src, tuple.dst, proto, s.len()) + sum(s)) != 0
        {
            return None;
        }
    } else if proto == 17 {
        if u16_at(s, 4) as usize != s.len()
            || (u16_at(s, 6) != 0
                && finish_sum(transport_sum(tuple.src, tuple.dst, proto, s.len()) + sum(s)) != 0)
        {
            return None;
        }
    } else {
        return None;
    }
    Some(Ip {
        tuple,
        proto,
        header: h,
        packet: &b[..n],
        segment: s,
    })
}

#[derive(Clone)]
struct Chunk {
    bytes: Arc<Vec<u8>>,
    start: usize,
    end: usize,
    credit: usize,
}
impl Chunk {
    fn new(bytes: Vec<u8>, credit: usize) -> Self {
        let end = bytes.len();
        Self {
            bytes: Arc::new(bytes),
            start: 0,
            end,
            credit,
        }
    }
    fn slice(&self) -> &[u8] {
        self.bytes.get(self.start..self.end).unwrap_or(&[])
    }
    fn len(&self) -> usize {
        self.end.saturating_sub(self.start)
    }
    fn prefix(&mut self, n: usize) -> Self {
        let end = (self.start + n).min(self.end);
        let part = Self {
            bytes: self.bytes.clone(),
            start: self.start,
            end,
            credit: 0,
        };
        self.start = end;
        part
    }
}
struct QueuedPacket {
    header: Vec<u8>,
    payload: Chunk,
}
struct TunWriter {
    fd: RawFd,
    pending: VecDeque<QueuedPacket>,
    bytes: usize,
    failed: bool,
}
impl TunWriter {
    fn new(fd: RawFd) -> Self {
        Self {
            fd,
            pending: VecDeque::new(),
            bytes: 0,
            failed: false,
        }
    }
    fn write(&self, header: &[u8], payload: &[u8]) -> io::Result<()> {
        let iov = [
            libc::iovec {
                iov_base: header.as_ptr() as *mut _,
                iov_len: header.len(),
            },
            libc::iovec {
                iov_base: payload.as_ptr() as *mut _,
                iov_len: payload.len(),
            },
        ];
        loop {
            // SAFETY: immutable slices remain live for the synchronous writev syscall.
            let n = unsafe { libc::writev(self.fd, iov.as_ptr(), 2) };
            if n >= 0 {
                return if n as usize == header.len() + payload.len() {
                    Ok(())
                } else {
                    Err(io::ErrorKind::WriteZero.into())
                };
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }
    fn emit(&mut self, header: &[u8], payload: Chunk) {
        if self.pending.is_empty() {
            match self.write(header, payload.slice()) {
                Ok(()) => return,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => {
                    self.failed = true;
                    return;
                }
            }
        }
        let n = header.len() + payload.len();
        if self.bytes + n > 1024 * 1024 || self.pending.len() >= 1024 {
            // Tail-drop under backpressure; TCP's outstanding queue retains retries.
            return;
        }
        self.bytes += n;
        self.pending.push_back(QueuedPacket {
            header: header.to_vec(),
            payload,
        });
    }
    fn flush(&mut self) {
        while let Some(p) = self.pending.front() {
            match self.write(&p.header, p.payload.slice()) {
                Ok(()) => {
                    self.bytes -= p.header.len() + p.payload.len();
                    self.pending.pop_front();
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    self.failed = true;
                    break;
                }
            }
        }
    }
    fn ip_header(t: Tuple, proto: u8, n: usize) -> [u8; 20] {
        let mut h = [0; 20];
        h[0] = 0x45;
        put16(&mut h, 2, n as u16);
        h[8] = 64;
        h[9] = proto;
        put32(&mut h, 12, t.dst);
        put32(&mut h, 16, t.src);
        let c = checksum(&h);
        put16(&mut h, 10, c);
        h
    }
    fn udp(&mut self, t: Tuple, payload: Chunk) {
        if payload.len() > 65507 {
            return;
        }
        let mut h = [0; 28];
        h[..20].copy_from_slice(&Self::ip_header(t, 17, 28 + payload.len()));
        put16(&mut h, 20, t.dport);
        put16(&mut h, 22, t.sport);
        put16(&mut h, 24, (8 + payload.len()) as u16);
        let c = finish_sum(
            transport_sum(t.dst, t.src, 17, 8 + payload.len())
                + sum(&h[20..])
                + sum(payload.slice()),
        );
        put16(&mut h, 26, if c == 0 { 65535 } else { c });
        self.emit(&h, payload);
    }
    #[allow(clippy::too_many_arguments)]
    fn tcp(
        &mut self,
        t: Tuple,
        seq: u32,
        ack: u32,
        flags: u8,
        win: u16,
        scaled: bool,
        payload: Chunk,
    ) {
        let th = if flags & SYN != 0 {
            if scaled {
                28
            } else {
                24
            }
        } else {
            20
        };
        let mut h = [0; 48];
        h[..20].copy_from_slice(&Self::ip_header(t, 6, 20 + th + payload.len()));
        put16(&mut h, 20, t.dport);
        put16(&mut h, 22, t.sport);
        put32(&mut h, 24, seq);
        put32(&mut h, 28, ack);
        h[32] = ((th / 4) << 4) as u8;
        h[33] = flags;
        put16(&mut h, 34, win);
        if flags & SYN != 0 {
            h[40..44].copy_from_slice(&[2, 4, 5, 120]);
            if scaled {
                h[44..48].copy_from_slice(&[1, 3, 3, 2]);
            }
        }
        let c = finish_sum(
            transport_sum(t.dst, t.src, 6, th + payload.len())
                + sum(&h[20..20 + th])
                + sum(payload.slice()),
        );
        put16(&mut h, 36, c);
        self.emit(&h[..20 + th], payload);
    }
    fn icmp(&mut self, ip: &Ip<'_>) {
        let mut h = Vec::from(Self::ip_header(ip.tuple, 1, 28 + ip.header + 8));
        h.extend_from_slice(&[3, 3, 0, 0, 0, 0, 0, 0]);
        h.extend_from_slice(&ip.packet[..ip.header + 8]);
        let c = checksum(&h[20..]);
        put16(&mut h, 22, c);
        self.emit(&h, empty());
    }
}
fn empty() -> Chunk {
    Chunk::new(Vec::new(), 0)
}

#[derive(Default)]
struct FakeDns {
    names: HashMap<String, u32>,
    ips: HashMap<u32, String>,
}
impl FakeDns {
    fn answer(&mut self, q: &[u8]) -> Option<Vec<u8>> {
        if q.len() < 17 || u16_at(q, 2) & 0xf800 != 0 || u16_at(q, 4) != 1 {
            return None;
        }
        let mut p = 12;
        let mut labels = Vec::new();
        loop {
            let n = *q.get(p)? as usize;
            p += 1;
            if n == 0 {
                break;
            }
            if n > 63 {
                return None;
            }
            let label = q.get(p..p + n)?;
            if !label
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_')
            {
                return None;
            }
            labels.push(std::str::from_utf8(label).ok()?.to_ascii_lowercase());
            p += n;
        }
        let name = labels.join(".");
        if name.is_empty() || name.len() > 253 || p + 4 > q.len() {
            return None;
        }
        let kind = u16_at(q, p);
        let class = u16_at(q, p + 2);
        p += 4;
        let mut code = if name == "use-application-dns.net" {
            3
        } else if class != 1 {
            5
        } else {
            0
        };
        let mut address = None;
        if code == 0 && kind == 1 {
            address = self.names.get(&name).copied();
            if address.is_none() && valid_host(&name) && self.names.len() < 16_384 {
                // Same unsigned Java String hash + linear probing as the fallback.
                let hash = name
                    .bytes()
                    .fold(0u32, |h, c| h.wrapping_mul(31).wrapping_add(c as u32));
                let count = 0xc613fffe - 0xc612000a + 1;
                let mut slot = hash % count;
                for _ in 0..16_385 {
                    let ip = 0xc612000a + slot;
                    if let std::collections::hash_map::Entry::Vacant(entry) = self.ips.entry(ip) {
                        entry.insert(name.clone());
                        self.names.insert(name.clone(), ip);
                        address = Some(ip);
                        break;
                    }
                    slot = (slot + 1) % count;
                }
            }
            if address.is_none() {
                code = 2;
            }
        }
        let mut r = vec![0; p];
        r[..2].copy_from_slice(&q[..2]);
        put16(&mut r, 2, 0x8580 | code);
        put16(&mut r, 4, 1);
        put16(&mut r, 6, u16::from(address.is_some()));
        r[12..p].copy_from_slice(&q[12..p]);
        if let Some(ip) = address {
            r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            r.extend_from_slice(&ip.to_be_bytes());
        }
        Some(r)
    }
}

struct Sent {
    seq: u32,
    flags: u8,
    data: Chunk,
    at: Instant,
    retries: u8,
}
impl Sent {
    fn len(&self) -> u32 {
        self.data.len() as u32 + u32::from(self.flags & (SYN | FIN) != 0)
    }
}
struct Received {
    seq: u32,
    data: Chunk,
    fin: bool,
}
#[derive(PartialEq)]
enum Phase {
    Classify,
    ConnectHeader,
    Relay,
}
struct TcpFlow {
    tuple: Tuple,
    token: Token,
    socket: Option<TcpStream>,
    registered: bool,
    connected: bool,
    phase: Phase,
    initial: Vec<u8>,
    connect_header: Vec<u8>,
    outbound: VecDeque<Chunk>,
    recv_next: u32,
    send_una: u32,
    send_next: u32,
    window: usize,
    scale: Option<u8>,
    mss: usize,
    dup_acks: u8,
    receive_buffered: usize,
    advertised: usize,
    pending: VecDeque<Chunk>,
    pending_bytes: usize,
    outstanding: VecDeque<Sent>,
    ooo: Vec<Received>,
    ooo_bytes: usize,
    client_fin: bool,
    output_fin: bool,
    eof: bool,
    fin_at: Option<Instant>,
    last: Instant,
    deadline: Instant,
    probe: Instant,
    dead: bool,
}
impl TcpFlow {
    fn new(t: Tuple, token: Token, s: &[u8]) -> Self {
        let now = Instant::now();
        let mut random = [0u8; 4];
        // getrandom is nonblocking on Android API 29+/Linux; failure mixes monotonic
        // session/token state rather than panicking. No packet data is used as an ISN.
        let n = unsafe {
            libc::getrandom(
                random.as_mut_ptr().cast(),
                random.len(),
                libc::GRND_NONBLOCK,
            )
        };
        let seq = if n == 4 {
            u32::from_ne_bytes(random)
        } else {
            (token.0 as u32).wrapping_mul(2654435761)
        };
        let mut f = Self {
            tuple: t,
            token,
            socket: None,
            registered: false,
            connected: false,
            phase: Phase::Classify,
            initial: Vec::new(),
            connect_header: Vec::new(),
            outbound: VecDeque::new(),
            recv_next: u32_at(s, 4).wrapping_add(1),
            send_una: seq,
            send_next: seq.wrapping_add(1),
            window: u16_at(s, 14) as usize,
            scale: None,
            mss: MSS,
            dup_acks: 0,
            receive_buffered: 0,
            advertised: 65535,
            pending: VecDeque::new(),
            pending_bytes: 0,
            outstanding: VecDeque::new(),
            ooo: Vec::new(),
            ooo_bytes: 0,
            client_fin: false,
            output_fin: false,
            eof: false,
            fin_at: None,
            last: now,
            deadline: now + Duration::from_secs(5),
            probe: now,
            dead: false,
        };
        let mut p = 20;
        let h = (s[12] >> 4) as usize * 4;
        while p < h {
            let k = s[p];
            if k == 0 {
                break;
            }
            if k == 1 {
                p += 1;
                continue;
            }
            let n = *s.get(p + 1).unwrap_or(&0) as usize;
            if n < 2 || p + n > h {
                break;
            }
            if k == 2 && n == 4 {
                f.mss = (u16_at(s, p + 2) as usize).clamp(1, MSS);
            }
            if k == 3 && n == 3 {
                f.scale = Some(s[p + 2].min(14));
            }
            p += n;
        }
        f.outstanding.push_back(Sent {
            seq,
            flags: SYN | ACK,
            data: empty(),
            at: now,
            retries: 0,
        });
        f
    }
    fn receive_window(&self) -> usize {
        CAP.saturating_sub(self.receive_buffered + self.ooo_bytes)
            .min(if self.scale.is_some() { CAP } else { 65535 })
    }
    fn emit(&mut self, writer: &mut TunWriter, seq: u32, flags: u8, data: Chunk) {
        self.advertised = self.receive_window();
        let win = if flags & SYN == 0 && self.scale.is_some() {
            self.advertised >> 2
        } else {
            self.advertised
        };
        writer.tcp(
            self.tuple,
            seq,
            self.recv_next,
            flags,
            win.min(65535) as u16,
            self.scale.is_some(),
            data,
        );
    }
    fn ack(&mut self, w: &mut TunWriter) {
        self.emit(w, self.send_next, ACK, empty());
    }
    fn abort(&mut self, w: &mut TunWriter) {
        self.socket.take();
        self.registered = false;
        self.outbound.clear();
        self.initial.clear();
        self.receive_buffered = 0;
        // EOF is terminal: retain response queues/FIN through late write/shutdown errors.
        if !self.eof {
            self.emit(w, self.send_next, RST | ACK, empty());
            self.dead = true;
        }
    }
    fn outstanding_len(&self) -> usize {
        self.send_next.wrapping_sub(self.send_una) as usize
    }
    fn allowance(&self) -> usize {
        CAP.saturating_sub(self.pending_bytes + self.outstanding_len())
            .min(
                self.window
                    .saturating_sub(self.pending_bytes + self.outstanding_len()),
            )
    }
    fn flush(&mut self, w: &mut TunWriter, now: Instant) {
        while !self.pending.is_empty() {
            let available = self.window.saturating_sub(self.outstanding_len());
            if available == 0 {
                break;
            }
            let Some(front) = self.pending.front_mut() else {
                break;
            };
            let n = front.len().min(self.mss).min(available);
            let data = front.prefix(n);
            if front.len() == 0 {
                self.pending.pop_front();
            }
            self.pending_bytes -= n;
            let seq = self.send_next;
            self.send_next = seq.wrapping_add(n as u32);
            self.emit(w, seq, ACK | 8, data.clone());
            self.outstanding.push_back(Sent {
                seq,
                flags: ACK | 8,
                data,
                at: now,
                retries: 0,
            });
        }
        if self.eof
            && self.pending.is_empty()
            && self.fin_at.is_none()
            && self.window > self.outstanding_len()
        {
            let seq = self.send_next;
            self.send_next = seq.wrapping_add(1);
            self.fin_at = Some(now);
            self.emit(w, seq, FIN | ACK, empty());
            self.outstanding.push_back(Sent {
                seq,
                flags: FIN | ACK,
                data: empty(),
                at: now,
                retries: 0,
            });
        }
    }
    fn acknowledge(&mut self, ack: u32) {
        if after(ack, self.send_una) {
            self.send_una = ack;
            self.dup_acks = 0;
        }
        while let Some(s) = self.outstanding.front_mut() {
            if !before(ack, s.seq.wrapping_add(s.len())) {
                self.outstanding.pop_front();
                continue;
            }
            if after(ack, s.seq) && s.data.len() > 0 {
                let consumed = ack.wrapping_sub(s.seq) as usize;
                s.data.start = (s.data.start + consumed).min(s.data.end);
                s.seq = ack;
            }
            break;
        }
    }
    fn retry(&mut self, w: &mut TunWriter, now: Instant, timed: bool) {
        let Some(s) = self.outstanding.front_mut() else {
            return;
        };
        if timed && now.duration_since(s.at) < Duration::from_secs(1) {
            return;
        }
        if timed && s.retries >= 5 {
            if !self.eof {
                self.abort(w);
            }
            return;
        }
        if timed {
            s.retries += 1;
        }
        s.at = now;
        let seq = s.seq;
        let flags = s.flags;
        let data = s.data.clone();
        self.emit(w, seq, flags, data);
    }
    fn receive(&mut self, mut seg: Received) {
        if before(seg.seq, self.recv_next) {
            let trim = self.recv_next.wrapping_sub(seg.seq) as usize;
            if trim > seg.data.len() || (trim == seg.data.len() && !seg.fin) {
                return;
            }
            seg.data.start += trim;
            seg.seq = self.recv_next;
        }
        if seg.seq == self.recv_next {
            let n = seg.data.len();
            seg.data.credit = n;
            self.recv_next = self.recv_next.wrapping_add(n as u32);
            self.receive_buffered += n;
            if n > 0 {
                if self.phase == Phase::Classify {
                    if self.initial.capacity() == 0 {
                        self.initial.reserve(4096);
                        // Start assembly on first payload, not SYN (a browser may delay TLS).
                        self.deadline = self.last + HELLO_WAIT;
                    }
                    let prefix = n.min(HELLO_CAP.saturating_sub(self.initial.len()));
                    self.initial.extend_from_slice(&seg.data.slice()[..prefix]);
                    if prefix < n {
                        seg.data.start += prefix;
                        seg.data.credit = n - prefix;
                        self.outbound.push_back(seg.data);
                    }
                } else {
                    self.outbound.push_back(seg.data);
                }
            }
            if seg.fin {
                self.recv_next = self.recv_next.wrapping_add(1);
                self.client_fin = true;
            }
        }
    }
    fn packet(&mut self, s: &[u8], w: &mut TunWriter) {
        let flags = s[13];
        let seq = u32_at(s, 4);
        let ack = u32_at(s, 8);
        let payload = &s[(s[12] >> 4) as usize * 4..];
        self.last = Instant::now();
        if flags & RST != 0 {
            self.dead = true;
            return;
        }
        if flags & SYN != 0 {
            if self.outstanding.front().is_some_and(|s| s.flags & SYN != 0) {
                self.retry(w, self.last, false);
            }
            return;
        }
        if flags & ACK != 0 {
            if after(ack, self.send_next) {
                self.ack(w);
                return;
            }
            if !before(ack, self.send_una) {
                let win =
                    ((u16_at(s, 14) as usize) << self.scale.unwrap_or(0)).min(2 * 1024 * 1024);
                if ack == self.send_una
                    && payload.is_empty()
                    && flags & FIN == 0
                    && win == self.window
                    && !self.outstanding.is_empty()
                {
                    self.dup_acks = self.dup_acks.saturating_add(1);
                    if self.dup_acks == 3 {
                        self.retry(w, self.last, false);
                    }
                } else {
                    self.dup_acks = 0;
                }
                self.window = win;
                self.acknowledge(ack);
            }
        }
        if !payload.is_empty() || flags & FIN != 0 {
            if !self.client_fin {
                let trim = if before(seq, self.recv_next) {
                    self.recv_next.wrapping_sub(seq) as usize
                } else {
                    0
                };
                if trim <= payload.len() && (trim < payload.len() || flags & FIN != 0) {
                    let data = &payload[trim..];
                    let start = seq.wrapping_add(trim as u32);
                    if data.len() <= CAP.saturating_sub(self.receive_buffered + self.ooo_bytes) {
                        let r = Received {
                            seq: start,
                            data: Chunk::new(data.to_vec(), data.len()),
                            fin: flags & FIN != 0,
                        };
                        if start == self.recv_next {
                            self.receive(r);
                            while !self.client_fin {
                                let next =
                                    self.ooo.iter().position(|x| !after(x.seq, self.recv_next));
                                let Some(i) = next else {
                                    break;
                                };
                                let r = self.ooo.remove(i);
                                self.ooo_bytes -= r.data.len();
                                self.receive(r);
                            }
                            if self.client_fin {
                                self.ooo.clear();
                                self.ooo_bytes = 0;
                            }
                        } else if after(start, self.recv_next)
                            && self.ooo.len() < 16
                            && self.ooo_bytes + data.len() <= 32768
                            && !self
                                .ooo
                                .iter()
                                .any(|x| x.seq == start && x.data.slice() == data && x.fin == r.fin)
                        {
                            self.ooo_bytes += data.len();
                            self.ooo.push(r);
                        }
                    }
                }
            }
            self.ack(w); // Cumulative ACK before any upstream delivery.
        }
        self.flush(w, self.last);
    }
    fn route(
        &mut self,
        dns: &FakeDns,
        port: u16,
        env: &mut JNIEnv,
        protector: &Protector,
        force: bool,
    ) -> io::Result<()> {
        if self.phase != Phase::Classify {
            return Ok(());
        }
        let b = &self.initial;
        if b.is_empty() && !force {
            return Ok(());
        }
        let mapped = dns.ips.get(&self.tuple.dst);
        let mut host = mapped
            .cloned()
            .unwrap_or_else(|| Ipv4Addr::from(self.tuple.dst).to_string());
        let tls_prefix = tls_prefix(b);
        let tls = tls_prefix || self.tuple.dport == 443;
        let mut replacement = None;
        let mut http = false;
        if tls_prefix {
            let (complete, sni) = inspect_sni(b);
            if !complete && !force {
                return Ok(());
            }
            if let Some(sni) = sni.filter(|_| mapped.is_none()) {
                host = sni;
            }
        } else if !tls {
            const METHODS: [&[u8]; 8] = [
                b"GET ",
                b"POST ",
                b"PUT ",
                b"DELETE ",
                b"HEAD ",
                b"OPTIONS ",
                b"PATCH ",
                b"TRACE ",
            ];
            http = METHODS.iter().any(|m| b.starts_with(m));
            if !http && !force && METHODS.iter().any(|m| m.starts_with(b)) {
                return Ok(());
            }
            if http {
                let header_end = b.windows(4).position(|v| v == b"\r\n\r\n");
                if header_end.is_none() && !force {
                    return Ok(());
                }
                let line_end = b
                    .windows(2)
                    .position(|v| v == b"\r\n")
                    .ok_or(io::ErrorKind::InvalidData)?;
                let text = std::str::from_utf8(&b[..header_end.unwrap_or(line_end)])
                    .map_err(|_| io::ErrorKind::InvalidData)?;
                if mapped.is_none() {
                    if let Some(value) = text.split("\r\n").skip(1).find_map(|line| {
                        line.split_once(':')
                            .filter(|(k, _)| k.eq_ignore_ascii_case("Host"))
                            .map(|(_, v)| v.trim())
                    }) {
                        host = value.split(':').next().unwrap_or("").to_owned();
                    }
                }
                let line: Vec<_> = text.split("\r\n").next().unwrap_or("").split(' ').collect();
                if line.len() != 3 {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                if line[1].starts_with('/') {
                    let mut rewritten = format!(
                        "{} http://{}:{}{} {}",
                        line[0], host, self.tuple.dport, line[1], line[2]
                    )
                    .into_bytes();
                    rewritten.extend_from_slice(&b[line_end..]);
                    replacement = Some(rewritten);
                }
            }
        }
        if !valid_host(&host) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // Fake addresses must never escape into a direct protected Internet route.
        if !tls && !http && self.tuple.dst >> 17 == 0xc6120000u32 >> 17 {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        let remote = if tls || http {
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, port).into()
        } else {
            self.tuple.remote()
        };
        let socket = protected_socket(env, protector, Type::STREAM, Protocol::TCP)?;
        let _ = socket.set_nodelay(true);
        let connected = match socket.connect(&remote.into()) {
            Ok(()) => true,
            Err(e)
                if e.raw_os_error() == Some(libc::EINPROGRESS)
                    || e.kind() == io::ErrorKind::WouldBlock =>
            {
                false
            }
            Err(e) => return Err(e),
        };
        self.socket = Some(TcpStream::from_std(socket.into()));
        self.connected = connected;
        let credit = self.initial.len();
        let payload = replacement.unwrap_or_else(|| std::mem::take(&mut self.initial));
        self.initial = Vec::new();
        // Prefix must precede any tail buffered at the classification cap.
        if !payload.is_empty() {
            self.outbound.push_front(Chunk::new(payload, credit));
        }
        if tls {
            self.phase = Phase::ConnectHeader;
            self.outbound.push_front(Chunk::new(
                format!(
                    "CONNECT {host}:{} HTTP/1.1\r\nHost: {host}:{}\r\n\r\n",
                    self.tuple.dport, self.tuple.dport
                )
                .into_bytes(),
                0,
            ));
        } else {
            self.phase = Phase::Relay;
        }
        self.deadline = Instant::now() + Duration::from_secs(8);
        Ok(())
    }
    fn io(&mut self, w: &mut TunWriter) -> io::Result<()> {
        if self.socket.is_none() {
            return Ok(());
        }
        if !self.connected {
            let Some(socket) = self.socket.as_ref() else {
                return Ok(());
            };
            if let Some(e) = socket.take_error()? {
                return Err(e);
            }
            match socket.peer_addr() {
                Ok(_) => self.connected = true,
                Err(e) if e.raw_os_error() == Some(libc::ENOTCONN) => return Ok(()),
                Err(e) => return Err(e),
            }
        }
        // First read: if EOF and a late write error are simultaneously ready,
        // observed EOF wins and queued response state remains terminal.
        while !self.eof && (self.phase == Phase::ConnectHeader || self.allowance() > 0) {
            let cap = if self.phase == Phase::ConnectHeader {
                8192
            } else {
                self.allowance().min(8192)
            };
            let mut bytes = vec![0; cap];
            let Some(socket) = self.socket.as_mut() else {
                break;
            };
            match socket.read(&mut bytes) {
                Ok(0) => {
                    if self.phase != Phase::Relay {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    self.eof = true;
                    self.last = Instant::now();
                    break;
                }
                Ok(n) => {
                    bytes.truncate(n);
                    self.last = Instant::now();
                    if self.phase == Phase::ConnectHeader {
                        // Parse incrementally, preserve prefetched tunnel bytes from this read.
                        let mut p = 0;
                        while p < n && self.phase == Phase::ConnectHeader {
                            if self.connect_header.len() >= 8192 {
                                return Err(io::ErrorKind::InvalidData.into());
                            }
                            self.connect_header.push(bytes[p]);
                            p += 1;
                            if self.connect_header.ends_with(b"\r\n\r\n") {
                                if !self.connect_header.starts_with(b"HTTP/1.1 200 ")
                                    && !self.connect_header.starts_with(b"HTTP/1.0 200 ")
                                {
                                    return Err(io::ErrorKind::PermissionDenied.into());
                                }
                                self.phase = Phase::Relay;
                                self.connect_header = Vec::new();
                            }
                        }
                        if p < n {
                            let mut data = Chunk::new(bytes, 0);
                            data.start = p;
                            self.pending_bytes += data.len();
                            self.pending.push_back(data);
                        }
                    } else {
                        self.pending_bytes += n;
                        self.pending.push_back(Chunk::new(bytes, 0));
                    }
                    self.flush(w, self.last);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        let old_window = self.receive_window();
        let mut budget = 65536;
        while let Some(front) = self.outbound.front_mut() {
            if budget == 0 || (self.phase == Phase::ConnectHeader && front.credit != 0) {
                break;
            }
            let Some(socket) = self.socket.as_mut() else {
                break;
            };
            match socket.write(&front.slice()[..front.len().min(budget)]) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => {
                    budget -= n;
                    front.start += n;
                    self.last = Instant::now();
                    if front.len() == 0 {
                        self.receive_buffered = self.receive_buffered.saturating_sub(front.credit);
                        self.outbound.pop_front();
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        if self.receive_window() > old_window
            && (self.receive_window().saturating_sub(self.advertised) >= MSS
                || self.advertised == 0)
        {
            self.ack(w);
        }
        if self.client_fin
            && self.outbound.is_empty()
            && self.phase == Phase::Relay
            && !self.output_fin
        {
            if let Some(socket) = self.socket.as_ref() {
                socket.shutdown(Shutdown::Write)?;
            }
            self.output_fin = true;
        }
        self.flush(w, Instant::now());
        if self.eof && self.output_fin {
            self.socket.take();
            self.registered = false;
        }
        Ok(())
    }
    fn interests(&mut self, registry: &Registry) -> io::Result<()> {
        let read = !self.eof && (self.phase == Phase::ConnectHeader || self.allowance() > 0);
        let write = !self.connected
            || self
                .outbound
                .front()
                .is_some_and(|c| self.phase == Phase::Relay || c.credit == 0);
        let interest = match (read, write) {
            (true, true) => Some(Interest::READABLE | Interest::WRITABLE),
            (true, false) => Some(Interest::READABLE),
            (false, true) => Some(Interest::WRITABLE),
            _ => None,
        };
        if let Some(s) = self.socket.as_mut() {
            if let Some(i) = interest {
                if self.registered {
                    registry.reregister(s, self.token, i)?;
                } else {
                    registry.register(s, self.token, i)?;
                    self.registered = true;
                }
            } else if self.registered {
                registry.deregister(s)?;
                self.registered = false;
            }
        }
        Ok(())
    }
    fn tick(&mut self, w: &mut TunWriter, now: Instant) {
        if let Some(at) = self.fin_at {
            if now.duration_since(at) >= Duration::from_secs(10) {
                self.dead = true;
                return;
            }
        } else if now.duration_since(self.last) >= Duration::from_secs(120) {
            self.abort(w);
            self.dead = true;
            return;
        }
        if self.phase != Phase::Classify
            && (!self.connected || self.phase == Phase::ConnectHeader)
            && now >= self.deadline
        {
            self.abort(w);
            return;
        }
        if self.window == 0 {
            if (!self.pending.is_empty()
                || !self.outstanding.is_empty()
                || (self.eof && self.fin_at.is_none()))
                && now.duration_since(self.probe) >= Duration::from_secs(1)
            {
                self.probe = now;
                self.emit(w, self.send_una.wrapping_sub(1), ACK, empty());
            }
        } else {
            self.retry(w, now, true);
        }
        self.flush(w, now);
    }
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}
fn tls_prefix(b: &[u8]) -> bool {
    b.first() == Some(&22)
        && (b.len() < 2 || b.get(1) == Some(&3))
        && (b.len() < 3 || b.get(2).is_some_and(|v| (1..=3).contains(v)))
}
fn inspect_sni(b: &[u8]) -> (bool, Option<String>) {
    fn parse(b: &[u8]) -> Option<String> {
        let mut p = 38; // handshake header, legacy_version and random
        p += 1 + *b.get(p)? as usize;
        let ciphers = u16_at(b, p) as usize;
        p += 2 + ciphers;
        p += 1 + *b.get(p)? as usize;
        let limit = p + 2 + u16_at(b, p) as usize;
        p += 2;
        if limit > b.len() {
            return None;
        }
        while p + 4 <= limit {
            let kind = u16_at(b, p);
            let n = u16_at(b, p + 2) as usize;
            p += 4;
            let extension = b.get(p..p + n)?;
            if p + n > limit {
                return None;
            }
            if kind == 0 && n >= 5 {
                let names_end = (2 + u16_at(extension, 0) as usize).min(n);
                let mut q = 2;
                while q + 3 <= names_end {
                    let name_type = extension[q];
                    let len = u16_at(extension, q + 1) as usize;
                    q += 3;
                    if q + len > names_end {
                        return None;
                    }
                    if name_type == 0 {
                        let host = std::str::from_utf8(extension.get(q..q + len)?)
                            .ok()?
                            .to_ascii_lowercase();
                        return valid_host(&host).then_some(host);
                    }
                    q += len;
                }
            }
            p += n;
        }
        None
    }
    fn hello_end(bytes: &[u8]) -> Option<usize> {
        let h = bytes.get(..4)?;
        Some(4 + ((h[1] as usize) << 16 | (h[2] as usize) << 8 | h[3] as usize))
    }
    let mut offset = 0;
    let mut assembled = Vec::new();
    while offset < b.len() {
        let Some(header) = b.get(offset..offset + 5) else {
            return (false, None);
        };
        let n = u16::from_be_bytes([header[3], header[4]]) as usize;
        if !tls_prefix(header) || n == 0 {
            return (true, None);
        }
        if offset + 5 + n > HELLO_CAP {
            return (b.len() >= HELLO_CAP, None);
        }
        offset += 5;
        let Some(record) = b.get(offset..offset + n) else {
            return (false, None);
        };
        offset += n;
        // Ordinary single-record ClientHellos are parsed without allocating.
        if assembled.is_empty() {
            if let Some(end) = hello_end(record) {
                if record[0] != 1 || end > 65535 {
                    return (true, None);
                }
                if end <= record.len() {
                    return (true, parse(&record[..end]));
                }
            }
        }
        if assembled.len() + n > HELLO_CAP {
            return (true, None);
        }
        assembled.extend_from_slice(record);
        if let Some(end) = hello_end(&assembled) {
            if assembled[0] != 1 || end > 65535 {
                return (true, None);
            }
            if end <= assembled.len() {
                return (true, parse(&assembled[..end]));
            }
        }
    }
    (false, None)
}
fn protected_socket(
    env: &mut JNIEnv,
    protector: &Protector,
    kind: Type,
    proto: Protocol,
) -> io::Result<Socket> {
    let socket = Socket::new(Domain::IPV4, kind, Some(proto))?;
    socket.set_nonblocking(true)?;
    if !protector.protect(env, socket.as_raw_fd()) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(socket)
}

struct UdpFlow {
    tuple: Tuple,
    token: Token,
    socket: UdpSocket,
    pending: VecDeque<Chunk>,
    bytes: usize,
    last: Instant,
}
impl UdpFlow {
    fn io(&mut self, w: &mut TunWriter, read: &mut [u8]) -> io::Result<()> {
        while let Some(c) = self.pending.front() {
            match self.socket.send(c.slice()) {
                Ok(n) if n == c.len() => {
                    self.bytes -= n;
                    self.pending.pop_front();
                    self.last = Instant::now();
                }
                Ok(_) => return Err(io::ErrorKind::WriteZero.into()),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        for _ in 0..64 {
            match self.socket.recv(read) {
                Ok(n) => {
                    self.last = Instant::now();
                    w.udp(self.tuple, Chunk::new(read[..n].to_vec(), 0));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

struct Engine {
    poll: Poll,
    writer: TunWriter,
    port: u16,
    dns: FakeDns,
    tcp: HashMap<Tuple, TcpFlow>,
    udp: HashMap<Tuple, UdpFlow>,
    tokens: HashMap<Token, (Tuple, bool)>,
    next: usize,
}
impl Engine {
    fn new(fd: RawFd, poll: Poll, port: u16) -> Self {
        Self {
            poll,
            writer: TunWriter::new(fd),
            port,
            dns: FakeDns::default(),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            tokens: HashMap::new(),
            next: 2,
        }
    }
    fn token(&mut self) -> Option<Token> {
        let t = Token(self.next);
        self.next = self.next.checked_add(1)?;
        Some(t)
    }
    fn run(&mut self, env: &mut JNIEnv, protector: &Protector, stop: &AtomicBool) {
        let mut events = Events::with_capacity(512);
        let mut packet = vec![0; 65535];
        let mut udp_read = vec![0; 65507];
        let mut maintenance = Instant::now();
        while !stop.load(Ordering::Acquire) && !self.writer.failed {
            let until_tick = Duration::from_secs(1).saturating_sub(maintenance.elapsed());
            let now = Instant::now();
            let until_hello = self
                .tcp
                .values()
                .filter(|f| f.phase == Phase::Classify && !f.initial.is_empty())
                .map(|f| f.deadline.saturating_duration_since(now))
                .min()
                .unwrap_or(until_tick);
            match self
                .poll
                .poll(&mut events, Some(until_tick.min(until_hello)))
            {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
            for event in &events {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                match event.token() {
                    WAKE => {}
                    TUN => {
                        if event.is_writable() {
                            self.writer.flush();
                        }
                        if event.is_readable() {
                            for _ in 0..256 {
                                if stop.load(Ordering::Acquire) {
                                    break;
                                }
                                let n = unsafe {
                                    libc::read(
                                        self.writer.fd,
                                        packet.as_mut_ptr().cast(),
                                        packet.len(),
                                    )
                                };
                                if n > 0 {
                                    self.packet(
                                        &packet[..n as usize],
                                        env,
                                        protector,
                                        &mut udp_read,
                                    );
                                } else if n == 0 {
                                    self.writer.failed = true;
                                    break;
                                } else {
                                    let e = io::Error::last_os_error();
                                    if e.kind() == io::ErrorKind::Interrupted {
                                        continue;
                                    }
                                    if e.kind() != io::ErrorKind::WouldBlock {
                                        self.writer.failed = true;
                                    }
                                    break;
                                }
                            }
                        }
                    }
                    token => {
                        if let Some(&(t, tcp)) = self.tokens.get(&token) {
                            if tcp {
                                self.pump_tcp(t, env, protector, false);
                            } else {
                                self.pump_udp(t, &mut udp_read);
                            }
                        }
                    }
                }
            }
            // Assembly deadlines must fire even with no further packets/readiness.
            let now = Instant::now();
            let due: Vec<_> = self
                .tcp
                .iter()
                .filter(|(_, f)| {
                    f.phase == Phase::Classify && !f.initial.is_empty() && now >= f.deadline
                })
                .map(|(t, _)| *t)
                .collect();
            for t in due {
                self.pump_tcp(t, env, protector, false);
            }
            if maintenance.elapsed() >= Duration::from_secs(1) {
                maintenance = Instant::now();
                let keys: Vec<_> = self.tcp.keys().copied().collect();
                for t in keys {
                    self.pump_tcp(t, env, protector, true);
                }
                self.expire_udp(maintenance);
            }
            self.writer.flush();
            let interest = if self.writer.pending.is_empty() {
                Interest::READABLE
            } else {
                Interest::READABLE | Interest::WRITABLE
            };
            if self
                .poll
                .registry()
                .reregister(&mut SourceFd(&self.writer.fd), TUN, interest)
                .is_err()
            {
                break;
            }
        }
        self.tcp.clear();
        self.udp.clear();
        self.tokens.clear();
    }
    fn expire_udp(&mut self, now: Instant) {
        self.udp.retain(|_, f| {
            if now.saturating_duration_since(f.last) >= Duration::from_secs(45) {
                self.tokens.remove(&f.token);
                false
            } else {
                true
            }
        });
    }
    fn pump_tcp(&mut self, t: Tuple, env: &mut JNIEnv, protector: &Protector, tick: bool) {
        let Some(mut f) = self.tcp.remove(&t) else {
            return;
        };
        if tick {
            f.tick(&mut self.writer, Instant::now());
        }
        let force = f.client_fin || f.initial.len() >= HELLO_CAP || Instant::now() >= f.deadline;
        if !f.dead
            && (f
                .route(&self.dns, self.port, env, protector, force)
                .and_then(|_| f.io(&mut self.writer))
                .and_then(|_| f.interests(self.poll.registry())))
            .is_err()
        {
            f.abort(&mut self.writer);
            f.flush(&mut self.writer, Instant::now());
        }
        self.retain_tcp(f);
    }
    fn retain_tcp(&mut self, f: TcpFlow) {
        // packet() ACKs the client FIN before pump_tcp reaches this cleanup.
        // Keep pre-FIN drains and an unacknowledged server FIN on their old timers.
        let closed = f.client_fin
            && f.eof
            && f.fin_at.is_some()
            && f.pending.is_empty()
            && f.outstanding.is_empty();
        if f.dead || closed {
            self.tokens.remove(&f.token);
        } else {
            self.tcp.insert(f.tuple, f);
        }
    }
    fn pump_udp(&mut self, t: Tuple, read: &mut [u8]) {
        let Some(mut f) = self.udp.remove(&t) else {
            return;
        };
        let i = if f.pending.is_empty() {
            Interest::READABLE
        } else {
            Interest::READABLE | Interest::WRITABLE
        };
        if f.io(&mut self.writer, read)
            .and_then(|_| {
                let interest = if f.pending.is_empty() {
                    Interest::READABLE
                } else {
                    i
                };
                self.poll
                    .registry()
                    .reregister(&mut f.socket, f.token, interest)
            })
            .is_ok()
        {
            self.udp.insert(t, f);
        } else {
            self.tokens.remove(&f.token);
        }
    }
    fn packet(
        &mut self,
        packet: &[u8],
        env: &mut JNIEnv,
        protector: &Protector,
        udp_read: &mut [u8],
    ) {
        if packet.first().is_some_and(|b| b >> 4 == 6) {
            if let Some(reply) = reject_ipv6(packet) {
                self.writer.emit(&reply, empty());
            }
            return;
        }
        let Some(ip) = parse_ip(packet) else {
            return;
        };
        let t = ip.tuple;
        let s = ip.segment;
        if ip.proto == 17 {
            if t.dport == 53 {
                if let Some(r) = self.dns.answer(&s[8..]) {
                    self.writer.udp(t, Chunk::new(r, 0));
                }
                return;
            }
            if t.dport == 443 {
                self.writer.icmp(&ip);
                return;
            }
            if !self.udp.contains_key(&t) {
                if self.udp.len() >= 256 || t.dst >> 17 == 0xc6120000u32 >> 17 {
                    return;
                }
                let Some(token) = self.token() else {
                    return;
                };
                let setup = (|| -> io::Result<_> {
                    let socket = protected_socket(env, protector, Type::DGRAM, Protocol::UDP)?;
                    socket.connect(&t.remote().into())?;
                    let mut socket = UdpSocket::from_std(socket.into());
                    self.poll
                        .registry()
                        .register(&mut socket, token, Interest::READABLE)?;
                    Ok(socket)
                })();
                let Ok(socket) = setup else {
                    return;
                };
                self.udp.insert(
                    t,
                    UdpFlow {
                        tuple: t,
                        token,
                        socket,
                        pending: VecDeque::new(),
                        bytes: 0,
                        last: Instant::now(),
                    },
                );
                self.tokens.insert(token, (t, false));
            }
            if let Some(f) = self.udp.get_mut(&t) {
                if f.pending.len() >= 64 || f.bytes + s.len() - 8 > CAP {
                    return;
                }
                f.bytes += s.len() - 8;
                f.pending.push_back(Chunk::new(s[8..].to_vec(), 0));
            }
            self.pump_udp(t, udp_read);
            return;
        }
        let flags = s[13];
        let seq = u32_at(s, 4);
        let ack = u32_at(s, 8);
        if t.dport == 853 && flags & SYN != 0 {
            self.writer
                .tcp(t, 0, seq.wrapping_add(1), RST | ACK, 0, false, empty());
            return;
        }
        if flags & RST != 0 {
            if let Some(f) = self.tcp.remove(&t) {
                self.tokens.remove(&f.token);
            }
            return;
        }
        if flags & (SYN | ACK) == SYN
            && self
                .tcp
                .get(&t)
                .is_some_and(|f| f.fin_at.is_some() || (f.client_fin && f.eof))
        {
            if let Some(f) = self.tcp.remove(&t) {
                self.tokens.remove(&f.token);
            }
        }
        if let Some(f) = self.tcp.get_mut(&t) {
            f.packet(s, &mut self.writer);
            self.pump_tcp(t, env, protector, false);
        } else if flags & (SYN | ACK) == SYN {
            if self.tcp.len() >= 256 {
                return;
            }
            let Some(token) = self.token() else {
                return;
            };
            let mut f = TcpFlow::new(t, token, s);
            f.emit(&mut self.writer, f.send_una, SYN | ACK, empty());
            self.tokens.insert(token, (t, true));
            self.tcp.insert(t, f);
        } else {
            let (seq_out, ack_out, flags_out) = if flags & ACK != 0 {
                (ack, 0, RST)
            } else {
                let n = s.len() - (s[12] >> 4) as usize * 4;
                (
                    0,
                    seq.wrapping_add(n as u32)
                        .wrapping_add(u32::from(flags & FIN != 0)),
                    RST | ACK,
                )
            };
            self.writer
                .tcp(t, seq_out, ack_out, flags_out, 0, false, empty());
        }
    }
}

// Datagram-delimited host TUN surrogate. No Android classes or stream coalescing.
#[cfg(target_os = "linux")]
#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeCreateTestTunPair(
    env: JNIEnv,
    _this: JObject,
) -> jintArray {
    jni_guard(ptr::null_mut(), || create_test_tun_pair(env))
}

#[cfg(target_os = "linux")]
fn create_test_tun_pair(env: JNIEnv) -> jintArray {
    let mut fds = [-1; 2];
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    } != 0
    {
        return ptr::null_mut();
    }
    let result = env.new_int_array(2).and_then(|a| {
        env.set_int_array_region(&a, 0, &fds)?;
        Ok(a.into_raw())
    });
    result.unwrap_or_else(|_| {
        for fd in fds {
            unsafe {
                libc::close(fd);
            }
        }
        ptr::null_mut()
    })
}
#[cfg(target_os = "linux")]
#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeWriteTestFd(
    env: JNIEnv,
    _this: JObject,
    fd: jint,
    packet: JByteArray,
) -> jint {
    jni_guard(-1, || write_test_fd(env, fd, packet))
}

#[cfg(target_os = "linux")]
fn write_test_fd(env: JNIEnv, fd: jint, packet: JByteArray) -> jint {
    let Ok(bytes) = env.convert_byte_array(packet) else {
        return -1;
    };
    if fd < 0 || bytes.len() > 65535 {
        return -1;
    }
    unsafe {
        libc::send(
            fd,
            bytes.as_ptr().cast(),
            bytes.len(),
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        ) as jint
    }
}
#[cfg(target_os = "linux")]
#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeReadTestFd(
    env: JNIEnv,
    _this: JObject,
    fd: jint,
    max: jint,
    timeout: jint,
) -> jbyteArray {
    jni_guard(ptr::null_mut(), || read_test_fd(env, fd, max, timeout))
}

#[cfg(target_os = "linux")]
fn read_test_fd(env: JNIEnv, fd: jint, max: jint, timeout: jint) -> jbyteArray {
    if fd < 0 || !(1..=65535).contains(&max) || !(0..=10000).contains(&timeout) {
        return ptr::null_mut();
    }
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    if unsafe { libc::poll(&mut pfd, 1, timeout) } <= 0 {
        return ptr::null_mut();
    }
    let mut bytes = vec![0; max as usize];
    let n = unsafe {
        libc::recv(
            fd,
            bytes.as_mut_ptr().cast(),
            bytes.len(),
            libc::MSG_DONTWAIT,
        )
    };
    if n < 0 {
        return ptr::null_mut();
    }
    env.byte_array_from_slice(&bytes[..n as usize])
        .map(|a| a.into_raw())
        .unwrap_or(ptr::null_mut())
}
#[cfg(target_os = "linux")]
#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeCloseTestFd(
    _env: JNIEnv,
    _this: JObject,
    fd: jint,
) {
    jni_guard((), || {
        if fd >= 0 {
            unsafe {
                libc::close(fd);
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> io::Result<(OwnedFd, OwnedFd)> {
        let mut fds = [-1; 2];
        if unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_DGRAM | libc::SOCK_NONBLOCK,
                0,
                fds.as_mut_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: these are the two newly allocated, distinct socketpair FDs.
        Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
    }
    fn segment(seq: u32, ack: u32, flags: u8, window: u16, payload: &[u8]) -> Vec<u8> {
        let mut s = vec![0; 20];
        s[12] = 0x50;
        s[13] = flags;
        put32(&mut s, 4, seq);
        put32(&mut s, 8, ack);
        put16(&mut s, 14, window);
        s.extend_from_slice(payload);
        s
    }
    fn flow() -> TcpFlow {
        let t = Tuple {
            src: 0x0a000002,
            dst: 0x08080808,
            sport: 53000,
            dport: 80,
        };
        let mut f = TcpFlow::new(t, Token(2), &segment(100, 0, SYN, 65535, &[]));
        f.outstanding.clear();
        f.send_una = f.send_next;
        f.phase = Phase::Relay;
        f.connected = true;
        f
    }
    fn drain(fd: &OwnedFd) -> Vec<Vec<u8>> {
        let mut packets = Vec::new();
        loop {
            let mut p = vec![0; 65535];
            let n = unsafe {
                libc::recv(
                    fd.as_raw_fd(),
                    p.as_mut_ptr().cast(),
                    p.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n <= 0 {
                break;
            }
            p.truncate(n as usize);
            packets.push(p);
        }
        packets
    }
    #[test]
    fn tun_saturation_tail_drops_and_tcp_retransmits() -> io::Result<()> {
        // Exercise the packet cap and byte cap separately with real EAGAIN writes.
        for packet_size in [1, 2048] {
            let (tun, peer) = pair()?;
            let mut engine = Engine::new(tun.as_raw_fd(), Poll::new()?, 1);
            let payload = Chunk::new(vec![8; packet_size - 1], 0);
            for _ in 0..4096 {
                engine.writer.emit(&[7], payload.clone());
            }
            let count = engine.writer.pending.len();
            let bytes = engine.writer.bytes;
            assert_eq!(count, if packet_size == 1 { 1024 } else { 512 });
            assert_eq!(bytes, count * packet_size);
            engine.writer.emit(&[9], payload);
            assert_eq!(engine.writer.pending.len(), count);
            assert_eq!(engine.writer.bytes, bytes);
            // Engine::run uses this flag to decide whether the worker must exit.
            assert!(!engine.writer.failed);

            let mut f = flow();
            f.pending.push_back(Chunk::new(b"retry".to_vec(), 0));
            f.pending_bytes = 5;
            f.flush(&mut engine.writer, Instant::now());
            assert_eq!(f.outstanding.len(), 1);
            assert!(!f.dead);
            for _ in 0..1025 {
                for p in drain(&peer) {
                    assert_eq!(p.len(), packet_size);
                    assert_eq!(p[0], 7);
                }
                engine.writer.flush();
                if engine.writer.pending.is_empty() {
                    break;
                }
            }
            for p in drain(&peer) {
                assert_eq!(p.len(), packet_size);
                assert_eq!(p[0], 7);
            }
            assert!(engine.writer.pending.is_empty());
            assert_eq!(engine.writer.bytes, 0);
            assert!(!engine.writer.failed);
            f.retry(&mut engine.writer, Instant::now(), false);
            let packets = drain(&peer);
            assert_eq!(packets.len(), 1);
            assert_eq!(&packets[0][40..], b"retry");
        }
        Ok(())
    }

    #[test]
    fn mutually_closed_flows_reclaim_slots_during_syn_bursts() -> io::Result<()> {
        let (tun, peer) = pair()?;
        let mut engine = Engine::new(tun.as_raw_fd(), Poll::new()?, 1);
        // Keep 255 live handshakes while reusing the last slot for >256 short flows.
        for i in 0..255 {
            let mut t = flow().tuple;
            t.sport = 1000 + i;
            let token = engine.token().ok_or(io::ErrorKind::Other)?;
            let f = TcpFlow::new(t, token, &segment(100, 0, SYN, 65535, &[]));
            engine.tokens.insert(token, (t, true));
            engine.retain_tcp(f);
        }
        for i in 0..600 {
            assert!(engine.tcp.len() < 256, "completed flow blocked a new SYN");
            let mut t = flow().tuple;
            t.sport = 2000 + i;
            let token = engine.token().ok_or(io::ErrorKind::Other)?;
            let mut f = TcpFlow::new(t, token, &segment(100, 0, SYN, 65535, &[]));
            f.packet(
                &segment(101, f.send_next, ACK, 65535, &[]),
                &mut engine.writer,
            );
            f.phase = Phase::Relay;
            f.connected = true;
            f.eof = true;
            f.flush(&mut engine.writer, Instant::now());
            engine.tokens.insert(token, (t, true));
            engine.retain_tcp(f);
            assert_eq!(engine.tcp.len(), 256);
            let mut f = engine.tcp.remove(&t).ok_or(io::ErrorKind::Other)?;
            let ack = if i % 2 == 0 { f.send_next } else { f.send_una };
            f.packet(
                &segment(101, ack, FIN | ACK, 65535, &[]),
                &mut engine.writer,
            );
            let packets = drain(&peer);
            assert_eq!(
                packets.last().map(|p| (p[33], u32_at(p, 28))),
                Some((ACK, 102))
            );
            if i % 2 != 0 {
                // Client FIN alone must not reclaim a server FIN still awaiting ACK.
                engine.retain_tcp(f);
                assert_eq!(engine.tcp.len(), 256);
                f = engine.tcp.remove(&t).ok_or(io::ErrorKind::Other)?;
                let fin_at = f.fin_at.ok_or(io::ErrorKind::Other)?;
                f.tick(&mut engine.writer, fin_at + Duration::from_millis(9999));
                assert!(!f.dead);
                f.packet(
                    &segment(102, f.send_next, ACK, 65535, &[]),
                    &mut engine.writer,
                );
                drain(&peer);
            }
            engine.retain_tcp(f);
            assert_eq!(engine.tcp.len(), 255);
            assert_eq!(engine.tokens.len(), 255);
            assert!(!engine.tokens.contains_key(&token));
        }
        // EOF with zero peer window has not sent FIN and cannot be reclaimed yet.
        let mut f = flow();
        f.client_fin = true;
        f.eof = true;
        f.window = 0;
        f.flush(&mut engine.writer, Instant::now());
        let t = f.tuple;
        engine.retain_tcp(f);
        assert!(engine.tcp.contains_key(&t));
        Ok(())
    }

    #[test]
    fn pq_hello_reassembly_and_bounded_record_validation() -> io::Result<()> {
        let host = b"pq-browser.test";
        // X25519MLKEM768 group/list with a 1216-byte public share, then padding, then SNI.
        let mut extensions = vec![0, 51, 4, 198, 4, 196, 0x11, 0xec, 4, 192];
        extensions.extend_from_slice(&[7; 1216]);
        extensions.extend_from_slice(&[0, 21, 1, 144]);
        extensions.extend_from_slice(&[0; 400]);
        extensions.extend_from_slice(&[0, 0]);
        extensions.extend_from_slice(&((host.len() + 5) as u16).to_be_bytes());
        extensions.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
        extensions.push(0);
        extensions.extend_from_slice(&(host.len() as u16).to_be_bytes());
        extensions.extend_from_slice(host);
        let mut body = vec![3, 3];
        body.extend_from_slice(&[0; 32]);
        body.extend_from_slice(&[0, 0, 2, 0x13, 1, 1, 0]);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);
        let mut handshake = vec![1, 0];
        handshake.extend_from_slice(&(body.len() as u16).to_be_bytes());
        handshake.extend_from_slice(&body);
        let mut hello = vec![22, 3, 1];
        hello.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        hello.extend_from_slice(&handshake);
        assert!(hello.len() > 1600);
        for end in 0..hello.len() {
            assert_eq!(inspect_sni(&hello[..end]), (false, None));
        }
        let (tun, _peer) = pair()?;
        let mut w = TunWriter::new(tun.as_raw_fd());
        let mut f = flow();
        f.phase = Phase::Classify;
        f.packet(
            &segment(101, f.send_una, ACK, 65535, &hello[..1460]),
            &mut w,
        );
        assert_eq!(inspect_sni(&f.initial), (false, None));
        assert!(f.deadline <= f.last + HELLO_WAIT);
        f.packet(
            &segment(1561, f.send_una, ACK, 65535, &hello[1460..]),
            &mut w,
        );
        assert_eq!(
            inspect_sni(&f.initial),
            (true, Some("pq-browser.test".into()))
        );
        assert!(f.socket.is_none());
        assert_eq!(f.receive_buffered, hello.len());
        assert_eq!(inspect_sni(&[22, 3, 1, 0xff, 0xff]), (false, None));
        let mut oversized = vec![0; HELLO_CAP];
        oversized[..5].copy_from_slice(&[22, 3, 1, 0xff, 0xff]);
        assert_eq!(inspect_sni(&oversized), (true, None));
        assert_eq!(inspect_sni(&[22, 3, 9, 0, 1, 1]), (true, None));
        Ok(())
    }
    #[test]
    fn native_packet_validation_and_borrowed_parser_fuzz() -> io::Result<()> {
        let (a, b) = pair()?;
        let mut w = TunWriter::new(a.as_raw_fd());
        let f = flow();
        w.udp(f.tuple, Chunk::new(vec![1, 2, 3], 0));
        let packets = drain(&b);
        assert_eq!(packets.len(), 1);
        let p = &packets[0];
        assert!(parse_ip(p).is_some());
        for n in 0..p.len() {
            assert!(parse_ip(&p[..n]).is_none());
        }
        let mut bad = p.clone();
        bad[28] ^= 1;
        assert!(parse_ip(&bad).is_none());
        let mut seed = 1u32;
        for n in 0..512 {
            let mut bytes = vec![0; n];
            for c in &mut bytes {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                *c = (seed >> 24) as u8;
            }
            let _ = parse_ip(&bytes);
            let _ = inspect_sni(&bytes);
            let _ = FakeDns::default().answer(&bytes);
        }
        Ok(())
    }
    #[test]
    fn native_scaling_ooo_caps_overlap_and_lazy_prefix() -> io::Result<()> {
        let (a, b) = pair()?;
        let mut w = TunWriter::new(a.as_raw_fd());
        let mut f = flow();
        assert_eq!(f.initial.capacity(), 0);
        assert_eq!(f.receive_buffered, 0);
        f.scale = Some(7);
        f.emit(&mut w, f.send_una, SYN | ACK, empty());
        let packets = drain(&b);
        assert_eq!(&packets[0][40..48], &[2, 4, 5, 120, 1, 3, 3, 2]);
        for i in 0..17 {
            f.packet(
                &segment(102 + i * 2048, f.send_una, ACK, 1024, &vec![7; 2048]),
                &mut w,
            );
        }
        assert_eq!(f.ooo.len(), 16);
        assert_eq!(f.ooo_bytes, 32768);
        f.packet(&segment(101, f.send_una, ACK, 1024, &[9]), &mut w);
        assert_eq!(f.recv_next, 102 + 32768);
        assert!(f.ooo.is_empty());
        assert_eq!(f.outbound.iter().map(Chunk::len).sum::<usize>(), 32769);
        assert_eq!(f.window, 131072);
        let mut lazy = flow();
        lazy.phase = Phase::Classify;
        lazy.receive(Received {
            seq: 101,
            data: Chunk::new(vec![1; 65536], 65536),
            fin: false,
        });
        assert_eq!(lazy.initial.len(), HELLO_CAP);
        assert_eq!(lazy.outbound[0].len(), 65536 - HELLO_CAP);
        assert_eq!(lazy.receive_buffered, 65536);
        Ok(())
    }
    #[test]
    fn native_fast_retransmit_partial_ack_and_zero_window_persist() -> io::Result<()> {
        let (a, b) = pair()?;
        let mut w = TunWriter::new(a.as_raw_fd());
        let mut f = flow();
        f.pending.push_back(Chunk::new(vec![8; 3000], 0));
        f.pending_bytes = 3000;
        let now = Instant::now();
        f.flush(&mut w, now);
        let first = drain(&b);
        assert_eq!(first.len(), 3);
        for _ in 0..2 {
            f.packet(&segment(101, f.send_una, ACK, 65535, &[]), &mut w);
        }
        assert!(drain(&b).is_empty());
        f.packet(&segment(101, f.send_una, ACK, 65535, &[]), &mut w);
        assert_eq!(drain(&b), vec![first[0].clone()]);
        f.acknowledge(f.send_una.wrapping_add(700));
        assert_eq!(f.outstanding[0].data.len(), 700);
        f.window = 0;
        for i in 1..9 {
            f.tick(&mut w, now + Duration::from_secs(i));
        }
        let probes = drain(&b);
        assert_eq!(probes.len(), 8);
        assert!(
            probes.iter().all(|p| p[33] == ACK
                && p.len() == 40
                && u32_at(p, 24) == f.send_una.wrapping_sub(1)),
            "probe summaries: {:?}, una={}",
            probes
                .iter()
                .map(|p| (p[33], p.len(), u32_at(p, 24)))
                .collect::<Vec<_>>(),
            f.send_una
        );
        assert_eq!(f.outstanding[0].retries, 0);
        assert!(!f.dead);
        Ok(())
    }
    #[test]
    fn native_eof_drain_fin_emission_and_expiry() -> io::Result<()> {
        let (a, b) = pair()?;
        let mut w = TunWriter::new(a.as_raw_fd());
        let mut f = flow();
        let now = Instant::now();
        f.window = 0;
        f.eof = true;
        f.pending.push_back(Chunk::new(vec![2; 6000], 0));
        f.pending_bytes = 6000;
        f.abort(&mut w);
        f.tick(&mut w, now + Duration::from_secs(11));
        assert!(!f.dead);
        assert!(f.fin_at.is_none());
        assert_eq!(f.pending_bytes, 6000);
        assert!(drain(&b).iter().all(|p| p[33] & RST == 0));
        f.window = 65535;
        let emission = now + Duration::from_secs(12);
        f.flush(&mut w, emission);
        let packets = drain(&b);
        assert_eq!(packets.iter().map(|p| p.len() - 40).sum::<usize>(), 6000);
        assert_eq!(packets.last().map(|p| p[33]), Some(FIN | ACK));
        assert_eq!(f.fin_at, Some(emission));
        f.abort(&mut w);
        f.tick(&mut w, emission + Duration::from_millis(9999));
        assert!(!f.dead);
        f.tick(&mut w, emission + Duration::from_secs(10));
        assert!(f.dead);
        let mut idle = flow();
        idle.tick(&mut w, idle.last + Duration::from_secs(120));
        assert!(idle.dead);
        assert!(drain(&b).iter().any(|p| p[33] & RST != 0));
        Ok(())
    }

    #[test]
    fn native_udp_idle_expiry_removes_socket_and_token() -> io::Result<()> {
        let (tun, _peer) = pair()?;
        let mut engine = Engine::new(tun.as_raw_fd(), Poll::new()?, 1);
        let tuple = flow().tuple;
        let token = Token(2);
        let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
        socket.set_nonblocking(true)?;
        let mut socket = UdpSocket::from_std(socket);
        engine
            .poll
            .registry()
            .register(&mut socket, token, Interest::READABLE)?;
        let last = Instant::now();
        engine.udp.insert(
            tuple,
            UdpFlow {
                tuple,
                token,
                socket,
                pending: VecDeque::new(),
                bytes: 0,
                last,
            },
        );
        engine.tokens.insert(token, (tuple, false));
        engine.expire_udp(last + Duration::from_millis(44999));
        assert_eq!(engine.udp.len(), 1);
        engine.expire_udp(last + Duration::from_secs(45));
        assert!(engine.udp.is_empty());
        assert!(engine.tokens.is_empty());
        Ok(())
    }
}
