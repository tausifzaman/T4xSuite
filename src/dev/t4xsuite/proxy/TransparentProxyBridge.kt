package dev.t4xsuite.proxy

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.DatagramSocket
import java.net.IDN
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.SocketChannel
import java.nio.charset.StandardCharsets
import java.util.ArrayDeque
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/** Extracts a TLS ClientHello SNI without decrypting or changing the handshake. */
object ClientHelloSni {
    data class Result(val complete: Boolean, val hostname: String? = null)

    fun inspect(bytes: ByteArray): Result {
        if (bytes.isEmpty()) return Result(false)
        if (bytes[0].toInt() and 0xff != 22) return Result(true)
        val handshake = ByteArrayOutputStream()
        var offset = 0
        while (offset < bytes.size) {
            if (bytes.size - offset < 5) return Result(false)
            if (bytes[offset].toInt() and 0xff != 22) return Result(true)
            val recordLength = u16(bytes, offset + 3)
            if (recordLength > MAX_CLIENT_HELLO || recordLength < 1) return Result(true)
            if (bytes.size - offset - 5 < recordLength) return Result(false)
            handshake.write(bytes, offset + 5, recordLength)
            offset += 5 + recordLength
            val body = handshake.toByteArray()
            if (body.size < 4) continue
            if (body[0].toInt() and 0xff != 1) return Result(true)
            val helloLength = u24(body, 1)
            if (helloLength > MAX_CLIENT_HELLO - 4) return Result(true)
            if (body.size < helloLength + 4) continue
            return Result(true, parseClientHello(body, helloLength + 4))
        }
        return Result(false)
    }

    private fun parseClientHello(bytes: ByteArray, end: Int): String? {
        var p = 4
        if (p + 34 > end) return null
        p += 34 // legacy_version and random
        if (p >= end) return null
        val sessionLength = bytes[p++].toInt() and 0xff
        p += sessionLength
        if (p + 2 > end) return null
        val cipherLength = u16(bytes, p); p += 2 + cipherLength
        if (p >= end) return null
        val compressionLength = bytes[p++].toInt() and 0xff
        p += compressionLength
        if (p + 2 > end) return null
        val extensionsLength = u16(bytes, p); p += 2
        val extensionsEnd = (p + extensionsLength).coerceAtMost(end)
        while (p + 4 <= extensionsEnd) {
            val type = u16(bytes, p)
            val length = u16(bytes, p + 2)
            p += 4
            if (p + length > extensionsEnd) return null
            if (type == 0 && length >= 5) {
                val listLength = u16(bytes, p)
                var q = p + 2
                val listEnd = (q + listLength).coerceAtMost(p + length)
                while (q + 3 <= listEnd) {
                    val nameType = bytes[q].toInt() and 0xff
                    val nameLength = u16(bytes, q + 1)
                    q += 3
                    if (q + nameLength > listEnd) return null
                    if (nameType == 0 && nameLength in 1..253) {
                        val raw = String(bytes, q, nameLength, StandardCharsets.US_ASCII)
                        if (raw.any { it.code !in 0x21..0x7e }) return null
                        return runCatching { IDN.toASCII(raw, IDN.USE_STD3_ASCII_RULES).lowercase() }
                            .getOrNull()?.takeIf { it.length <= 253 && it.isNotBlank() }
                    }
                    q += nameLength
                }
            }
            p += length
        }
        return null
    }

    private fun u16(bytes: ByteArray, offset: Int) = ((bytes[offset].toInt() and 0xff) shl 8) or
        (bytes[offset + 1].toInt() and 0xff)
    private fun u24(bytes: ByteArray, offset: Int) = ((bytes[offset].toInt() and 0xff) shl 16) or
        ((bytes[offset + 1].toInt() and 0xff) shl 8) or (bytes[offset + 2].toInt() and 0xff)
    private const val MAX_CLIENT_HELLO = 65_535
}

/** One owner for all VPN TCP/UDP channels, readiness interests and maintenance. */
class VpnNioEventLoop(
    private val protectDatagram: (DatagramSocket) -> Boolean = { false },
    private val udpResponse: (Long, ByteArray) -> Unit = { _, _ -> },
    private val maintenance: () -> Unit = {},
    private val fatalError: (Exception) -> Unit = {}
) : AutoCloseable {
    internal interface Handler {
        fun ready(key: SelectionKey)
        fun tick(now: Long)
        fun dispose()
        fun error(failure: Exception)
    }

    internal val selector = Selector.open()
    private val running = AtomicBoolean(true)
    private val commands = ConcurrentLinkedQueue<() -> Unit>()
    private val lifecycle = Any()
    private val stopped = CountDownLatch(1)
    private val tcp = HashSet<TransparentProxyBridge>()
    private val udp = HashMap<Long, UdpRelay>()
    private val udpLock = Any()
    private var queuedUdpBytes = 0
    private var queuedUdpPackets = 0
    private val udpReadBuffer = ByteBuffer.allocate(65_535)
    private val thread = Thread({ runLoop() }, "t4xsuite-vpn-nio").apply { isDaemon = true; start() }

    internal fun execute(command: () -> Unit): Boolean = synchronized(lifecycle) {
        if (!running.get()) return false
        commands.add(command)
        selector.wakeup()
        true
    }

    internal fun add(bridge: TransparentProxyBridge): Boolean {
        if (tcp.size >= 256) return false
        tcp.add(bridge)
        return true
    }

    internal fun remove(bridge: TransparentProxyBridge) { tcp.remove(bridge) }

    /** Bounded mailbox; no socket creation/connect/write ever runs on the TUN reader. */
    fun udpPacket(id: Long, address: String, port: Int, data: ByteArray) {
        if (port == 53 || port == 443 || data.size > 65_507) return
        synchronized(udpLock) {
            if (queuedUdpPackets >= 256 || queuedUdpBytes + data.size > 1024 * 1024) return
            queuedUdpPackets++; queuedUdpBytes += data.size
        }
        val copy = data.copyOf()
        if (!execute {
                try {
                    val relay = udp[id] ?: if (udp.size < 256) UdpRelay(id, address, port).also { udp[id] = it } else null
                    relay?.enqueue(copy)
                } catch (_: Exception) { udp.remove(id)?.dispose() }
                finally { synchronized(udpLock) { queuedUdpPackets--; queuedUdpBytes -= copy.size } }
            }) synchronized(udpLock) { queuedUdpPackets--; queuedUdpBytes -= copy.size }
    }

    fun closeUdp(id: Long) { execute { udp.remove(id)?.dispose() } }

    override fun close() {
        synchronized(lifecycle) { running.set(false); selector.wakeup() }
    }

    fun awaitTermination(timeout: Long, unit: TimeUnit): Boolean = stopped.await(timeout, unit)

    private fun runLoop() {
        var lastTick = clock()
        try {
            while (running.get()) {
                // Producers coalesce TCP work; bounded UDP admission prevents an unbounded mailbox.
                var count = 0
                while (count++ < 1024) (commands.poll() ?: break).invoke()
                if (!running.get()) break
                if (commands.isEmpty()) selector.select(1000L) else selector.selectNow()
                val selected = selector.selectedKeys().iterator()
                while (selected.hasNext()) {
                    val key = selected.next(); selected.remove()
                    val handler = key.attachment() as? Handler ?: continue
                    try { if (key.isValid) handler.ready(key) }
                    catch (failure: Exception) { handler.error(failure) }
                }
                val now = clock()
                if (now - lastTick >= 1000L) {
                    lastTick = now
                    maintenance()
                    (tcp.toList() + udp.values.toList()).forEach { handler ->
                        try { handler.tick(now) } catch (failure: Exception) { handler.error(failure) }
                    }
                }
            }
        } catch (failure: Exception) { if (running.get()) fatalError(failure) }
        finally {
            synchronized(lifecycle) { running.set(false); commands.clear() }
            tcp.toList().forEach { it.dispose() }
            udp.values.toList().forEach { it.dispose() }
            tcp.clear(); udp.clear()
            runCatching { selector.close() }
            stopped.countDown()
        }
    }

    private inner class UdpRelay(val id: Long, address: String, port: Int) : Handler {
        private val channel = DatagramChannel.open()
        private val pending = ArrayDeque<ByteBuffer>()
        private var pendingBytes = 0
        private var lastActivity = clock()
        private val key: SelectionKey

        init {
            try {
                channel.configureBlocking(false)
                if (!protectDatagram(channel.socket())) throw IOException("Could not protect UDP socket")
                channel.connect(InetSocketAddress(address, port)) // Numeric IPv4: no resolver work.
                key = channel.register(selector, SelectionKey.OP_READ, this)
            } catch (failure: Exception) { channel.close(); throw failure }
        }

        fun enqueue(bytes: ByteArray) {
            if (pending.size >= 64 || pendingBytes + bytes.size > 256 * 1024) return
            pending.add(ByteBuffer.wrap(bytes)); pendingBytes += bytes.size
            lastActivity = clock()
            write()
        }

        private fun write() {
            var budget = 16
            while (pending.isNotEmpty() && budget-- > 0) {
                val bytes = pending.first()
                val size = bytes.remaining()
                val written = channel.write(bytes)
                if (written == 0 && size != 0) break
                pending.removeFirst(); pendingBytes -= size
                lastActivity = clock()
            }
            key.interestOps(SelectionKey.OP_READ or if (pending.isEmpty()) 0 else SelectionKey.OP_WRITE)
        }

        override fun ready(key: SelectionKey) {
            if (key.isWritable) write()
            if (key.isReadable) {
                val bytes = udpReadBuffer
                var budget = 16
                while (budget-- > 0) {
                    bytes.clear()
                    if (channel.receive(bytes) == null) break
                    lastActivity = clock()
                    udpResponse(id, bytes.array().copyOf(bytes.position()))
                }
            }
        }

        override fun tick(now: Long) { if (now - lastActivity >= 45_000L) { udp.remove(id); dispose() } }
        override fun dispose() { key.cancel(); runCatching { channel.close() }; pending.clear() }
        override fun error(failure: Exception) { udp.remove(id); dispose() }
    }

    companion object { internal fun clock() = System.nanoTime() / 1_000_000L }
}

/** Selector-owned transparent TCP stream; LocalProxy alone owns HTTP/TLS inspection. */
class TransparentProxyBridge(
    private val proxyPort: Int,
    private val destinationAddress: String,
    private val destinationPort: Int,
    private val protectSocket: (Socket) -> Boolean,
    private val callbacks: Callbacks,
    private val eventLoop: VpnNioEventLoop,
    private val resolveFakeIp: (String) -> String?,
    private val onFailureDiagnostic: ((String) -> Unit)? = null
) : VpnNioEventLoop.Handler {
    private class ConnectResponseRejected(val status: String) : IOException()
    private class ConnectResponseEof : IOException()

    interface Callbacks {
        fun connected()
        fun serverData(data: ByteArray)
        fun serverEof()
        fun failed()
        fun readAllowance(): Int = 8192
        fun clientBytesWritten(count: Int) = Unit
    }

    private data class Write(val bytes: ByteBuffer, val clientBytes: Int)
    private enum class Phase { CLASSIFYING, CONNECT_RESPONSE, RELAY }
    private val started = AtomicBoolean(false)
    private val scheduled = AtomicBoolean(false)
    private val closed = AtomicBoolean(false)
    private val inboxLock = Any()
    private val inbox = ByteArrayOutputStream()
    private var bufferedBytes = 0
    private var inboxFin = false
    private var clientFin = false
    private var disposed = false
    private var channel: SocketChannel? = null
    private var key: SelectionKey? = null
    private val initial = ByteArrayOutputStream()
    private val outbound = ArrayDeque<Write>()
    private val proxyHeader = ByteArrayOutputStream()
    private var headerMatch = 0
    private var connected = false
    private var tunnel = false
    private var phase = Phase.CLASSIFYING
    private val tunnelReady: Boolean get() = phase == Phase.RELAY
    private var inputFinished = false
    private var outputFinished = false
    private var pendingServer: ByteBuffer? = null
    private var deadline = VpnNioEventLoop.clock() + CLIENT_HELLO_WAIT_MS

    fun start() {
        if (!started.compareAndSet(false, true) || closed.get()) return
        if (!eventLoop.execute {
                if (eventLoop.add(this)) pumpSafely() else error(IOException("TCP admission limit"))
            }) { diagnostic(IOException("Selector stopped")); closed.set(true); callbacks.failed() }
    }

    fun clientData(bytes: ByteArray): Boolean {
        synchronized(inboxLock) {
            if (closed.get() || bytes.size > MAX_BUFFERED_BYTES - bufferedBytes) return false
            inbox.write(bytes); bufferedBytes += bytes.size
        }
        wakeup()
        return true
    }

    fun clientHalfClose() { synchronized(inboxLock) { inboxFin = true }; wakeup() }
    fun windowChanged() { wakeup() }
    fun close() { closed.set(true); wakeup() }

    private fun wakeup() {
        if (started.get() && scheduled.compareAndSet(false, true)) {
            if (!eventLoop.execute { scheduled.set(false); pumpSafely() }) scheduled.set(false)
        }
    }

    private fun pumpSafely() { try { pump() } catch (failure: Exception) { error(failure) } }

    private fun pump() {
        if (disposed) return
        if (closed.get()) { dispose(); return }
        val data = takeClientBytes()
        if (channel == null) {
            val prefixSize = minOf(data.size, MAX_INITIAL_BYTES - initial.size())
            initial.write(data, 0, prefixSize)
            if (!route(clientFin || initial.size() == MAX_INITIAL_BYTES)) return
            if (prefixSize < data.size) outbound.add(Write(ByteBuffer.wrap(data.copyOfRange(prefixSize, data.size)), data.size - prefixSize))
        } else enqueueClientBytes(data)
        // Publish write interest before trying I/O, including producer wakeups from the TUN reader.
        interests()
        if (connected) {
            writeReady()
            deliverPending()
        }
        interests()
    }

    private fun takeClientBytes(): ByteArray = synchronized(inboxLock) {
        clientFin = inboxFin
        inbox.toByteArray().also { inbox.reset() }
    }

    private fun enqueueClientBytes(data: ByteArray) {
        if (data.isNotEmpty()) outbound.add(Write(ByteBuffer.wrap(data), data.size))
    }

    /** Inspect only a bounded prefix, never a blocking read or a hostname DNS lookup. */
    private fun route(force: Boolean): Boolean {
        val bytes = initial.toByteArray()
        if (bytes.isEmpty() && !force) return false
        val mapped = resolveFakeIp(destinationAddress)
        var host = mapped ?: destinationAddress
        var payload = bytes
        val tls = bytes.firstOrNull()?.toInt()?.and(255) == 0x16
        var http = false
        if (tls) {
            val inspected = if (mapped == null) ClientHelloSni.inspect(bytes) else ClientHelloSni.Result(true, mapped)
            if (!inspected.complete && !force) return false
            host = mapped ?: inspected.hostname ?: destinationAddress
        } else if (bytes.isNotEmpty()) {
            val text = String(bytes, StandardCharsets.ISO_8859_1)
            val method = HTTP_METHODS.firstOrNull { text.startsWith("$it ") }
            if (method == null && !force && HTTP_METHODS.any { "$it ".startsWith(text) }) return false
            http = method != null
            if (http) {
                val lineEnd = text.indexOf("\r\n")
                val headerEnd = text.indexOf("\r\n\r\n")
                if ((lineEnd < 0 || (mapped == null && headerEnd < 0)) && !force) return false
                val headerHost = text.lineSequence().drop(1).firstOrNull { it.startsWith("Host:", true) }
                    ?.substringAfter(':')?.trim()?.substringBefore(':')?.takeIf { it.isNotBlank() }
                host = mapped ?: headerHost ?: destinationAddress
                if (lineEnd >= 0) {
                    val line = text.substring(0, lineEnd).split(' ')
                    if (line.size == 3 && line[1].startsWith('/')) {
                        val rewritten = "${line[0]} http://$host:$destinationPort${line[1]} ${line[2]}"
                        payload = rewritten.toByteArray(StandardCharsets.ISO_8859_1) + bytes.copyOfRange(lineEnd, bytes.size)
                    }
                }
            }
        }
        tunnel = tls
        phase = if (tls) Phase.CONNECT_RESPONSE else Phase.RELAY
        if (tls) outbound.add(Write(ByteBuffer.wrap("CONNECT $host:$destinationPort HTTP/1.1\r\nHost: $host:$destinationPort\r\n\r\n"
            .toByteArray(StandardCharsets.ISO_8859_1)), 0))
        if (payload.isNotEmpty()) outbound.add(Write(ByteBuffer.wrap(payload), bytes.size))
        initial.reset()
        val socketChannel = SocketChannel.open()
        channel = socketChannel
        socketChannel.configureBlocking(false)
        runCatching { socketChannel.socket().tcpNoDelay = true }
        if (!protectSocket(socketChannel.socket())) throw IOException("Could not protect TCP socket")
        val remote = if (tls || http) InetSocketAddress("127.0.0.1", proxyPort)
                     else InetSocketAddress(destinationAddress, destinationPort)
        connected = socketChannel.connect(remote)
        key = socketChannel.register(eventLoop.selector, if (connected) 0 else SelectionKey.OP_CONNECT, this)
        deadline = VpnNioEventLoop.clock() + CONNECT_TIMEOUT_MS
        if (connected && !tunnel) callbacks.connected()
        return true
    }

    override fun ready(key: SelectionKey) {
        if (disposed || closed.get()) { dispose(); return }
        if (key.isConnectable) {
            if (channel?.finishConnect() != true) return
            connected = true
            if (!tunnel) callbacks.connected()
        }
        if (connected) {
            if (key.isWritable || key.isConnectable) writeReady()
            if (key.isValid && key.isReadable) readReady()
        }
        interests()
    }

    private fun writeReady() {
        val upstream = channel ?: return
        try {
            writeQueued(upstream)
        } catch (failure: IOException) {
            if (!inputFinished) throw failure
            // A late close_notify/keep-alive write must not turn an already reported EOF into RST.
            completePeerClose()
        }
    }

    private fun writeQueued(upstream: SocketChannel) {
        var budget = 64 * 1024
        while (outbound.isNotEmpty() && budget > 0) {
            val write = outbound.first()
            // CONNECT's response must be consumed before any TLS bytes are released.
            if (!tunnelReady && write.clientBytes != 0) break
            val oldLimit = write.bytes.limit()
            write.bytes.limit(minOf(oldLimit, write.bytes.position() + budget))
            val count = try { upstream.write(write.bytes) } finally { write.bytes.limit(oldLimit) }
            if (count == 0) break
            budget -= count
            if (!write.bytes.hasRemaining()) {
                outbound.removeFirst()
                if (write.clientBytes > 0) {
                    synchronized(inboxLock) { bufferedBytes -= write.clientBytes }
                    callbacks.clientBytesWritten(write.clientBytes)
                }
            }
        }
        if (clientFin && outbound.isEmpty() && tunnelReady && !outputFinished) {
            upstream.shutdownOutput(); outputFinished = true
            if (inputFinished) dispose()
        }
    }

    private fun readReady() {
        val upstream = channel ?: return
        deliverPending()
        if (pendingServer != null) return
        val allowance = if (tunnelReady) callbacks.readAllowance().coerceIn(0, 8192) else 8192
        if (allowance == 0) return
        val bytes = ByteBuffer.allocate(allowance)
        val count = upstream.read(bytes)
        if (count == 0) return // Nonblocking no-progress is not EOF and must not close either direction.
        if (count == -1) {
            if (phase == Phase.CONNECT_RESPONSE) {
                error(ConnectResponseEof())
                return
            }
            inputFinished = true
            callbacks.serverEof() // Normal EOF is always FIN+ACK, never RST.
            if (outputFinished) dispose()
        } else if (count > 0) {
            bytes.flip()
            if (!tunnelReady) {
                while (bytes.hasRemaining() && !tunnelReady) {
                    val value = bytes.get().toInt() and 255
                    proxyHeader.write(value)
                    if (proxyHeader.size() > MAX_PROXY_HEADER) throw IOException("CONNECT response too large")
                    if (value == HEADER_END[headerMatch]) headerMatch++ else headerMatch = if (value == 13) 1 else 0
                    if (headerMatch == HEADER_END.size) {
                        val header = proxyHeader.toString("ISO-8859-1")
                        if (!header.startsWith("HTTP/1.1 200 ") && !header.startsWith("HTTP/1.0 200 ")) {
                            val status = CONNECT_STATUS.matchEntire(header.substringBefore("\r\n"))
                                ?.groupValues?.get(1) ?: "invalid"
                            throw ConnectResponseRejected(status)
                        }
                        enterRelay(bytes)
                    }
                }
            }
            if (bytes.hasRemaining()) { pendingServer = bytes; deliverPending() }
        }
    }

    /** Complete CONNECT atomically on the selector owner, without waiting for another client packet. */
    private fun enterRelay(prefetched: ByteBuffer) {
        phase = Phase.RELAY
        proxyHeader.reset()
        // The final header read may already contain tunnel bytes. Preserve them before any callbacks/I/O.
        if (prefetched.hasRemaining()) {
            pendingServer = prefetched.slice()
            prefetched.position(prefetched.limit())
        }
        // Initial ClientHello/prefix writes are already at the front; append even not-yet-pumped inbox bytes.
        enqueueClientBytes(takeClientBytes())
        interests() // Re-arm OP_READ (subject to the client window) AND OP_WRITE before the first TLS flush.
        callbacks.connected()
        writeReady() // A partial/zero write keeps OP_WRITE armed until the entire queue has drained.
        deliverPending()
        interests()
    }

    private fun deliverPending() {
        val pending = pendingServer ?: return
        val count = minOf(pending.remaining(), callbacks.readAllowance().coerceAtLeast(0))
        if (count > 0) { val bytes = ByteArray(count); pending.get(bytes); callbacks.serverData(bytes) }
        if (!pending.hasRemaining()) pendingServer = null
    }

    private fun interests() {
        val registration = key ?: return
        if (!registration.isValid || disposed) return
        var ops = 0
        if (!connected) ops = SelectionKey.OP_CONNECT
        else {
            if (!inputFinished && pendingServer == null && (!tunnelReady || callbacks.readAllowance() > 0))
                ops = ops or SelectionKey.OP_READ
            if (outbound.isNotEmpty() && (tunnelReady || outbound.first().clientBytes == 0))
                ops = ops or SelectionKey.OP_WRITE
        }
        registration.interestOps(ops) // OP_WRITE only while bytes remain; no writable-socket spin.
    }

    override fun tick(now: Long) {
        if (disposed) return
        if (channel == null && now >= deadline) { route(true); if (connected) writeReady(); interests() }
        else if ((!connected || !tunnelReady) && now >= deadline) {
            error(java.net.SocketTimeoutException()) // A timeout is an abort, not an upstream EOF.
        }
    }

    override fun dispose() {
        if (disposed) return
        disposed = true; closed.set(true)
        key?.cancel(); runCatching { channel?.close() }; channel = null
        outbound.clear(); initial.reset(); proxyHeader.reset(); pendingServer = null
        synchronized(inboxLock) { inbox.reset(); bufferedBytes = 0 }
        eventLoop.remove(this)
    }

    override fun error(failure: Exception) {
        if (disposed) return
        if (inputFinished) { completePeerClose(); return }
        val notify = !closed.get()
        if (notify) diagnostic(failure)
        dispose()
        if (notify) callbacks.failed() // Only read() == -1 may report an orderly upstream EOF.
    }

    private fun completePeerClose() {
        outputFinished = true
        closed.set(true) // Reject producers before collecting all remaining client-byte credit.
        val credit = synchronized(inboxLock) {
            val remaining = bufferedBytes
            bufferedBytes = 0
            inbox.reset()
            remaining
        }
        outbound.clear()
        if (credit > 0) callbacks.clientBytesWritten(credit)
        dispose()
    }

    private fun diagnostic(failure: Exception) {
        // Never include exception messages or endpoints: both can contain captured secrets.
        val detail = "phase=$phase destinationPort=$destinationPort connected=$connected inputFinished=$inputFinished exception=${failure.javaClass.simpleName}"
        val outcome = when {
            failure is ConnectResponseRejected -> " outcome=non_200 status=${failure.status}"
            failure is ConnectResponseEof -> " outcome=upstream_eof"
            phase == Phase.CONNECT_RESPONSE && failure is IOException -> " outcome=socket_io"
            else -> ""
        }
        runCatching { onFailureDiagnostic?.invoke(detail + outcome) }
    }

    companion object {
        private val HEADER_END = intArrayOf(13, 10, 13, 10)
        private val CONNECT_STATUS = Regex("^HTTP/1\\.[01] ([0-9]{3})(?:[ \\t].*)?$")
        private val HTTP_METHODS = listOf("GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "TRACE")
        private const val MAX_BUFFERED_BYTES = 256 * 1024
        private const val MAX_INITIAL_BYTES = 16 * 1024
        private const val CLIENT_HELLO_WAIT_MS = 5_000L
        private const val CONNECT_TIMEOUT_MS = 8_000
        private const val MAX_PROXY_HEADER = 8_192
    }
}
