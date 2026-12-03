package dev.t4xsuite.proxy

import java.util.Locale
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.io.File
import java.io.RandomAccessFile
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.ArrayBlockingQueue

enum class ExchangeState { CONNECTED, CAPTURED, PAUSED, FORWARDED, DROPPED, FAILED }

data class ProxyExchange(
    val id: Long,
    @Volatile var method: String,
    @Volatile var target: String,
    val isHttps: Boolean,
    val time: String,
    @Volatile var state: ExchangeState,
    @Volatile var status: Int = 0,
    @Volatile var request: String = "",
    @Volatile var responseHeaders: String = "",
    @Volatile var responseBody: ByteArray = ByteArray(0),
    @Volatile var responseMime: String = "text/plain",
    @Volatile var elapsedMs: Long = 0,
    @Volatile var requestBodySpool: HistoryBodyRef? = null,
    @Volatile var responseBodySpool: HistoryBodyRef? = null,
    @Volatile var requestBodySpooling: Boolean = false,
    @Volatile var responseBodySpooling: Boolean = false,
)

data class HistoryBodyRef(val offset: Long, val length: Int)

/** Append-only, app-cache-only body store. All disk operations are serialized off the UI thread. */
internal class HistoryBodySpool(directory: File) {
    private val file = File(directory, "bodies.bin")
    private val io = ThreadPoolExecutor(1, 1, 0, java.util.concurrent.TimeUnit.MILLISECONDS,
        ArrayBlockingQueue(16), { r -> Thread(r, "t4xsuite-history-spool").apply { isDaemon = true } }, ThreadPoolExecutor.CallerRunsPolicy())
    private val lock = Any()

    init { directory.mkdirs(); io.execute { synchronized(lock) { RandomAccessFile(file, "rw").use { it.setLength(0) } } } }

    fun append(bytes: ByteArray): CompletableFuture<HistoryBodyRef> {
        val owned = bytes.copyOf()
        return CompletableFuture.supplyAsync({ synchronized(lock) {
            RandomAccessFile(file, "rw").use { out ->
                val offset = out.length(); out.seek(offset); out.write(owned); HistoryBodyRef(offset, owned.size)
            }
        } }, io)
    }

    fun read(ref: HistoryBodyRef): ByteArray = synchronized(lock) {
        require(ref.length >= 0 && ref.offset >= 0)
        RandomAccessFile(file, "r").use { input ->
            require(ref.offset + ref.length <= input.length()) { "History spool entry unavailable" }
            ByteArray(ref.length).also { input.seek(ref.offset); input.readFully(it) }
        }
    }

    fun clearAsync() { io.execute { synchronized(lock) { RandomAccessFile(file, "rw").use { it.setLength(0) } } } }
    fun close() { io.shutdown() }
}

/** Conservative retained heap estimate: UTF-16 strings, byte arrays and per-entry/map overhead.
 * This bounds the history owner, not sockets, temporary codec buffers or the process heap. */
internal fun ProxyExchange.retainedBytes(): Long = 1024L + responseBody.size +
    2L * (method.length.toLong() + target.length + time.length + request.length + responseHeaders.length + responseMime.length)

/** Oldest-first ring. Retained records are snapshots: live workers never mutate the store's values.
 * Published response arrays are owned, write-once capture buffers and are not copied on each update. */
internal class ExchangeHistory {
    companion object {
        const val MAX_EXCHANGES = 10_000
        const val MAX_BYTES = 48L * 1024 * 1024
    }
    private val entries = LinkedHashMap<Long, ProxyExchange>()
    var retainedBytes = 0L
        private set

    fun add(row: ProxyExchange) {
        val snapshot = row.copy()
        entries.remove(row.id)?.let { retainedBytes -= it.retainedBytes() }
        entries[row.id] = snapshot
        retainedBytes += snapshot.retainedBytes()
        trim()
    }

    fun update(row: ProxyExchange) {
        if (!entries.containsKey(row.id)) return // Clear/eviction must never resurrect an in-flight row.
        val snapshot = row.copy()
        retainedBytes += snapshot.retainedBytes() - entries.getValue(row.id).retainedBytes()
        entries[row.id] = snapshot // Replacing a value does not change insertion/eviction order.
        trim()
    }

    private fun trim() {
        val oldest = entries.entries.iterator()
        while ((entries.size > MAX_EXCHANGES || retainedBytes > MAX_BYTES) && oldest.hasNext()) {
            retainedBytes -= oldest.next().value.retainedBytes()
            oldest.remove()
        }
    }

    fun snapshot(): List<ProxyExchange> = entries.values.toList().asReversed()
    fun find(id: Long): ProxyExchange? = entries[id]
    fun clear() { entries.clear(); retainedBytes = 0 }
}

/** Versioned streaming Gson codec. No CA/key, browser storage, executable objects or network work.
 * Byte-oriented request/response fields use Base64, including NUL/non-UTF8 response bytes. */
internal object ProxySession {
    private const val MAX_WIRE = PlainHttpRequest.MAX_HEAD + PlainHttpRequest.MAX_BODY
    private const val MAX_TOKEN = ((MAX_WIRE + 2) / 3) * 4 + 1024
    private const val MAX_FILE = 96L * 1024 * 1024
    private val gson = com.google.gson.Gson()

    fun write(output: java.io.OutputStream, newestFirst: List<ProxyExchange>) {
        gson.newJsonWriter(java.io.OutputStreamWriter(output, Charsets.UTF_8)).use { json ->
            json.beginObject().name("format").value("t4xsuite-session").name("version").value(1)
                .name("exchanges").beginArray()
            for (row in newestFirst.asReversed()) {
                if (Thread.currentThread().isInterrupted) throw java.io.InterruptedIOException()
                fun wire(value: String) = java.util.Base64.getEncoder().encodeToString(value.toByteArray(Charsets.ISO_8859_1))
                json.beginObject().name("method").value(row.method).name("target").value(row.target)
                    .name("isHttps").value(row.isHttps).name("status").value(row.status)
                    .name("elapsedMs").value(row.elapsedMs).name("time").value(row.time)
                    .name("state").value(row.state.name).name("requestBase64").value(wire(row.request))
                    .name("responseHeadersBase64").value(wire(row.responseHeaders))
                    .name("responseBodyBase64").value(java.util.Base64.getEncoder().encodeToString(row.responseBody))
                    .name("responseMime").value(row.responseMime).endObject()
            }
            json.endArray().endObject()
        }
    }

    fun read(input: java.io.InputStream): List<ProxyExchange> {
        // Limit bytes before UTF-8 decoding, then token length before Gson allocates a String.
        val bounded = object : java.io.FilterInputStream(input) {
            var bytes = 0L
            private fun count(n: Int) { if (n > 0) { bytes += n; require(bytes <= MAX_FILE) { "Session file exceeds 96 MiB" } } }
            override fun read(): Int = super.read().also { if (it >= 0) count(1) }
            override fun read(b: ByteArray, off: Int, len: Int): Int = `in`.read(b, off, len).also { count(it) }
        }
        val utf8 = java.io.InputStreamReader(bounded, Charsets.UTF_8.newDecoder()
            .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT).onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT))
        val tokens = object : java.io.FilterReader(utf8) {
            var quoted = false; var escaped = false; var length = 0
            override fun read(b: CharArray, off: Int, len: Int): Int {
                if (Thread.currentThread().isInterrupted) throw java.io.InterruptedIOException()
                val n = super.read(b, off, len)
                for (i in off until off + maxOf(0, n)) {
                    val c = b[i]
                    if (quoted) {
                        require(++length <= MAX_TOKEN) { "Session field too large" }
                        if (escaped) escaped = false else if (c == '\\') escaped = true else if (c == '"') { quoted = false; length = 0 }
                    } else if (c == '"') { quoted = true; length = 0 }
                    else if (!c.isWhitespace() && c !in "{}[],:" ) { require(++length <= 64) { "Invalid session token" } }
                    else length = 0
                }
                return n
            }
        }
        return gson.newJsonReader(tokens).use { json ->
            json.strictness = com.google.gson.Strictness.STRICT
            fun name(expected: String) { require(json.nextName() == expected) { "Invalid session field; expected $expected" } }
            fun text(limit: Int): String = json.nextString().also { require(it.length <= limit) { "Session field too large" } }
            fun bytes(limit: Int): ByteArray {
                val value = text(((limit + 2) / 3) * 4)
                require(value.length % 4 == 0 && value.all { it.isLetterOrDigit() && it.code < 128 || it in "+/=" }) { "Invalid Base64" }
                return java.util.Base64.getDecoder().decode(value).also { require(it.size <= limit) { "Session payload too large" } }
            }
            val retained = ExchangeHistory()
            json.beginObject(); name("format"); require(text(32) == "t4xsuite-session") { "Not a T4xSuite session" }
            name("version"); require(json.nextInt() == 1) { "Unsupported session version" }
            name("exchanges"); json.beginArray()
            var count = 0L
            while (json.hasNext()) {
                require(++count <= ExchangeHistory.MAX_EXCHANGES) { "Too many session exchanges" }
                json.beginObject()
                name("method"); val method = text(PlainHttpRequest.MAX_HEAD)
                name("target"); val target = text(PlainHttpRequest.MAX_HEAD)
                name("isHttps"); val https = json.nextBoolean()
                name("status"); val status = json.nextInt().also { require(it in 0..999) }
                name("elapsedMs"); val elapsed = json.nextLong().also { require(it >= 0) }
                name("time"); val time = text(128)
                name("state"); val state = ExchangeState.valueOf(text(32))
                name("requestBase64"); val request = bytes(MAX_WIRE).toString(Charsets.ISO_8859_1)
                name("responseHeadersBase64"); val headers = bytes(PlainHttpRequest.MAX_HEAD + 1024).toString(Charsets.ISO_8859_1)
                name("responseBodyBase64"); val body = bytes(PlainHttpRequest.MAX_BODY)
                name("responseMime"); val mime = text(PlainHttpRequest.MAX_HEAD)
                json.endObject()
                if (request.isNotEmpty()) {
                    require(method != "CONNECT") { "CONNECT captures must not contain decrypted requests" }
                    val parsed = PlainHttpRequest.parse(request.toByteArray(Charsets.ISO_8859_1), if (https) "https" else "http")
                    require(parsed != null && parsed.method == method && parsed.target == target) { "Invalid replay request" }
                }
                retained.add(ProxyExchange(count, method, target, https, time,
                    if (state == ExchangeState.PAUSED) ExchangeState.CAPTURED else state, status, request, headers, body, mime, elapsed))
            }
            json.endArray(); json.endObject()
            require(json.peek() == com.google.gson.stream.JsonToken.END_DOCUMENT) { "Trailing session data" }
            retained.snapshot()
        }
    }
}

class InterceptedRequest(
    val exchange: ProxyExchange,
    initial: String,
    private val answer: CompletableFuture<Decision> = CompletableFuture(),
) {
    private val original = initial
    private val completed = AtomicBoolean(false)

    val isPending: Boolean get() = !completed.get()

    fun continueOriginal(): Boolean = continueWith(original)

    fun continueWith(edited: String): Boolean {
        if (completed.get() || !PlainHttpRequest.validEdited(edited, original)) return false
        if (!completed.compareAndSet(false, true)) return false
        return answer.complete(Decision.Forward(edited))
    }

    fun drop(): Boolean {
        if (!completed.compareAndSet(false, true)) return false
        exchange.state = ExchangeState.DROPPED
        return answer.complete(Decision.Drop)
    }

    fun await(): Decision = try {
        answer.get(120, TimeUnit.SECONDS)
    } catch (_: Exception) {
        completed.set(true)
        exchange.state = ExchangeState.FAILED
        Decision.Timeout
    }

    fun cancel() {
        if (!completed.compareAndSet(false, true)) return
        exchange.state = ExchangeState.FAILED
        answer.complete(Decision.Drop)
    }
}

sealed interface Decision {
    data class Forward(val request: String) : Decision
    data object Drop : Decision
    data object Timeout : Decision
}

class InterceptedResponse(
    val exchange: ProxyExchange,
    initial: String,
    private val answer: CompletableFuture<ResponseDecision> = CompletableFuture(),
) {
    private val original = initial
    private val completed = AtomicBoolean(false)

    val isPending: Boolean get() = !completed.get()

    fun continueOriginal(): Boolean = continueWith(original)

    fun continueWith(edited: String): Boolean {
        if (!ResponseEditor.validEdited(edited, original)) return false
        if (!completed.compareAndSet(false, true)) return false
        return answer.complete(ResponseDecision.Forward(edited))
    }

    fun drop(): Boolean {
        if (!completed.compareAndSet(false, true)) return false
        exchange.state = ExchangeState.DROPPED
        return answer.complete(ResponseDecision.Drop)
    }

    fun await(): ResponseDecision = try {
        answer.get(120, TimeUnit.SECONDS)
    } catch (_: Exception) {
        completed.set(true)
        exchange.state = ExchangeState.FAILED
        ResponseDecision.Timeout
    }

    fun cancel() {
        if (!completed.compareAndSet(false, true)) return
        exchange.state = ExchangeState.FAILED
        answer.complete(ResponseDecision.Drop)
    }
}

sealed interface ResponseDecision {
    data class Forward(val response: String) : ResponseDecision
    data object Drop : ResponseDecision
    data object Timeout : ResponseDecision
}

private object ResponseEditor {
    fun validEdited(candidate: String, original: String): Boolean {
        val bytes = candidate.toByteArray(Charsets.ISO_8859_1)
        if (bytes.size > PlainHttpRequest.MAX_HEAD + PlainHttpRequest.MAX_BODY) return false
        val split = candidate.indexOf("\r\n\r\n")
        if (split !in 1..PlainHttpRequest.MAX_HEAD) return false
        val lines = candidate.substring(0, split).split("\r\n")
        if (lines.size > 101 || !Regex("HTTP/1\\.1 [1-5][0-9]{2}(?: [\\x20-\\x7E]*)?").matches(lines.firstOrNull().orEmpty())) return false
        val headers = lines.drop(1).map { line ->
            val colon = line.indexOf(':')
            if (colon <= 0) return false
            val name = line.substring(0, colon)
            val value = line.substring(colon + 1).trim()
            if (!Regex("[!#$%&'*+.^_`|~0-9A-Za-z-]+").matches(name) || value.any { it.code < 0x20 && it != '\t' || it.code == 0x7f }) return false
            name.lowercase(Locale.ROOT) to value
        }
        if (headers.groupBy { it.first }.any { it.value.size > 1 && it.key in setOf("content-length", "transfer-encoding") }) return false
        if (headers.any { it.first == "transfer-encoding" }) return false
        val declared = headers.singleOrNull { it.first == "content-length" }?.second?.toLongOrNull()
        if (headers.any { it.first == "content-length" } && declared == null) return false
        val length = declared ?: 0L
        if (length !in 0..PlainHttpRequest.MAX_BODY || bytes.size != split + 4 + length.toInt()) return false
        return original.substringBefore("\r\n").startsWith("HTTP/")
    }
}

data class PlainHttpRequest(val method: String, val authority: String, val target: String, val raw: String, val scheme: String = "http") {
    companion object {
        const val MAX_HEAD = 32 * 1024
        const val MAX_BODY = 1024 * 1024
        private val TOKEN = Regex("[!#$%&'*+.^_`|~0-9A-Za-z-]+")
        private val AUTHORITY = Regex("(?:[A-Za-z0-9.-]+|\\[[0-9A-Fa-f:.]+])(?::[0-9]{1,5})?")

        fun parse(bytes: ByteArray, requiredScheme: String? = "http"): PlainHttpRequest? {
            val raw = bytes.toString(Charsets.ISO_8859_1)
            if (raw.length > MAX_HEAD + MAX_BODY || raw.any { it == '\u0000' }) return null
            val split = raw.indexOf("\r\n\r\n")
            if (split !in 1..MAX_HEAD) return null
            val head = raw.substring(0, split)
            val lines = head.split("\r\n")
            if (lines.size > 101 || lines.any { '\n' in it || '\r' in it }) return null
            val line = lines.first().split(' ')
            if (line.size != 3 || !TOKEN.matches(line[0]) || line[2] != "HTTP/1.1") return null
            val url = try { java.net.URI(line[1]) } catch (_: Exception) { return null }
            if ((requiredScheme != null && !url.scheme.equals(requiredScheme, true)) ||
                (requiredScheme == null && url.scheme?.lowercase(Locale.ROOT) !in setOf("http", "https")) ||
                url.rawUserInfo != null || url.host.isNullOrBlank() || url.rawFragment != null ||
                (url.port != -1 && url.port !in 1..65535)) return null
            val headers = lines.drop(1).map { text ->
                val index = text.indexOf(':')
                if (index !in 1..256 || text.startsWith(' ') || text.startsWith('\t')) return null
                val name = text.substring(0, index)
                val value = text.substring(index + 1).trim()
                if (!TOKEN.matches(name) || value.any { (it.code < 0x20 && it != '\t') || it.code == 0x7f }) return null
                name.lowercase(Locale.ROOT) to value
            }
            if (headers.groupBy { it.first }.any { it.value.size > 1 }) return null
            if (headers.any { it.first in setOf("transfer-encoding", "expect", "upgrade", "proxy-authorization") }) return null
            val lengths = headers.filter { it.first == "content-length" }.map { it.second }
            if (lengths.size > 1) return null
            val length = lengths.firstOrNull()?.toLongOrNull() ?: if (lengths.isEmpty()) 0 else return null
            if (length !in 0..MAX_BODY.toLong() || bytes.size != split + 4 + length.toInt()) return null
            val authority = url.rawAuthority ?: return null
            if (!AUTHORITY.matches(authority) || authority.contains('@')) return null
            val hostHeaders = headers.filter { it.first == "host" }
            if (hostHeaders.size != 1 || !hostHeaders.single().second.equals(authority, true)) return null
            return PlainHttpRequest(line[0].uppercase(Locale.ROOT), authority, line[1], raw, url.scheme.lowercase(Locale.ROOT))
        }

        fun validEdited(candidate: String, original: String): Boolean {
            if (candidate.toByteArray(Charsets.ISO_8859_1).size > MAX_HEAD + MAX_BODY) return false
            val candidateBytes = candidate.toByteArray(Charsets.ISO_8859_1)
            val before = parse(original.toByteArray(Charsets.ISO_8859_1), null) ?: return false
            val parsed = parse(candidateBytes, before.scheme) ?: return false
            if (parsed.method == "CONNECT") return false
            if (!parsed.authority.equals(before.authority, true)) return false
            return true
        }
    }
}
