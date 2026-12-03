package dev.t4xsuite.proxy

import java.io.ByteArrayOutputStream
import java.io.BufferedInputStream
import java.io.EOFException
import java.io.InputStream
import java.io.InterruptedIOException
import java.io.Writer
import com.google.gson.Strictness
import com.google.gson.stream.JsonReader
import com.google.gson.stream.JsonToken
import com.google.gson.stream.JsonWriter
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URI
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.util.zip.GZIPInputStream
import java.util.zip.InflaterInputStream
import java.util.zip.Inflater
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/** User-triggered direct HTTP(S), independent of browser/proxy/interception state. */
object RepeaterClient {
    // Intruder Lite uses the exact direct transport below; TLS/capture policy is not configurable.
    const val MAX_FUZZ_REQUESTS = 500
    const val MAX_FUZZ_RETAINED = 32L * 1024 * 1024
    data class FuzzResult(val payload: String, val status: Int, val length: Int, val elapsedMs: Long,
        @Volatile var raw: String?, val error: String?, val truncated: Boolean)

    fun numberPayloads(from: Long, to: Long, step: Long): List<String> {
        require(step != 0L && (from <= to && step > 0 || from >= to && step < 0)) { "Step must move From toward To." }
        val result = mutableListOf<String>(); var n = java.math.BigInteger.valueOf(from)
        val end = java.math.BigInteger.valueOf(to); val delta = java.math.BigInteger.valueOf(step)
        while (if (step > 0) n <= end else n >= end) {
            require(result.size < MAX_FUZZ_REQUESTS) { "Maximum 500 payloads per run." }
            result.add(n.toString()); n += delta
        }
        return result
    }
    fun wordPayloads(text: String): List<String> {
        require(text.length <= 256 * 1024) { "Wordlist exceeds 256 Ki characters." }
        val rows = text.lineSequence().filter { it.isNotEmpty() }.toList()
        require(rows.size in 1..MAX_FUZZ_REQUESTS && rows.all { it.length <= 4096 && it.none { c -> c == '\r' || c == '\n' || c.code > 255 || c == '\u0000' } }) {
            "Use 1–500 nonempty Latin-1 payloads, at most 4096 characters each; no newlines/NUL."
        }
        return rows
    }
    fun fuzzRequest(template: String, payload: String, scheme: String): String {
        require(template.length <= PlainHttpRequest.MAX_HEAD + PlainHttpRequest.MAX_BODY && template.count { it == '§' } in 2..32 && template.count { it == '§' } % 2 == 0) {
            "Mark 1–16 positions with paired §value§ delimiters."
        }
        require(payload.length <= 4096 && payload.none { it == '\r' || it == '\n' || it == '\u0000' || it.code > 255 || it == '§' }) { "Invalid payload bytes." }
        val base = HttpMessageEditor.request(template.replace("§", ""), repeaterScheme = scheme)
        val replaced = buildString {
            var i = 0
            while (i < template.length) {
                if (template[i] != '§') append(template[i++]) else {
                    val end = template.indexOf('§', i + 1); require(end >= 0); append(payload); i = end + 1
                }
            }
        }
        val raw = HttpMessageEditor.request(replaced, repeaterScheme = scheme)
        val before = PlainHttpRequest.parse(base.toByteArray(Charsets.ISO_8859_1), null)!!
        val after = PlainHttpRequest.parse(raw.toByteArray(Charsets.ISO_8859_1), null)!!
        require(before.scheme == after.scheme && before.authority.equals(after.authority, true) && before.method == after.method) {
            "Intruder cannot change the target origin, transport or method."
        }
        return raw
    }
    class FuzzRun(private val template: String, payloads: List<String>, private val scheme: String, private val delayMs: Long) {
        private val payloads = payloads.also { require(it.size in 1..MAX_FUZZ_REQUESTS) }.toList()
        private val cancelled = AtomicBoolean(false)
        private val active = AtomicReference<Call?>()
        private val runner = AtomicReference<Thread?>()
        private val started = AtomicBoolean(false)
        private val responses = java.util.ArrayDeque<FuzzResult>()
        private var retained = 0L
        val isCancelled get() = cancelled.get()
        fun cancel() { cancelled.set(true); active.get()?.cancel(); runner.get()?.interrupt() }
        /** Explicit worker entry. Validate the entire bounded run before opening any socket. */
        fun execute(onResult: (FuzzResult) -> Unit) {
            check(started.compareAndSet(false, true)) { "A run can start only once." }
            runner.set(Thread.currentThread())
            try {
                require(delayMs in 150L..300L)
                payloads.forEach {
                    if (cancelled.get()) return
                    fuzzRequest(template, it, scheme)
                }
                for ((index, payload) in payloads.withIndex()) {
                    if (cancelled.get()) break
                    val call = newCall(fuzzRequest(template, payload, scheme)); active.set(call)
                    if (cancelled.get()) { call.cancel(); break }
                    val start = System.nanoTime()
                    val result = runCatching { call.execute() }
                    val elapsedMs = (System.nanoTime() - start) / 1_000_000
                    active.compareAndSet(call, null)
                    if (cancelled.get()) break
                    val raw = result.getOrNull()
                    val capture = raw?.let { capture(it, template.substringBefore(' ')) }
                    val code = capture?.rawHeaders?.removeSuffix("\r\n\r\n")?.substringAfterLast("\r\n\r\n")
                        ?.substringBefore("\r\n")?.split(' ')?.getOrNull(1)?.toIntOrNull() ?: 0
                    val row = FuzzResult(payload, code, capture?.wireBytes?.size ?: 0, elapsedMs,
                        raw, result.exceptionOrNull()?.message, capture?.truncated == true)
                    if (raw != null) {
                        responses.addLast(row); retained += raw.length * 2L
                        while (retained > MAX_FUZZ_RETAINED && responses.isNotEmpty()) {
                            val old = responses.removeFirst(); retained -= (old.raw?.length ?: 0) * 2L; old.raw = null
                        }
                    }
                    onResult(row)
                    if (index < payloads.lastIndex && !cancelled.get()) Thread.sleep(delayMs)
                }
            } catch (e: InterruptedException) { if (!cancelled.get()) throw e }
            finally { active.getAndSet(null)?.cancel(); runner.set(null) }
        }
    }
    // End Intruder Lite.

    const val MAX_RESPONSE = 2 * 1024 * 1024
    private const val CONNECT_TIMEOUT = 8_000
    private const val READ_TIMEOUT = 30_000

    fun newCall(raw: String): Call = Call(raw)
    fun send(raw: String): String = newCall(raw).execute()

    const val MAX_DISPLAY = 256 * 1024

    /** One retained response. Wire bytes never contain display notes or decoded content. */
    data class Response(
        val wireBytes: ByteArray,
        val rawHeaders: String,
        val rawBodyBytes: ByteArray,
        val decodedBodyBytes: ByteArray?,
        val textBody: String?,
        val contentType: String,
        val displayText: String,
        val prettyText: String,
        val truncated: Boolean
    ) {
        val rawText: String get() = wireBytes.toString(Charsets.ISO_8859_1)
        val isBinary: Boolean get() = textBody == null
        fun hexText(): String = hex(wireBytes)
        fun imageBytes(): ByteArray? = decodedBodyBytes?.let { iconImage(it) }
    }

    /** BitmapFactory does not read ICO containers: unwrap a PNG or ordinary uncompressed DIB. */
    private fun iconImage(bytes: ByteArray): ByteArray {
        if (bytes.size < 6 || bytes[0] != 0.toByte() || bytes[1] != 0.toByte() || bytes[2] != 1.toByte() || bytes[3] != 0.toByte()) return bytes
        val source = ByteBuffer.wrap(bytes).order(java.nio.ByteOrder.LITTLE_ENDIAN)
        val count = source.getShort(4).toInt() and 65535
        if (count !in 1..256 || 6 + 16 * count > bytes.size) return bytes
        val entries = (0 until count).map { 6 + 16 * it }.sortedByDescending {
            val w = (bytes[it].toInt() and 255).let { n -> if (n == 0) 256 else n }
            val h = (bytes[it + 1].toInt() and 255).let { n -> if (n == 0) 256 else n }
            w * h
        }
        for (entry in entries) {
            val size = source.getInt(entry + 8)
            val offset = source.getInt(entry + 12)
            if (size < 8 || offset < 6 + 16 * count || offset.toLong() + size > bytes.size) continue
            if (bytes.copyOfRange(offset, offset + 8).contentEquals(byteArrayOf(-119, 80, 78, 71, 13, 10, 26, 10)))
                return bytes.copyOfRange(offset, offset + size)
            if (size < 40 || source.getInt(offset) != 40) continue
            val width = source.getInt(offset + 4)
            val doubleHeight = source.getInt(offset + 8)
            val bits = source.getShort(offset + 14).toInt() and 65535
            if (width !in 1..256 || doubleHeight !in 2..512 || doubleHeight % 2 != 0 ||
                source.getShort(offset + 12).toInt() != 1 || bits !in setOf(1, 4, 8, 24, 32) || source.getInt(offset + 16) != 0) continue
            val colors = if (bits <= 8) source.getInt(offset + 32).let { if (it == 0) 1 shl bits else it } else 0
            if (colors !in 0..256) continue
            val pixelOffset = 40 + 4 * colors
            val pixelSize = ((width * bits + 31) / 32) * 4 * (doubleHeight / 2)
            if (pixelOffset.toLong() + pixelSize > size) continue
            val bmp = ByteArray(14 + pixelOffset + pixelSize)
            val target = ByteBuffer.wrap(bmp).order(java.nio.ByteOrder.LITTLE_ENDIAN)
            bmp[0] = 66; bmp[1] = 77
            target.putInt(2, bmp.size); target.putInt(10, 14 + pixelOffset)
            System.arraycopy(bytes, offset, bmp, 14, bmp.size - 14)
            target.putInt(22, doubleHeight / 2); target.putInt(34, pixelSize)
            return bmp
        }
        return bytes
    }

    /** Compatibility display; transport and callers outside the viewer remain unchanged. */
    fun display(raw: String, method: String = "GET"): String = capture(raw, method).displayText

    /** Conservative linear scan, not a backtracking regex over hostile HTML. Native text only. */
    fun staticHtml(source: String): String {
        require(source.length <= MAX_DISPLAY)
        val result = StringBuilder()
        var cursor = 0
        while (cursor < source.length) {
            val open = source.indexOf('<', cursor)
            if (open < 0) { result.append(source, cursor, source.length); break }
            result.append(source, cursor, open)
            val end = source.indexOf('>', open + 1)
            if (end < 0) { result.append(source, open, source.length); break }
            var nameEnd = open + 1
            while (nameEnd < end && source[nameEnd].isLetter()) nameEnd++
            val name = source.substring(open + 1, nameEnd).lowercase(Locale.ROOT)
            val boundary = nameEnd == end || source[nameEnd].isWhitespace() || source[nameEnd] == '/'
            if (boundary && name in setOf("script", "style", "iframe", "object")) {
                val close = source.indexOf("</$name", end + 1, ignoreCase = true)
                if (close < 0) break // Incomplete active element: omit the remainder rather than interpret it.
                val closeEnd = source.indexOf('>', close + name.length + 2)
                if (closeEnd < 0) break
                cursor = closeEnd + 1
            } else {
                if (!boundary || name !in setOf("img", "embed", "link")) result.append(source, open, end + 1)
                cursor = end + 1
            }
        }
        return result.toString()
    }

    /** Presentation only: parse/decode once off-thread, retain the original capped capture. */
    fun capture(raw: String, method: String = "GET"): Response {
        val marker = "\n[Response capture truncated at 2 MiB]"
        val truncated = raw.length == MAX_RESPONSE + marker.length && raw.endsWith(marker)
        val captured = if (truncated) raw.removeSuffix(marker) else raw
        require(captured.length <= MAX_RESPONSE) { "Response exceeds capture limit." }
        val wireBytes = captured.toByteArray(Charsets.ISO_8859_1)
        fun headersOnly(prefix: String): Response = Response(wireBytes, prefix, byteArrayOf(), byteArrayOf(), "", "",
            prefix + if (truncated) marker else "", prefix + if (truncated) marker else "", truncated)
        var offset = 0
        var headEnd: Int
        var fields: List<Pair<String, String>>
        var status: Int
        while (true) {
            headEnd = captured.indexOf("\r\n\r\n", offset)
            if (headEnd < 0) return headersOnly(captured)
            val lines = captured.substring(offset, headEnd).split("\r\n")
            status = lines.first().split(' ').getOrNull(1)?.toIntOrNull() ?: return headersOnly(captured)
            fields = lines.drop(1).map { it.substringBefore(':').lowercase(Locale.ROOT) to it.substringAfter(':', "").trim() }
            if (status !in 100..199 || status == 101) break
            offset = headEnd + 4
        }
        val prefix = captured.substring(0, headEnd + 4)
        if (method.equals("HEAD", true) || status in setOf(101, 204, 304)) return headersOnly(prefix)
        val wireBody = captured.substring(headEnd + 4).toByteArray(Charsets.ISO_8859_1)
        var bytes = wireBody
        val notes = mutableListOf<String>()
        var trailers = ""
        var hexReason: String? = null
        val transfer = fields.filter { it.first == "transfer-encoding" }.flatMap { it.second.split(',') }.map { it.trim().lowercase(Locale.ROOT) }
        if (transfer.isNotEmpty()) {
            if (transfer == listOf("chunked") && !truncated) {
                val decoded = runCatching { dechunk(bytes) }
                if (decoded.isSuccess) {
                    bytes = decoded.getOrThrow().first
                    trailers = decoded.getOrThrow().second
                    notes.add("dechunked")
                }
                else hexReason = "Incomplete chunk framing"
            } else hexReason = "Encoded or truncated transfer body"
        }
        val encodings = fields.filter { it.first == "content-encoding" }.flatMap { it.second.split(',') }
            .map { it.trim().lowercase(Locale.ROOT) }.filter { it != "identity" }
        if (hexReason == null && encodings.isNotEmpty()) {
            val decoded = runCatching {
                var content = bytes
                for (encoding in encodings.asReversed()) {
                    content = when (encoding) {
                        "gzip", "x-gzip" -> GZIPInputStream(content.inputStream()).use { boundedInflate(it) }
                        "deflate" -> runCatching { InflaterInputStream(content.inputStream()).use { boundedInflate(it) } }
                            .getOrElse {
                                val inflater = Inflater(true)
                                try { InflaterInputStream(content.inputStream(), inflater).use { boundedInflate(it) } }
                                finally { inflater.end() }
                            }
                        else -> throw IllegalArgumentException("Unsupported content encoding: $encoding")
                    }
                }
                content
            }
            if (decoded.isSuccess) { bytes = decoded.getOrThrow(); notes.add(encodings.joinToString(", ") + " decoded") }
            else hexReason = "${encodings.joinToString(", ")} encoded body (unsupported, incomplete or over decoded limit)"
        }
        val type = fields.firstOrNull { it.first == "content-type" }?.second.orEmpty()
        val charset = Regex("charset\\s*=\\s*[\"']?([^;\\s\"']+)", RegexOption.IGNORE_CASE).find(type)?.groupValues?.get(1)?.lowercase(Locale.ROOT)
        val binaryType = type.substringBefore(';').trim().lowercase(Locale.ROOT).let {
            (it.startsWith("image/") && it != "image/svg+xml") || it.startsWith("audio/") || it.startsWith("video/") ||
                it in setOf("application/octet-stream", "application/pdf", "application/zip", "application/gzip", "application/x-protobuf", "application/protobuf")
        }
        var text: String? = null
        if (hexReason == null && !binaryType) {
            text = when (charset) {
                null, "utf-8", "utf8", "us-ascii" -> runCatching {
                    Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString()
                }.getOrNull() ?: if (charset == null && type.startsWith("text/", true)) bytes.toString(Charsets.ISO_8859_1) else null
                "iso-8859-1", "latin1", "latin-1" -> bytes.toString(Charsets.ISO_8859_1)
                else -> null
            }
            if (text?.any { (it.code < 32 && it !in "\r\n\t") || it.code in 127..159 } == true) text = null
        }
        val body = if (text != null) text else {
            notes.add("${hexReason ?: if (binaryType) "Binary content" else "Non-text or unsupported charset"}; hex view, ${bytes.size} bytes")
            hex(bytes)
        }
        val note = if (notes.isEmpty()) "" else "[Display: ${notes.joinToString("; ")}. Original headers retained.]\n"
        val tail = (if (trailers.isNotEmpty()) "\n[Response trailers]\n$trailers" else "") + if (truncated) marker else ""
        val display = prefix + boundedDisplay(note + body, tail)
        val pretty = if (text == null) display else prefix + boundedDisplay(note + prettyJson(text), tail)
        return Response(wireBytes, prefix, wireBody, if (hexReason == null) bytes else null,
            text, type.substringBefore(';').trim().lowercase(Locale.ROOT), display, pretty, truncated)
    }

    /** Strict streaming JSON, preserving duplicate names/number lexemes; no recursive tree. */
    private fun prettyJson(text: String): String {
        if (text.length > MAX_DISPLAY) return text
        return runCatching {
            val output = StringBuilder()
            val sink = object : Writer() {
                override fun write(chars: CharArray, offset: Int, length: Int) {
                    require(output.length + length <= MAX_DISPLAY) { "Pretty JSON exceeds display limit." }
                    output.append(chars, offset, length)
                }
                override fun flush() = Unit
                override fun close() = Unit
            }
            val reader = JsonReader(text.reader()).apply { strictness = Strictness.STRICT }
            val writer = JsonWriter(sink).apply { setIndent("  "); strictness = Strictness.STRICT }
            var depth = 0
            var tokens = 0
            while (true) {
                require(++tokens <= 65536 && depth <= 64) { "JSON preview complexity limit." }
                when (reader.peek()) {
                    JsonToken.BEGIN_OBJECT -> { reader.beginObject(); writer.beginObject(); depth++ }
                    JsonToken.END_OBJECT -> { reader.endObject(); writer.endObject(); depth-- }
                    JsonToken.BEGIN_ARRAY -> { reader.beginArray(); writer.beginArray(); depth++ }
                    JsonToken.END_ARRAY -> { reader.endArray(); writer.endArray(); depth-- }
                    JsonToken.NAME -> writer.name(reader.nextName())
                    JsonToken.STRING -> writer.value(reader.nextString())
                    JsonToken.NUMBER -> writer.jsonValue(reader.nextString())
                    JsonToken.BOOLEAN -> writer.value(reader.nextBoolean())
                    JsonToken.NULL -> { reader.nextNull(); writer.nullValue() }
                    JsonToken.END_DOCUMENT -> break
                }
            }
            writer.close()
            output.toString()
        }.getOrElse { text }
    }

    private fun boundedDisplay(value: String, suffix: String = ""): String {
        var end = minOf(value.length, MAX_DISPLAY)
        if (end in 1 until value.length && value[end - 1].isHighSurrogate() && value[end].isLowSurrogate()) end--
        return value.substring(0, end) +
            (if (end < value.length) "\n[Display truncated at 262,144 UTF-16 code units]" else "") + suffix
    }

    private fun boundedInflate(input: InputStream): ByteArray {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        while (true) {
            val count = input.read(buffer, 0, minOf(buffer.size, MAX_RESPONSE - out.size() + 1))
            if (count < 0) return out.toByteArray()
            require(out.size() + count <= MAX_RESPONSE) { "Decoded response exceeds 2 MiB." }
            out.write(buffer, 0, count)
        }
    }

    private fun dechunk(bytes: ByteArray): Pair<ByteArray, String> {
        val raw = bytes.toString(Charsets.ISO_8859_1)
        val out = ByteArrayOutputStream()
        var offset = 0
        while (true) {
            val end = raw.indexOf("\r\n", offset)
            require(end >= offset)
            val size = raw.substring(offset, end).substringBefore(';').trim().toLongOrNull(16)
            require(size != null && size in 0..MAX_RESPONSE.toLong())
            offset = end + 2
            if (size == 0L) return out.toByteArray() to raw.substring(offset).removeSuffix("\r\n")
            require(size <= bytes.size - offset && offset + size + 2 <= bytes.size)
            out.write(bytes, offset, size.toInt())
            offset += size.toInt()
            require(raw.startsWith("\r\n", offset))
            offset += 2
        }
    }

    private fun hex(bytes: ByteArray): String {
        val alphabet = "0123456789ABCDEF"
        val out = StringBuilder()
        // Hex expands bytes; bound before allocating a display-sized string.
        val limit = minOf(bytes.size, 48 * 1024)
        for (offset in 0 until limit step 16) {
            out.append(offset.toString(16).padStart(8, '0')).append("  ")
            for (i in 0..15) {
                if (offset + i < limit) {
                    val n = bytes[offset + i].toInt() and 255
                    out.append(alphabet[n ushr 4]).append(alphabet[n and 15]).append(' ')
                } else out.append("   ")
            }
            out.append(" |")
            for (i in offset until minOf(offset + 16, limit)) {
                val n = bytes[i].toInt() and 255
                out.append(if (n in 32..126) n.toChar() else '.')
            }
            out.append("|\n")
        }
        if (limit < bytes.size) out.append("[Hex preview truncated at 48 KiB; ${bytes.size} captured bytes retained]")
        return out.toString()
    }

    /** One socket per explicit send, with cancellation during connect/TLS/read/write. */
    class Call internal constructor(private val raw: String) {
        private val started = AtomicBoolean(false)
        private val cancelled = AtomicBoolean(false)
        private val activeSocket = AtomicReference<Socket?>()
        val isCancelled: Boolean get() = cancelled.get()

        fun cancel() {
            cancelled.set(true)
            runCatching { activeSocket.get()?.close() }
        }

        fun execute(): String {
            check(started.compareAndSet(false, true)) { "Create a new call for each send." }
            checkCancelled()
            require(raw.all { it.code <= 255 }) { "Encode non-Latin request text before sending." }
            val request = PlainHttpRequest.parse(raw.toByteArray(Charsets.ISO_8859_1), null)
            require(request != null && request.method != "CONNECT") { "Invalid HTTP(S) request" }
            val uri = URI(request.target)
            val host = uri.host.removeSurrounding("[", "]")
            val port = if (uri.port > 0) uri.port else if (request.scheme == "https") 443 else 80
            val path = uri.rawPath.orEmpty().ifEmpty { "/" } + uri.rawQuery?.let { "?$it" }.orEmpty()
            val wire = "${request.method} $path HTTP/1.1" + withClose(raw).substring(raw.indexOf("\r\n"))
            return Socket(Proxy.NO_PROXY).use { socket ->
                activeSocket.set(socket)
                try {
                    checkCancelled()
                    socket.connect(InetSocketAddress(host, port), CONNECT_TIMEOUT)
                    socket.soTimeout = READ_TIMEOUT
                    checkCancelled()
                    if (request.scheme == "https") {
                        val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                        (factory.createSocket(socket, host, port, true) as SSLSocket).use { tls ->
                            tls.soTimeout = READ_TIMEOUT
                            tls.sslParameters = tls.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
                            tls.startHandshake()
                            checkCancelled()
                            exchange(tls, wire, request.method)
                        }
                    } else {
                        exchange(socket, wire, request.method)
                    }
                } finally {
                    activeSocket.compareAndSet(socket, null)
                }
            }
        }

        private fun checkCancelled() {
            if (cancelled.get()) throw InterruptedIOException("Request cancelled.")
        }
    }

    private fun withClose(raw: String): String {
        val split = raw.indexOf("\r\n\r\n")
        val lines = raw.substring(0, split).split("\r\n").filterNot {
            it.substringBefore(':').equals("connection", true) || it.substringBefore(':').equals("proxy-connection", true)
        }
        return (lines + "Connection: close").joinToString("\r\n") + "\r\n\r\n" + raw.substring(split + 4)
    }

    private fun exchange(socket: Socket, raw: String, method: String): String {
        socket.getOutputStream().apply { write(raw.toByteArray(Charsets.ISO_8859_1)); flush() }
        return ResponseReader(BufferedInputStream(socket.getInputStream())).read(method)
    }

    /** Keep raw status/headers/body, but finish on HTTP framing rather than waiting for EOF. */
    private class ResponseReader(private val input: InputStream) {
        private val out = ByteArrayOutputStream()
        private val buffer = ByteArray(8192)

        fun read(method: String): String {
            try {
                var interim = 0
                while (true) {
                    val head = header()
                    val lines = head.removeSuffix("\r\n\r\n").split("\r\n")
                    require(Regex("HTTP/1\\.[01] [1-5][0-9]{2}(?: [\\x20-\\x7E]*)?").matches(lines.first())) { "Invalid response status line." }
                    val status = lines.first().substring(9, 12).toInt()
                    val fields = lines.drop(1).map { line ->
                        val colon = line.indexOf(':')
                        require(colon > 0 && Regex("[!#$%&'*+.^_`|~0-9A-Za-z-]+").matches(line.substring(0, colon)) &&
                            line.substring(colon + 1).none { (it.code < 0x20 && it != '\t') || it.code == 0x7f }) { "Invalid response header." }
                        line.substring(0, colon).lowercase(Locale.ROOT) to line.substring(colon + 1).trim()
                    }
                    if (status in 100..199 && status != 101) {
                        require(++interim <= 8) { "Too many informational responses." }
                        continue
                    }
                    if (method == "HEAD" || status in setOf(101, 204, 304)) return result()
                    val transfer = fields.filter { it.first == "transfer-encoding" }.flatMap { it.second.split(',') }
                        .map { it.trim().lowercase(Locale.ROOT) }
                    val lengths = fields.filter { it.first == "content-length" }.map { it.second }
                    require(lengths.size <= 1 && !(transfer.isNotEmpty() && lengths.isNotEmpty())) { "Ambiguous response framing." }
                    when {
                        transfer.lastOrNull() == "chunked" -> chunks()
                        transfer.isNotEmpty() -> untilClose()
                        lengths.isNotEmpty() -> {
                            require(lengths.single().matches(Regex("[0-9]+"))) { "Invalid response Content-Length." }
                            val length = lengths.single().toLongOrNull()
                            require(length != null && length >= 0) { "Invalid response Content-Length." }
                            exactly(length)
                        }
                        else -> untilClose()
                    }
                    return result()
                }
            } catch (_: CaptureLimit) {
                return result() + "\n[Response capture truncated at 2 MiB]"
            }
        }

        private fun result(): String = out.toString(Charsets.ISO_8859_1.name())

        private fun byte(): Int {
            val next = input.read()
            if (next < 0) throw EOFException("Response ended before its declared length.")
            if (out.size() >= MAX_RESPONSE) throw CaptureLimit()
            out.write(next)
            return next
        }

        private fun line(): String {
            val text = ByteArrayOutputStream()
            while (text.size() < PlainHttpRequest.MAX_HEAD) {
                val next = byte()
                if (next == 13) {
                    require(byte() == 10) { "Response requires CRLF line endings." }
                    return text.toString(Charsets.ISO_8859_1.name())
                }
                require(next != 10) { "Response requires CRLF line endings." }
                text.write(next)
            }
            throw IllegalArgumentException("Response line exceeds 32 KiB.")
        }

        private fun header(): String {
            val start = out.size()
            val text = StringBuilder()
            while (true) {
                val next = line()
                require(out.size() - start <= PlainHttpRequest.MAX_HEAD) { "Response headers exceed 32 KiB." }
                text.append(next).append("\r\n")
                if (next.isEmpty()) return text.toString()
            }
        }

        private fun exactly(length: Long) {
            var left = length
            while (left > 0) {
                val count = input.read(buffer, 0, minOf(buffer.size.toLong(), left, (MAX_RESPONSE - out.size() + 1).toLong()).toInt())
                if (count < 0) throw EOFException("Response ended before its declared length.")
                val keep = minOf(count, MAX_RESPONSE - out.size())
                out.write(buffer, 0, keep)
                if (keep < count) throw CaptureLimit()
                left -= count
            }
        }

        private fun untilClose() {
            while (true) {
                val count = input.read(buffer, 0, minOf(buffer.size, MAX_RESPONSE - out.size() + 1))
                if (count < 0) return
                val keep = minOf(count, MAX_RESPONSE - out.size())
                out.write(buffer, 0, keep)
                if (keep < count) throw CaptureLimit()
            }
        }

        private fun chunks() {
            while (true) {
                val value = line().substringBefore(';').trim()
                require(value.matches(Regex("[0-9A-Fa-f]+"))) { "Invalid chunk size." }
                val size = value.toLongOrNull(16)
                require(size != null && size >= 0) { "Invalid chunk size." }
                if (size == 0L) {
                    val start = out.size()
                    while (true) {
                        val trailer = line()
                        require(out.size() - start <= PlainHttpRequest.MAX_HEAD) { "Response trailers exceed 32 KiB." }
                        if (trailer.isEmpty()) return
                        require(trailer.indexOf(':') > 0) { "Invalid response trailer." }
                    }
                }
                exactly(size)
                require(byte() == 13 && byte() == 10) { "Invalid chunk terminator." }
            }
        }
    }

    private class CaptureLimit : java.io.IOException()
}
