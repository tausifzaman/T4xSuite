package dev.t4xsuite.proxy

import java.net.URI
import java.util.Base64

/** UI-only canonicalization. The network parser remains strict and rejects ambiguous framing. */
object HttpMessageEditor {
    // HTTP presentation palette only; never used to parse, validate or send traffic.
    fun methodColorHex(method: String): String = when (method) {
        "GET" -> "#76C182"
        "POST" -> "#E0B170"
        "PUT" -> "#5D83D4"
        "PATCH" -> "#CE75A6"
        "DELETE" -> "#CC5652"
        "HEAD" -> "#C353D7"
        "OPTIONS" -> "#C1B4E9"
        "CONNECT" -> "#DBDBDB"
        "TRACE" -> "#D9D9D9"
        else -> "#DADADA"
    }

    fun statusColorHex(status: Int): String? = when (status) {
        in 200..299 -> "#76C182"
        in 400..599 -> "#CC5652"
        else -> null
    }
    // End HTTP presentation palette.

    // Workbench exports: validation is shared with direct sends; no shell/interpreter execution.
    fun copyAsCurl(text: String, scheme: String = "https"): String {
        val raw = request(text, repeaterScheme = scheme)
        val parsed = PlainHttpRequest.parse(raw.toByteArray(Charsets.ISO_8859_1), null)!!
        fun quote(s: String): String {
            if (s.all { it.code in 1..127 }) return "'" + s.replace("'", "'\"'\"'") + "'"
            require(s.all { it.code in 1..255 }) { "Request contains non-byte text." }
            // Bash/ANSI-C quoting preserves non-ASCII wire bytes instead of terminal UTF-8.
            return "$'" + buildString { s.forEach { c -> append(when (c) {
                '\\' -> "\\\\"; '\'' -> "\\'"; else -> if (c.code in 32..126) c.toString() else "\\x%02x".format(c.code)
            }) } } + "'"
        }
        val fields = raw.substringBefore("\r\n\r\n").split("\r\n").drop(1)
            .filterNot { it.substringBefore(':').equals("Content-Length", true) }
        val body = raw.substringAfter("\r\n\r\n")
        return (listOf("curl -X ${quote(parsed.method)} ${quote(parsed.target)}", "  --globoff --path-as-is") +
            fields.map { "  -H ${quote(it)}" } + if (body.isNotEmpty()) listOf("  --data-raw ${quote(body)}") else emptyList())
            .joinToString(" \\\n")
    }

    fun copyAsPython(text: String, scheme: String = "https"): String {
        val raw = request(text, repeaterScheme = scheme)
        val parsed = PlainHttpRequest.parse(raw.toByteArray(Charsets.ISO_8859_1), null)!!
        fun literal(s: String, bytes: Boolean = false): String = (if (bytes) "b" else "") + "'" + buildString {
            s.forEach { c -> when (c) {
                '\\' -> append("\\\\"); '\'' -> append("\\'"); '\r' -> append("\\r"); '\n' -> append("\\n"); '\t' -> append("\\t")
                else -> if (c.code in 32..126) append(c) else if (c.code <= 255) append("\\x%02x".format(c.code)) else append("\\u%04x".format(c.code))
            } }
        } + "'"
        val fields = raw.substringBefore("\r\n\r\n").split("\r\n").drop(1)
            .filterNot { it.substringBefore(':').equals("Content-Length", true) }
        return "import requests\n\nresponse = requests.request(\n    ${literal(parsed.method)},\n    ${literal(parsed.target)},\n    headers={\n" +
            fields.joinToString("\n") { "        ${literal(it.substringBefore(':'))}: ${literal(it.substringAfter(':').trim())}," } +
            "\n    },\n    data=${literal(raw.substringAfter("\r\n\r\n"), true)},\n    timeout=30,\n    allow_redirects=False,\n)\nprint(response.status_code)\nprint(response.text)\n"
    }
    // End workbench exports.

    fun request(text: String, original: String? = null, repeaterScheme: String? = null): String {
        val curl = if (original == null) fromCurl(text) else null
        val input = curl?.raw ?: if (original == null) normalizeHeaderOnlyRequest(text) else text
        var wire = canonical(input)
        if (original != null) {
            val before = PlainHttpRequest.parse(original.toByteArray(Charsets.ISO_8859_1), null)
                ?: throw IllegalArgumentException("The original request is unavailable.")
            val first = wire.substringBefore("\r\n").split(' ')
            if (first.size == 3 && first[1].startsWith('/') && !first[1].startsWith("//")) {
                wire = "${first[0]} ${before.scheme}://${before.authority}${first[1]} ${first[2]}" +
                    wire.substring(wire.indexOf("\r\n"))
            }
            require(PlainHttpRequest.validEdited(wire, original)) {
                "Use METHOD URL HTTP/1.1, one matching Host header, and keep the original host and scheme. Chunked requests are not editable."
            }
        } else {
            // Origin-form is opt-in for Repeater only; intercepted edits retain their original checks.
            if (curl != null || repeaterScheme != null) {
                val first = wire.substringBefore("\r\n").split(' ')
                if (first.size == 3 && first[1].startsWith('/') && !first[1].startsWith("//")) {
                    val scheme = curl?.scheme ?: repeaterScheme
                    require(scheme in setOf("http", "https")) { "Choose HTTP or HTTPS for this target." }
                    val hosts = wire.substringBefore("\r\n\r\n").split("\r\n").drop(1)
                        .filter { it.substringBefore(':').equals("Host", true) }
                    require(hosts.size == 1) { "Supply exactly one Host header." }
                    wire = "${first[0]} $scheme://${hosts.single().substringAfter(':').trim()}${first[1]} ${first[2]}" +
                        wire.substring(wire.indexOf("\r\n"))
                }
            }
            val parsed = PlainHttpRequest.parse(wire.toByteArray(Charsets.ISO_8859_1), null)
            require(parsed != null && parsed.method != "CONNECT") {
                "Use METHOD http(s)://host/path HTTP/1.1 and one matching Host header. Chunked requests are not supported."
            }
            require(URI(parsed.target).host != null)
        }
        return wire
    }

    fun response(text: String): String = canonical(text)

    data class CurlRequest(val raw: String, val scheme: String)

    /** Parse data, never execute a shell, read local files, bypass TLS or follow redirects. */
    fun fromCurl(text: String): CurlRequest? {
        if (!Regex("^\\s*curl(?:\\s|$)").containsMatchIn(text)) return null
        require(text.length <= PlainHttpRequest.MAX_HEAD + PlainHttpRequest.MAX_BODY) { "cURL exceeds the edit limit." }
        val args = shellWords(text)
        val headers = mutableListOf<Pair<String, String>>()
        val data = mutableListOf<String>()
        val forms = mutableListOf<Pair<String, String>>()
        var url: String? = null
        var method: String? = null
        var head = false
        var get = false
        var compressed = false
        var i = 1
        fun header(name: String, value: String) {
            require(Regex("[!#$%&'*+.^_`|~0-9A-Za-z-]+").matches(name) && value.none { it == '\r' || it == '\n' || it == '\u0000' }) { "Invalid cURL header." }
            headers.add(name to value)
        }
        fun value(option: String, inline: String?): String = inline ?: args.getOrNull(++i)
            ?: throw IllegalArgumentException("Missing value for $option.")
        fun literal(value: String): String {
            require(!value.startsWith('@')) { "Local file/stdin input is unavailable. Paste the actual data instead." }
            return value
        }
        while (i < args.size) {
            val arg = args[i]
            if (arg.length > 2 && arg.startsWith('-') && arg.drop(1).all { it in "IGLk" }) {
                head = head || 'I' in arg
                get = get || 'G' in arg
                i++
                continue
            }
            val option = when {
                arg.startsWith("--") -> arg.substringBefore('=')
                arg.startsWith('-') && arg.length > 2 -> arg.take(2)
                else -> arg
            }
            val inline = when {
                arg.startsWith("--") && '=' in arg -> arg.substringAfter('=')
                arg.startsWith('-') && !arg.startsWith("--") && arg.length > 2 -> arg.substring(2)
                else -> null
            }
            when (option) {
                "-X", "--request" -> method = value(option, inline)
                "-H", "--header" -> {
                    val field = value(option, inline)
                    require(':' in field) { "Use a literal Name: value cURL header." }
                    header(field.substringBefore(':'), field.substringAfter(':').trim())
                }
                "-A", "--user-agent" -> header("User-Agent", value(option, inline))
                "-e", "--referer" -> header("Referer", value(option, inline))
                "-b", "--cookie" -> {
                    val cookie = value(option, inline)
                    require('=' in cookie && !cookie.startsWith('@')) { "Cookie files are unavailable; paste name=value cookies." }
                    header("Cookie", cookie)
                }
                "-u", "--user" -> {
                    val user = value(option, inline).let { if (':' in it) it else "$it:" }
                    header("Authorization", "Basic " + Base64.getEncoder().encodeToString(commandBytes(user)))
                }
                "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode" -> {
                    val item = value(option, inline)
                    val body = if (option == "--data-urlencode") {
                        val name = item.substringBefore('=', "")
                        require('=' in item || '@' !in item) { "File-backed data-urlencode is unavailable." }
                        if ('=' in item) (if (name.isEmpty()) "" else "$name=") + encode(item.substringAfter('='))
                        else encode(item)
                    } else if (option == "--data-raw") item else literal(item)
                    data.add(body)
                }
                "-F", "--form" -> {
                    val field = value(option, inline)
                    require('=' in field) { "Use --form name=value." }
                    val name = field.substringBefore('=')
                    val item = field.substringAfter('=')
                    require(name.isNotEmpty() && name.length <= 256 && name.none { it.code < 32 || it in "\"\\" } &&
                        !item.startsWith('@') && !item.startsWith('<') && ';' !in item) {
                        "Only literal --form name=value is supported; paste file bodies manually."
                    }
                    forms.add(name to item)
                }
                "-I", "--head" -> { require(inline == null); head = true }
                "-G", "--get" -> { require(inline == null); get = true }
                "-L", "--location", "-k", "--insecure", "--compressed" -> {
                    require(inline == null) { "Split combined cURL flags into separate options." }
                    // Import-only flags: redirects/TLS policy never change. gzip/deflate have bounded decoders.
                    if (option == "--compressed") compressed = true
                }
                "--url" -> { require(url == null) { "Import one URL per request." }; url = value(option, inline) }
                else -> {
                    require(!arg.startsWith('-')) { "Unsupported cURL option: $arg. No request was sent." }
                    require(url == null) { "Import one URL per request; shell operators are not supported." }
                    url = arg
                }
            }
            i++
        }
        val uri = runCatching { URI(url ?: "") }.getOrNull()
        require(uri != null && uri.scheme?.lowercase() in setOf("http", "https") && uri.host != null &&
            uri.rawUserInfo == null && uri.rawFragment == null && (uri.port == -1 || uri.port in 1..65535)) { "Use one HTTP(S) URL without embedded credentials or a fragment." }
        require(forms.isEmpty() || data.isEmpty()) { "Do not mix --form and --data." }
        require(!get || forms.isEmpty()) { "--get cannot be combined with --form." }
        if (compressed && headers.none { it.first.equals("Accept-Encoding", true) }) header("Accept-Encoding", "gzip, deflate")
        var path = uri.rawPath.orEmpty().ifEmpty { "/" } + uri.rawQuery?.let { "?$it" }.orEmpty()
        val boundary = "----T4xRepeater" + java.util.UUID.randomUUID().toString().replace("-", "")
        var body = if (forms.isNotEmpty()) forms.joinToString("") { (name, item) ->
            "--$boundary\r\nContent-Disposition: form-data; name=\"$name\"\r\n\r\n$item\r\n"
        } + "--$boundary--\r\n" else data.joinToString("&")
        if (get && body.isNotEmpty()) { path += (if ('?' in path) "&" else "?") + body; body = "" }
        if (headers.none { it.first.equals("Host", true) }) header("Host", uri.rawAuthority)
        require(headers.filter { it.first.equals("Host", true) }.singleOrNull()?.second.equals(uri.rawAuthority, true)) { "The Host header must match the cURL URL." }
        if (forms.isNotEmpty()) {
            require(headers.none { it.first.equals("Content-Type", true) }) { "Remove the manual multipart Content-Type so a matching boundary can be generated." }
            header("Content-Type", "multipart/form-data; boundary=$boundary")
        } else if (data.isNotEmpty() && !get && headers.none { it.first.equals("Content-Type", true) }) header("Content-Type", "application/x-www-form-urlencoded")
        val verb = method ?: if (head) "HEAD" else if (!get && (data.isNotEmpty() || forms.isNotEmpty())) "POST" else "GET"
        // Encode command text explicitly to UTF-8 bytes in the existing Latin-1 byte-oriented editor.
        val byteBody = commandBytes(body).toString(Charsets.ISO_8859_1)
        if (!get && data.isNotEmpty() && byteBody.isEmpty() && headers.none { it.first.equals("Content-Length", true) }) header("Content-Length", "0")
        val raw = canonical("$verb $path HTTP/1.1\r\n" + headers.joinToString("\r\n") { "${it.first}: ${it.second}" } + "\r\n\r\n" + byteBody)
        // Apply exactly the same strict framing/host/security validator as a manually authored send.
        request(raw, repeaterScheme = uri.scheme.lowercase())
        return CurlRequest(raw, uri.scheme.lowercase())
    }

    private fun encode(value: String) = commandBytes(value).joinToString("") { byte ->
        val n = byte.toInt() and 255
        if (n in 65..90 || n in 97..122 || n in 48..57 || n.toChar() in "-._~") n.toChar().toString()
        else "%%%02X".format(java.util.Locale.ROOT, n)
    }

    // ANSI-C octal/hex escapes are bytes, whereas literal Unicode and \u/\U are UTF-8.
    // Private low-surrogate markers survive token joining without confusing the two.
    private fun commandBytes(value: String): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        var start = 0
        var i = 0
        while (i < value.length) {
            if (value[i].isHighSurrogate() && i + 1 < value.length && value[i + 1].isLowSurrogate()) { i += 2; continue }
            if (value[i].code in 0xdc80..0xdcff) {
                out.write(value.substring(start, i).toByteArray(Charsets.UTF_8))
                out.write(value[i].code - 0xdc00)
                start = i + 1
            } else require(!value[i].isSurrogate()) { "Invalid Unicode in cURL text." }
            i++
        }
        out.write(value.substring(start).toByteArray(Charsets.UTF_8))
        return out.toByteArray()
    }

    /** Bounded POSIX-style tokenization, with no expansion, subprocesses or filesystem access. */
    private fun shellWords(text: String): List<String> {
        val words = mutableListOf<String>()
        val word = StringBuilder()
        var quote = ' '
        var ansi = false
        var started = false
        var i = 0
        while (i < text.length) {
            val c = text[i++]
            when {
                c == '\\' && quote != '\'' || c == '\\' && ansi -> {
                    require(i < text.length) { "Incomplete cURL escape." }
                    val next = text[i++]
                    if (next == '\n') continue
                    if (next == '\r' && text.getOrNull(i) == '\n') { i++; continue }
                    if (ansi) {
                        when (next) {
                            'n' -> word.append('\n'); 'r' -> word.append('\r'); 't' -> word.append('\t')
                            'a' -> word.append('\u0007'); 'b' -> word.append('\b'); 'f' -> word.append('\u000c'); 'v' -> word.append('\u000b')
                            '\\', '\'', '"', '?' -> word.append(next)
                            'e', 'E' -> word.append('\u001b')
                            'x', 'u', 'U' -> {
                                val max = if (next == 'x') 2 else if (next == 'u') 4 else 8
                                val begin = i
                                while (i < text.length && i - begin < max && text[i].digitToIntOrNull(16) != null) i++
                                require(i > begin && (next == 'x' || i - begin == max)) { "Invalid ANSI-C hex escape." }
                                val point = text.substring(begin, i).toLong(16)
                                require(point in 1..0x10ffff && point !in 0xd800..0xdfff) { "Invalid ANSI-C code point." }
                                if (next == 'x' && point >= 128) word.append((0xdc00 + point.toInt()).toChar())
                                else word.appendCodePoint(point.toInt())
                            }
                            in '0'..'7' -> {
                                val begin = i - 1
                                while (i < text.length && i - begin < 3 && text[i] in '0'..'7') i++
                                val byte = text.substring(begin, i).toInt(8)
                                require(byte in 1..255) { "ANSI-C byte must be nonzero and at most 255." }
                                word.append((if (byte >= 128) 0xdc00 + byte else byte).toChar())
                            }
                            else -> throw IllegalArgumentException("Unsupported ANSI-C escape: \\$next")
                        }
                    } else {
                        if (quote == '"' && next !in charArrayOf('$', '`', '"', '\\')) word.append('\\')
                        word.append(next)
                    }
                    started = true
                }
                quote != ' ' -> {
                    if (c == quote) { quote = ' '; ansi = false }
                    else { require(quote != '"' || c !in charArrayOf('$', '`')) { "Shell expansion is unavailable; use literal quoted values." }; word.append(c) }
                }
                c == '$' && text.getOrNull(i) == '\'' -> { i++; quote = '\''; ansi = true; started = true }
                c == '\'' || c == '"' -> { quote = c; started = true }
                c.isWhitespace() -> if (started) { words.add(word.toString()); word.setLength(0); started = false }
                else -> { require(c !in charArrayOf(';', '|', '<', '>', '`', '$')) { "Shell execution/expansion is unavailable." }; word.append(c); started = true }
            }
            require(words.size <= 512) { "Too many cURL arguments." }
        }
        require(quote == ' ') { "Close the cURL quote before importing." }
        if (started) words.add(word.toString())
        return words
    }

    /** Direct-request convenience only. Never infer a body or repair malformed header lines. */
    fun normalizeHeaderOnlyRequest(text: String): String {
        if (text.length > PlainHttpRequest.MAX_HEAD || Regex("\r?\n\r?\n").containsMatchIn(text)) return text
        val head = text.replace("\r\n", "\n").removeSuffix("\n")
        if ('\r' in head || head.any { it.code > 255 || it == '\u0000' }) return text
        val lines = head.split('\n')
        if (lines.size < 2 || !Regex("[!#$%&'*+.^_`|~0-9A-Za-z-]+ \\S+ HTTP/1\\.1").matches(lines.first())) return text
        for (line in lines.drop(1)) {
            val colon = line.indexOf(':')
            if (colon <= 0 || !Regex("[!#$%&'*+.^_`|~0-9A-Za-z-]+").matches(line.substring(0, colon))) return text
            val value = line.substring(colon + 1)
            if (value.any { (it.code < 32 && it != '\t') || it.code == 127 }) return text
            // A declared nonempty body must not silently become an empty request.
            val name = line.substring(0, colon)
            if (name.equals("Transfer-Encoding", true) || name.equals("Content-Length", true) &&
                (!value.trim().matches(Regex("[0-9]+")) || value.trim().toLongOrNull() != 0L)) return text
        }
        return lines.joinToString("\r\n") + "\r\n\r\n"
    }

    private fun canonical(text: String): String {
        require(text.length <= PlainHttpRequest.MAX_HEAD + PlainHttpRequest.MAX_BODY) { "Message exceeds the edit limit." }
        require(text.all { it.code <= 255 } && '\u0000' !in text) {
            "This is a byte-oriented editor. Encode non-Latin text (for example, URL encoding) before sending."
        }
        val separator = Regex("\r?\n\r?\n").find(text)
            ?: throw IllegalArgumentException("Leave a blank line between headers and body.")
        val head = text.substring(0, separator.range.first).replace("\r\n", "\n")
        require('\r' !in head) { "Use LF or CRLF header line endings." }
        val body = text.substring(separator.range.last + 1)
        require(body.length <= PlainHttpRequest.MAX_BODY) { "Body exceeds 1 MiB." }
        val lines = head.split('\n').toMutableList()
        val framing = lines.drop(1).map { it.substringBefore(':').lowercase(java.util.Locale.ROOT) }
        require(framing.count { it == "content-length" } <= 1 && "transfer-encoding" !in framing) {
            "Remove duplicate Content-Length or Transfer-Encoding headers."
        }
        val lengthIndex = lines.indexOfFirst { it.substringBefore(':').equals("Content-Length", true) }
        if (lengthIndex >= 0) {
            require(lines[lengthIndex].substringAfter(':', "").trim().matches(Regex("[0-9]+"))) {
                "Content-Length must be a non-negative integer."
            }
            lines[lengthIndex] = "Content-Length: ${body.toByteArray(Charsets.ISO_8859_1).size}"
        } else if (body.isNotEmpty()) {
            lines.add("Content-Length: ${body.toByteArray(Charsets.ISO_8859_1).size}")
        }
        val result = lines.joinToString("\r\n") + "\r\n\r\n" + body
        require(result.indexOf("\r\n\r\n") <= PlainHttpRequest.MAX_HEAD) { "Headers exceed 32 KiB." }
        return result
    }
}

/** Bounded offline workbench operations. No Android dependencies, eval, files or networking. */
object WorkbenchTools {
    const val MAX_TEXT = 256 * 1024
    const val MAX_LINES = 2000
    enum class Codec(val label: String) { BASE64("Base64"), URL("URL"), HTML("HTML Entities"), HEX("Hex"), UNICODE("Unicode"), GZIP("Gzip") }

    private fun utf8(bytes: ByteArray): String = Charsets.UTF_8.newDecoder()
        .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT).decode(java.nio.ByteBuffer.wrap(bytes)).toString()
    private fun checkText(value: String) { require(value.length <= MAX_TEXT) { "Tool input/output exceeds 256 Ki characters." } }

    fun convert(value: String, codec: Codec, encode: Boolean): String {
        checkText(value)
        val bytes = value.toByteArray(Charsets.UTF_8)
        val result = when (codec) {
            Codec.BASE64 -> if (encode) Base64.getEncoder().encodeToString(bytes) else utf8(Base64.getDecoder().decode(value.trim()))
            Codec.URL -> if (encode) java.net.URLEncoder.encode(value, "UTF-8").replace("+", "%20") else java.net.URLDecoder.decode(value, "UTF-8")
            Codec.HEX -> if (encode) bytes.joinToString("") { "%02x".format(it.toInt() and 255) } else {
                val compact = value.filterNot { it.isWhitespace() }
                require(compact.length % 2 == 0 && compact.all { it.digitToIntOrNull(16) != null }) { "Use pairs of hexadecimal digits." }
                utf8(ByteArray(compact.length / 2) { compact.substring(it * 2, it * 2 + 2).toInt(16).toByte() })
            }
            Codec.UNICODE -> if (encode) value.map { "\\u%04x".format(it.code) }.joinToString("") else buildString {
                var i = 0
                while (i < value.length) {
                    if (value[i] == '\\' && value.getOrNull(i + 1) == 'u') {
                        require(i + 6 <= value.length) { "Incomplete Unicode escape." }
                        append(value.substring(i + 2, i + 6).toInt(16).toChar()); i += 6
                    } else append(value[i++])
                }
                require(toString().toByteArray(Charsets.UTF_8).toString(Charsets.UTF_8) == toString()) { "Unpaired Unicode surrogate." }
            }
            Codec.HTML -> if (encode) buildString {
                value.forEach { append(when (it) { '&' -> "&amp;"; '<' -> "&lt;"; '>' -> "&gt;"; '"' -> "&quot;"; '\'' -> "&#39;"; else -> it.toString() }) }
            } else Regex("&(#x[0-9a-fA-F]+|#[0-9]+|amp|lt|gt|quot|apos|nbsp);").replace(value) { match ->
                val entity = match.groupValues[1]
                when (entity) {
                    "amp" -> "&"; "lt" -> "<"; "gt" -> ">"; "quot" -> "\""; "apos" -> "'"; "nbsp" -> "\u00a0"
                    else -> {
                        val point = if (entity.startsWith("#x")) entity.drop(2).toInt(16) else entity.drop(1).toInt()
                        require(Character.isValidCodePoint(point) && point !in 0xd800..0xdfff) { "Invalid HTML entity." }
                        String(Character.toChars(point))
                    }
                }
            }
            Codec.GZIP -> if (encode) {
                val out = java.io.ByteArrayOutputStream()
                java.util.zip.GZIPOutputStream(out).use { it.write(bytes) }
                Base64.getEncoder().encodeToString(out.toByteArray())
            } else {
                val out = java.io.ByteArrayOutputStream()
                java.util.zip.GZIPInputStream(Base64.getDecoder().decode(value.trim()).inputStream()).use { input ->
                    val buffer = ByteArray(4096)
                    while (true) {
                        val n = input.read(buffer); if (n < 0) break
                        require(out.size() + n <= MAX_TEXT) { "Gzip output exceeds 256 KiB." }; out.write(buffer, 0, n)
                        if (Thread.currentThread().isInterrupted) throw java.io.InterruptedIOException()
                    }
                }
                utf8(out.toByteArray())
            }
        }
        checkText(result)
        return result
    }

    private fun jsonObject(value: String): com.google.gson.JsonObject {
        checkText(value)
        // Bound nesting before Gson's tree parser. Braces inside strings are not structure.
        var depth = 0; var quoted = false; var escape = false
        for (c in value) {
            if (quoted) { if (escape) escape = false else if (c == '\\') escape = true else if (c == '"') quoted = false }
            else when (c) { '"' -> quoted = true; '{', '[' -> { depth++; require(depth <= 32) { "JSON nesting exceeds 32." } }; '}', ']' -> depth-- }
        }
        val reader = com.google.gson.stream.JsonReader(value.reader()).apply { strictness = com.google.gson.Strictness.STRICT }
        return reader.use {
            val parsed = com.google.gson.JsonParser.parseReader(it)
            require(it.peek() == com.google.gson.stream.JsonToken.END_DOCUMENT && parsed.isJsonObject) { "Supply one JSON object." }
            parsed.asJsonObject
        }
    }
    data class Jwt(val header: String, val payload: String, val expiration: String)
    fun inspectJwt(token: String, nowSeconds: Long = System.currentTimeMillis() / 1000): Jwt {
        checkText(token)
        val parts = token.trim().split('.')
        require(parts.size == 3 && parts[0].startsWith("eyJ")) { "Supply a three-part eyJ… JWT." }
        val header = jsonObject(utf8(Base64.getUrlDecoder().decode(parts[0])))
        val payload = jsonObject(utf8(Base64.getUrlDecoder().decode(parts[1])))
        val expiry = payload.get("exp")?.let {
            require(it.isJsonPrimitive && it.asJsonPrimitive.isNumber) { "exp must be numeric." }
            val seconds = runCatching { it.asBigDecimal }.getOrNull() ?: throw IllegalArgumentException("exp must be numeric.")
            if (seconds <= java.math.BigDecimal.valueOf(nowSeconds)) "Expired" else "Not expired"
        } ?: "No exp claim"
        val pretty = com.google.gson.GsonBuilder().setPrettyPrinting().create()
        return Jwt(pretty.toJson(header), pretty.toJson(payload), "$expiry · signature NOT verified")
    }
    fun tamperJwt(token: String, payload: String, preserveHeader: Boolean): String {
        inspectJwt(token)
        val header = if (preserveHeader) jsonObject(utf8(Base64.getUrlDecoder().decode(token.trim().substringBefore('.'))))
            else jsonObject("{\"alg\":\"none\",\"typ\":\"JWT\"}")
        val claims = jsonObject(payload)
        fun segment(s: String) = Base64.getUrlEncoder().withoutPadding().encodeToString(s.toByteArray(Charsets.UTF_8))
        return (segment(header.toString()) + "." + segment(claims.toString()) + ".").also { checkText(it) }
    }

    data class DiffLine(val kind: Char, val left: String?, val right: String?)
    /** LCS bounded to 2000 lines / 4M cells; off-thread, interruptible, no regex over content. */
    fun diff(a: String, b: String): List<DiffLine> {
        checkText(a); checkText(b)
        require(a.count { it == '\n' } < MAX_LINES && b.count { it == '\n' } < MAX_LINES) { "Diff limit: 2000 lines per slot." }
        val left = a.replace("\r\n", "\n").split('\n'); val right = b.replace("\r\n", "\n").split('\n')
        val width = right.size + 1; val grid = ShortArray((left.size + 1) * width)
        for (i in left.indices.reversed()) {
            if (Thread.currentThread().isInterrupted) throw java.io.InterruptedIOException()
            for (j in right.indices.reversed()) grid[i * width + j] = (if (left[i] == right[j]) 1 + grid[(i + 1) * width + j + 1]
                else maxOf(grid[(i + 1) * width + j], grid[i * width + j + 1]).toInt()).toShort()
        }
        val lines = mutableListOf<DiffLine>(); var i = 0; var j = 0
        while (i < left.size || j < right.size) {
            when {
                i < left.size && j < right.size && left[i] == right[j] -> lines.add(DiffLine(' ', left[i++], right[j++]))
                i < left.size && (j == right.size || grid[(i + 1) * width + j] >= grid[i * width + j + 1]) -> lines.add(DiffLine('-', left[i++], null))
                else -> lines.add(DiffLine('+', null, right[j++]))
            }
        }
        return lines
    }
    fun matches(query: String, row: ProxyExchange): Boolean = query.isEmpty() ||
        listOf(row.target, row.method, row.request, row.responseHeaders, row.responseMime, row.status.toString()).any { it.contains(query, true) } ||
        row.responseBody.toString(Charsets.UTF_8).contains(query, true) || row.responseBody.toString(Charsets.ISO_8859_1).contains(query, true)
}
