package app.minutelens.security

import java.net.IDN
import java.net.URI

/**
 * External article links are untrusted (contract §12 SR-12/13). A URL is opened only if it is absolute `https`, has a
 * real DNS host (no IP literal), no userinfo, port 443 or default, no control/whitespace characters, ≤ 2 048 chars.
 */
object LinkValidator {
    private const val MAX_LEN = 2048
    /** Last label all digits or 0x-hex: browsers and resolvers may read the host as IPv4 ("127.1", "0x7f.0.0.1", "2130706433"). */
    private val NUMERIC_LABEL = Regex("^(0x[0-9a-f]*|[0-9]+)$")

    /**
     * Same rule as the backend's `_is_ip_literal` (providers/news/text.py, SR-13/SR-37): any IPv6 literal, and any host
     * whose last label is decimal or hex, which covers dotted-quad, shorthand ("127.1"), hex and single-number forms.
     */
    fun isIpLiteral(host: String): Boolean {
        val h = host.lowercase().trimEnd('.')
        if (h.startsWith("[") || h.contains(':')) return true
        return NUMERIC_LABEL.matches(h.substringAfterLast('.'))
    }

    fun safeHttpsUrl(raw: String?): String? {
        if (raw == null) return null
        val s = raw.trim()
        if (s.isEmpty() || s.length > MAX_LEN) return null
        if (s.any { it.isWhitespace() || it.code < 0x20 || it.code == 0x7f || it.isBidiOrZeroWidth() }) return null
        val uri = try { URI(s) } catch (e: Exception) { return null }
        if (!uri.isAbsolute || uri.isOpaque) return null
        if (!"https".equals(uri.scheme, ignoreCase = true)) return null
        val host = uri.host ?: return null
        if (host.isBlank() || uri.rawUserInfo != null) return null
        if (isIpLiteral(host)) return null
        if (uri.port != -1 && uri.port != 443) return null
        val h = host.lowercase().trimEnd('.')
        if (!h.contains('.') || h == "localhost" || h.endsWith(".local") || h.endsWith(".localhost")) return null
        return uri.toASCIIString()
    }

    /** Host shown next to a link, in punycode so look-alike Unicode domains are visible. */
    fun displayHost(url: String): String? = try {
        URI(url).host?.let { IDN.toASCII(it).lowercase() }
    } catch (e: Exception) { null }

    /** Backend base URL: same rules plus no query/fragment. Returns a normalized URL without trailing "/". */
    fun safeBackendUrl(raw: String?): String? {
        val url = safeHttpsUrl(raw) ?: return null
        val uri = URI(url)
        if (uri.rawQuery != null || uri.rawFragment != null) return null
        return url.trimEnd('/')
    }

    private fun Char.isBidiOrZeroWidth(): Boolean =
        this in '\u200B'..'\u200F' || this in '\u202A'..'\u202E' || this in '\u2066'..'\u2069' || this == '\uFEFF'
}
