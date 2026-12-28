package app.minutelens.security

/**
 * Provider text is untrusted (contract §12 SR-14). The backend already cleans it; the phone strips control,
 * zero-width and bidi-override characters again and caps length, and renders only with plain `Text(String)`.
 */
object TextSafety {
    fun clean(raw: String?, maxLen: Int = 4000): String {
        if (raw == null) return ""
        val sb = StringBuilder(minOf(raw.length, maxLen))
        var lastSpace = false
        for (ch in raw) {
            if (sb.length >= maxLen) break
            val bad = (ch.code < 0x20 && ch != '\n' && ch != '\t') || ch.code in 0x7f..0x9f ||
                ch in '\u200B'..'\u200F' || ch in '\u202A'..'\u202E' || ch in '\u2066'..'\u2069' || ch == '\uFEFF'
            if (bad) continue
            val isSpace = ch == ' ' || ch == '\t'
            if (isSpace && lastSpace) continue
            sb.append(if (ch == '\t') ' ' else ch)
            lastSpace = isSpace
        }
        return java.text.Normalizer.normalize(sb.toString().trim(), java.text.Normalizer.Form.NFC)
    }

    fun headline(raw: String?) = clean(raw, 500)
}

/** Parsed enrollment input (SR-23): either a combined `https://host/#CODE` string or URL + code separately. */
data class EnrollmentInput(val baseUrl: String, val code: String) {
    val host: String? get() = LinkValidator.displayHost(baseUrl)

    companion object {
        /** Parse the combined enrollment string the admin CLI prints. Returns null if it is not one. */
        fun parseCombined(raw: String): EnrollmentInput? {
            val s = raw.trim()
            val hash = s.indexOf('#')
            if (hash <= 0) return null
            val base = LinkValidator.safeBackendUrl(s.substring(0, hash)) ?: return null
            val code = s.substring(hash + 1).filter { it.isLetterOrDigit() }.uppercase()
            if (code.length < 8 || code.length > 80) return null
            return EnrollmentInput(base, code)
        }
    }
}
