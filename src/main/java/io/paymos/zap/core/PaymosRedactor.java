package io.paymos.zap.core;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Strictly O(N) linear-time secret redactor, API credential validator, key masker, and
 * control-character scrubber for Paymos OWASP ZAP scan evidence, logs, and error summaries.
 */
public final class PaymosRedactor {

    /** Canonical redaction replacement placeholder. */
    public static final String REDACTED = "[REDACTED]";

    /** Minimum character length required for explicit caller secrets to avoid corrupting prose. */
    public static final int MIN_EXPLICIT_SECRET_LENGTH = 6;

    private static final int MAX_CREDENTIAL_LENGTH = 256;
    private static final String REDACTED_UPPER = REDACTED.toUpperCase(Locale.ROOT);
    private static final Pattern API_KEY_PATTERN =
            Pattern.compile("\\A(?:pk_live_|pk_test_|rk_live_|rk_test_)[A-Za-z0-9_-]+\\z");
    private static final Pattern ANCHORED_SECRET_PREFIX_PATTERN =
            Pattern.compile("(?i)(?:\\A|[^A-Za-z0-9])(?:(?:pk|rk|sk|rs)_(?:live|test)_|(?:whsec|wgt)_)");
    private static final String[] CREDENTIAL_PREFIXES = {
            "pk_live_", "pk_test_",
            "rk_live_", "rk_test_",
            "sk_live_", "sk_test_",
            "rs_live_", "rs_test_",
            "whsec_", "wgt_"
    };

    private PaymosRedactor() {
    }

    /** Paymos Merchant API key role determined by prefix. */
    public enum KeyRole {
        PAYMENT("Payment"),
        PAYOUT("Payout");

        private final String displayName;

        KeyRole(String displayName) {
            this.displayName = displayName;
        }

        public String displayName() {
            return displayName;
        }
    }

    /** Paymos environment determined purely by API key prefix on {@code https://api.paymos.io}. */
    public enum KeyEnvironment {
        LIVE("Live"),
        SANDBOX("Sandbox");

        private final String displayName;

        KeyEnvironment(String displayName) {
            this.displayName = displayName;
        }

        public String displayName() {
            return displayName;
        }
    }

    /** Validated metadata parsed from a Paymos Merchant API key. */
    public record KeyMetadata(KeyRole role, KeyEnvironment environment, String maskedKey) {
    }

    /**
     * Validates and classifies a Paymos Merchant API key ({@code pk_live_*}, {@code pk_test_*},
     * {@code rk_live_*}, {@code rk_test_*}). Rejects control characters, non-ASCII characters,
     * {@code ':'}, whitespace, widget keys ({@code wgt_*}), and invalid prefixes.
     */
    public static KeyMetadata classifyApiKey(String apiKey) {
        if (apiKey == null || apiKey.isEmpty()) {
            throw new IllegalArgumentException("API key is required.");
        }
        if (apiKey.length() > MAX_CREDENTIAL_LENGTH) {
            throw new IllegalArgumentException("API key exceeds maximum allowed length.");
        }
        if (containsWhitespaceOrControl(apiKey)
                || !PaymosCheckoutUrlValidator.isPrintableAsciiOnly(apiKey)
                || apiKey.indexOf(':') >= 0) {
            throw new IllegalArgumentException(
                    "API key must contain printable ASCII characters without ':', whitespace, or control characters.");
        }
        if (apiKey.startsWith("wgt_")) {
            throw new IllegalArgumentException(
                    "Widget keys (wgt_*) are public client keys and cannot sign Merchant API requests.");
        }
        if (!API_KEY_PATTERN.matcher(apiKey).matches()) {
            throw new IllegalArgumentException(
                    "API key must start with pk_live_, pk_test_, rk_live_, or rk_test_.");
        }
        if (apiKey.startsWith("pk_live_")) {
            return new KeyMetadata(KeyRole.PAYMENT, KeyEnvironment.LIVE, maskKey(apiKey));
        }
        if (apiKey.startsWith("pk_test_")) {
            return new KeyMetadata(KeyRole.PAYMENT, KeyEnvironment.SANDBOX, maskKey(apiKey));
        }
        if (apiKey.startsWith("rk_live_")) {
            return new KeyMetadata(KeyRole.PAYOUT, KeyEnvironment.LIVE, maskKey(apiKey));
        }
        return new KeyMetadata(KeyRole.PAYOUT, KeyEnvironment.SANDBOX, maskKey(apiKey));
    }

    /** Validates a Paymos Merchant API signing secret without ever echoing its value. */
    public static void validateApiSecret(String apiSecret) {
        if (apiSecret == null || apiSecret.isBlank()) {
            throw new IllegalArgumentException("API secret is required.");
        }
        if (apiSecret.length() > MAX_CREDENTIAL_LENGTH) {
            throw new IllegalArgumentException("API secret exceeds maximum allowed length.");
        }
        if (!apiSecret.trim().equals(apiSecret)) {
            throw new IllegalArgumentException("API secret must not have leading or trailing whitespace.");
        }
        if (containsControlChar(apiSecret) || containsUnpairedSurrogate(apiSecret)) {
            throw new IllegalArgumentException(
                    "API secret must not contain control characters or unpaired UTF-16 surrogates.");
        }
    }

    /**
     * Returns a masked representation of an API key or secret safe for ZAP alert evidence and logs
     * (for example {@code sk_live_****}). Fails closed with {@code "(invalid)"} if control
     * characters, ANSI sequences, or unpaired UTF-16 surrogates are present.
     */
    public static String maskKey(String key) {
        if (key == null || key.isBlank()) {
            return "(not configured)";
        }
        if (containsControlChar(key) || containsUnpairedSurrogate(key)) {
            return "(invalid)";
        }
        String scrubbed = scrubControlChars(key).trim();
        if (scrubbed.isEmpty()) {
            return "(not configured)";
        }
        for (String prefix : CREDENTIAL_PREFIXES) {
            if (startsWithIgnoreCaseAscii(scrubbed, 0, prefix)) {
                return scrubbed.substring(0, prefix.length()) + "****";
            }
        }
        int prefixLen = Math.min(4, scrubbed.length());
        if (prefixLen > 0 && Character.isHighSurrogate(scrubbed.charAt(prefixLen - 1))) {
            prefixLen--;
        }
        if (prefixLen == 0) {
            return "****";
        }
        return scrubbed.substring(0, prefixLen) + "****";
    }

    /**
     * Returns {@code true} if {@code value} contains an embedded Paymos credential prefix
     * anchored at start-of-string or a non-alphanumeric separator.
     */
    public static boolean containsAnchoredSecretPrefix(String value) {
        return value != null && !value.isEmpty() && ANCHORED_SECRET_PREFIX_PATTERN.matcher(value).find();
    }

    /**
     * Returns {@code true} if {@code value} contains C0 controls ({@code 0x00..0x1F}), DEL
     * ({@code 0x7F}), C1 controls ({@code 0x80..0x9F}), or Unicode line/paragraph separators
     * ({@code U+2028}, {@code U+2029}).
     */
    public static boolean containsControlChar(String value) {
        if (value == null) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            if (isDisallowedControlChar(value.charAt(i))) {
                return true;
            }
        }
        return false;
    }

    /** Returns {@code true} if {@code value} contains any unpaired UTF-16 high or low surrogate. */
    public static boolean containsUnpairedSurrogate(String value) {
        if (value == null) {
            return false;
        }
        int len = value.length();
        for (int i = 0; i < len; i++) {
            char c = value.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= len || !Character.isLowSurrogate(value.charAt(i + 1))) {
                    return true;
                }
                i++;
            } else if (Character.isLowSurrogate(c)) {
                return true;
            }
        }
        return false;
    }

    /** Returns {@code true} if {@code value} contains whitespace or any disallowed control character. */
    public static boolean containsWhitespaceOrControl(String value) {
        if (value == null) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == ' ' || isDisallowedControlChar(c) || Character.isWhitespace(c)) {
                return true;
            }
        }
        return false;
    }

    /** Strips ANSI CSI/OSC escape sequences and C0/DEL/C1/{@code U+2028}/{@code U+2029} controls in linear time. */
    public static String scrubControlChars(String text) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        int len = text.length();
        StringBuilder out = new StringBuilder(len);
        int i = 0;
        while (i < len) {
            char c = text.charAt(i);
            if (c == 0x1B && i + 1 < len) {
                char next = text.charAt(i + 1);
                if (next == '[') {
                    int j = i + 2;
                    while (j < len && text.charAt(j) >= 0x30 && text.charAt(j) <= 0x3F) {
                        j++;
                    }
                    while (j < len && text.charAt(j) >= 0x20 && text.charAt(j) <= 0x2F) {
                        j++;
                    }
                    if (j < len && text.charAt(j) >= 0x40 && text.charAt(j) <= 0x7E) {
                        i = j + 1;
                        continue;
                    }
                } else if (next == ']') {
                    int j = i + 2;
                    while (j < len) {
                        char oc = text.charAt(j);
                        if (oc == 0x07) {
                            j++;
                            break;
                        }
                        if (oc == 0x1B && j + 1 < len && text.charAt(j + 1) == '\\') {
                            j += 2;
                            break;
                        }
                        j++;
                    }
                    i = j;
                    continue;
                }
            }
            if (c == '\r' || c == '\n' || c == '\t' || c == '\u2028' || c == '\u2029') {
                out.append(' ');
            } else if (!isDisallowedControlChar(c)) {
                out.append(c);
            }
            i++;
        }
        return out.toString();
    }

    /** Redacts explicit secrets, HMAC headers, webhook signatures, and credential prefixes in O(N) time. */
    public static String redact(String text, String... explicitSecrets) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        List<String> list = null;
        if (explicitSecrets != null && explicitSecrets.length > 0) {
            list = new ArrayList<>(explicitSecrets.length);
            for (String s : explicitSecrets) {
                if (s != null) {
                    list.add(s);
                }
            }
        }
        return redact(text, list);
    }

    /** Redacts explicit secrets, HMAC headers, webhook signatures, and credential prefixes in O(N) time. */
    public static String redact(String text, Collection<String> explicitSecrets) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        String result = text;

        // Pass 1: Explicit secrets (>=6 chars, skipping substrings of [REDACTED]) BEFORE prefix patterns.
        if (explicitSecrets != null && !explicitSecrets.isEmpty()) {
            for (String variant : expandExplicitSecrets(explicitSecrets)) {
                if (result.contains(variant)) {
                    result = result.replace(variant, REDACTED);
                }
            }
        }

        // Pass 2: Strictly O(N) HMAC-SHA256 key:sig and [REDACTED]:sig scanner.
        result = redactHmacAuthTokens(result);

        // Pass 3: Strictly O(N) v1=<hex> / v1 = <hex> webhook signature scanner.
        result = redactV1HexSignatures(result);

        // Pass 4: Strictly O(N) Paymos credential prefix scanner (preserving pk_test_****. masks).
        result = redactCredentialPrefixes(result);

        return result;
    }

    /** Redacts secrets and strips ANSI/control characters for safe single-line alerts and logs. */
    public static String sanitizeForDisplay(String text, String... explicitSecrets) {
        return scrubControlChars(redact(text, explicitSecrets)).trim();
    }

    /**
     * Safely truncates an already-sanitized display string to at most {@code maxLen} characters
     * (plus {@code "..."} when truncated) without ever splitting {@value #REDACTED} tokens or
     * UTF-16 surrogate pairs.
     */
    public static String safeTruncate(String sanitized, int maxLen) {
        if (sanitized == null || sanitized.isEmpty()) {
            return "";
        }
        if (maxLen <= 0 || sanitized.length() <= maxLen) {
            return sanitized;
        }
        int cut = maxLen;
        // Avoid cutting through the middle of a [REDACTED] token.
        int searchStart = Math.max(0, cut - REDACTED.length() + 1);
        int redIdx = sanitized.indexOf(REDACTED, searchStart);
        if (redIdx >= 0 && redIdx < cut && redIdx + REDACTED.length() > cut) {
            cut = redIdx;
        }
        if (cut > 0 && Character.isHighSurrogate(sanitized.charAt(cut - 1))) {
            cut--;
        }
        return sanitized.substring(0, cut) + "...";
    }

    private static List<String> expandExplicitSecrets(Collection<String> explicitSecrets) {
        Set<String> variants = new LinkedHashSet<>();
        for (String raw : explicitSecrets) {
            if (raw == null) {
                continue;
            }
            expandSingleSecret(variants, raw);
            String trimmed = raw.trim();
            if (!trimmed.equals(raw)) {
                expandSingleSecret(variants, trimmed);
            }
        }
        List<String> sorted = new ArrayList<>(variants);
        sorted.sort(Comparator.comparingInt(String::length).reversed());
        return sorted;
    }

    private static void expandSingleSecret(Set<String> variants, String base) {
        if (!isSafeExplicitSecretVariant(base)) {
            return;
        }
        addSecretVariant(variants, base);
        String jsonEscaped = jsonEscapeContent(base);
        addSecretVariant(variants, jsonEscaped);
        if (jsonEscaped.indexOf('/') >= 0) {
            addSecretVariant(variants, jsonEscaped.replace("/", "\\/"));
        }
        if (base.indexOf('/') >= 0) {
            addSecretVariant(variants, base.replace("/", "\\/"));
        }
        byte[] utf8 = base.getBytes(StandardCharsets.UTF_8);
        addSecretVariant(variants, PaymosCheckoutUrlValidator.rfc3986EncodeBytes(utf8, true));
        addSecretVariant(variants, PaymosCheckoutUrlValidator.rfc3986EncodeBytes(utf8, false));
    }

    private static void addSecretVariant(Set<String> variants, String candidate) {
        if (isSafeExplicitSecretVariant(candidate)) {
            variants.add(candidate);
        }
    }

    private static boolean isSafeExplicitSecretVariant(String candidate) {
        if (candidate == null || candidate.length() < MIN_EXPLICIT_SECRET_LENGTH) {
            return false;
        }
        String upper = candidate.toUpperCase(Locale.ROOT);
        return !REDACTED_UPPER.contains(upper);
    }

    private static String redactHmacAuthTokens(String text) {
        int len = text.length();
        if (len < 15) {
            return text;
        }
        StringBuilder out = null;
        int cursor = 0;
        int i = 0;
        while (i <= len - 11) {
            if (!startsWithIgnoreCaseAscii(text, i, "HMAC-SHA256")) {
                i++;
                continue;
            }
            if (i > 0 && isAsciiAlnum(text.charAt(i - 1))) {
                i++;
                continue;
            }
            int wsStart = i + 11;
            int wsEnd = wsStart;
            while (wsEnd < len) {
                char wc = text.charAt(wsEnd);
                if (wc == ' ' || wc == '\t') {
                    wsEnd++;
                } else if (startsWithIgnoreCaseAscii(text, wsEnd, "%20")
                        || startsWithIgnoreCaseAscii(text, wsEnd, "%09")) {
                    wsEnd += 3;
                } else {
                    break;
                }
            }
            if (wsEnd == wsStart || wsEnd >= len) {
                i = wsEnd;
                continue;
            }

            int keyStart = wsEnd;
            int keyEnd = keyStart;
            while (keyEnd < len) {
                if (text.startsWith(REDACTED, keyEnd)) {
                    keyEnd += REDACTED.length();
                } else {
                    int pctDecoded = decodePercentByteAt(text, keyEnd);
                    if (pctDecoded >= 0 && isHmacKeyChar((char) pctDecoded)) {
                        keyEnd += 3;
                    } else if (isHmacKeyChar(text.charAt(keyEnd))) {
                        keyEnd++;
                    } else {
                        break;
                    }
                }
            }
            int colonLen = 0;
            if (keyEnd < len && text.charAt(keyEnd) == ':') {
                colonLen = 1;
            } else if (startsWithIgnoreCaseAscii(text, keyEnd, "%3a")) {
                colonLen = 3;
            }
            if (keyEnd == keyStart || colonLen == 0) {
                i = wsEnd;
                continue;
            }

            int sigStart = keyEnd + colonLen;
            int sigEnd = sigStart;
            while (sigEnd < len) {
                if (text.startsWith(REDACTED, sigEnd)) {
                    sigEnd += REDACTED.length();
                } else {
                    char ch = text.charAt(sigEnd);
                    int pctDecoded = decodePercentByteAt(text, sigEnd);
                    if (pctDecoded >= 0 && isHmacSigChar((char) pctDecoded)) {
                        sigEnd += 3;
                    } else if (isHmacSigChar(ch)) {
                        sigEnd++;
                    } else if (ch == '\\' && sigEnd + 1 < len && text.charAt(sigEnd + 1) == '/') {
                        sigEnd += 2;
                    } else {
                        break;
                    }
                }
            }

            if (sigEnd == sigStart) {
                i = sigStart;
                continue;
            }

            int coreEnd = sigEnd;
            while (coreEnd > sigStart && isTrailingPunct(text.charAt(coreEnd - 1))) {
                coreEnd--;
            }
            if (coreEnd == sigStart) {
                i = sigEnd;
                continue;
            }

            if (out == null) {
                out = new StringBuilder(len);
            }
            out.append(text, cursor, keyStart);
            out.append(REDACTED);
            out.append(text, coreEnd, sigEnd);
            cursor = sigEnd;
            i = sigEnd;
        }

        if (out == null) {
            return text;
        }
        out.append(text, cursor, len);
        return out.toString();
    }

    private static String redactV1HexSignatures(String text) {
        int len = text.length();
        if (len < 19) {
            return text;
        }
        StringBuilder out = null;
        int cursor = 0;
        int i = 0;
        while (i <= len - 3) {
            char c0 = text.charAt(i);
            if ((c0 != 'v' && c0 != 'V') || text.charAt(i + 1) != '1') {
                i++;
                continue;
            }
            if (i > 0 && isAsciiAlnum(text.charAt(i - 1))) {
                i += 2;
                continue;
            }
            int p = i + 2;
            while (p < len && (text.charAt(p) == ' ' || text.charAt(p) == '\t')) {
                p++;
            }
            if (p >= len || text.charAt(p) != '=') {
                i += 2;
                continue;
            }
            p++;
            while (p < len && (text.charAt(p) == ' ' || text.charAt(p) == '\t')) {
                p++;
            }
            int hexStart = p;
            while (p < len && isAsciiHex(text.charAt(p))) {
                p++;
            }
            int hexLen = p - hexStart;
            boolean rightOk = (p == len) || !isAsciiAlnum(text.charAt(p));
            if (hexLen >= 16 && hexLen <= 128 && rightOk) {
                if (out == null) {
                    out = new StringBuilder(len);
                }
                out.append(text, cursor, hexStart);
                out.append(REDACTED);
                cursor = p;
                i = p;
            } else {
                i = Math.max(p, i + 2);
            }
        }
        if (out == null) {
            return text;
        }
        out.append(text, cursor, len);
        return out.toString();
    }

    private static String redactCredentialPrefixes(String text) {
        int len = text.length();
        if (len < 5) {
            return text;
        }
        StringBuilder out = null;
        int cursor = 0;
        int i = 0;
        while (i < len) {
            if (i > 0 && isAsciiAlnum(text.charAt(i - 1))) {
                i++;
                continue;
            }
            int matchedPrefixLen = matchCredentialPrefixLengthAt(text, i);
            if (matchedPrefixLen <= 0) {
                i++;
                continue;
            }
            int bodyStart = i + matchedPrefixLen;
            int bodyEnd = bodyStart;
            while (bodyEnd < len) {
                char ch = text.charAt(bodyEnd);
                int pctDecoded = decodePercentByteAt(text, bodyEnd);
                if (pctDecoded >= 0 && isCredentialBodyChar((char) pctDecoded)) {
                    bodyEnd += 3;
                } else if (isCredentialBodyChar(ch)) {
                    bodyEnd++;
                } else if (ch == '\\' && bodyEnd + 1 < len && text.charAt(bodyEnd + 1) == '/') {
                    bodyEnd += 2;
                } else {
                    break;
                }
            }

            int punctStart = bodyEnd;
            while (punctStart > bodyStart && isTrailingPunct(text.charAt(punctStart - 1))) {
                punctStart--;
            }

            int starsStart = punctStart;
            while (starsStart > bodyStart && text.charAt(starsStart - 1) == '*') {
                starsStart--;
            }

            // Preserve masked placeholders such as "pk_test_****." or "pk_live_*" verbatim.
            if (starsStart == bodyStart) {
                i = Math.max(bodyEnd, bodyStart);
                continue;
            }

            // Real secret payload present: preserve ONLY trailing [.!?:]+ punctuation, never trailing '*'.
            if (out == null) {
                out = new StringBuilder(len);
            }
            out.append(text, cursor, i);
            out.append(REDACTED);
            out.append(text, punctStart, bodyEnd);
            cursor = bodyEnd;
            i = bodyEnd;
        }
        if (out == null) {
            return text;
        }
        out.append(text, cursor, len);
        return out.toString();
    }

    private static int matchCredentialPrefixLengthAt(String text, int offset) {
        for (String prefix : CREDENTIAL_PREFIXES) {
            int matchedLen = matchPrefixAllowingPercentUnderscore(text, offset, prefix);
            if (matchedLen > 0) {
                return matchedLen;
            }
        }
        return -1;
    }

    private static int matchPrefixAllowingPercentUnderscore(String text, int offset, String prefix) {
        int pos = offset;
        int len = text.length();
        for (int i = 0; i < prefix.length(); i++) {
            char expected = prefix.charAt(i);
            if (pos >= len) {
                return -1;
            }
            if (expected == '_') {
                if (text.charAt(pos) == '_') {
                    pos++;
                } else if (startsWithIgnoreCaseAscii(text, pos, "%5f")) {
                    pos += 3;
                } else {
                    return -1;
                }
            } else {
                char a = text.charAt(pos);
                char la = (a >= 'A' && a <= 'Z') ? (char) (a + 32) : a;
                char lb = (expected >= 'A' && expected <= 'Z') ? (char) (expected + 32) : expected;
                if (la != lb) {
                    return -1;
                }
                pos++;
            }
        }
        return pos - offset;
    }

    private static int decodePercentByteAt(String text, int offset) {
        if (offset + 2 >= text.length() || text.charAt(offset) != '%') {
            return -1;
        }
        int hi = hexDigit(text.charAt(offset + 1));
        int lo = hexDigit(text.charAt(offset + 2));
        if (hi < 0 || lo < 0) {
            return -1;
        }
        return (hi << 4) | lo;
    }

    private static int hexDigit(char c) {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        return -1;
    }

    public static boolean startsWithIgnoreCaseAscii(String text, int offset, String asciiTarget) {
        int tLen = asciiTarget.length();
        if (offset < 0 || offset + tLen > text.length()) {
            return false;
        }
        for (int i = 0; i < tLen; i++) {
            char a = text.charAt(offset + i);
            char b = asciiTarget.charAt(i);
            if (a != b) {
                char la = (a >= 'A' && a <= 'Z') ? (char) (a + 32) : a;
                char lb = (b >= 'A' && b <= 'Z') ? (char) (b + 32) : b;
                if (la != lb) {
                    return false;
                }
            }
        }
        return true;
    }

    private static boolean isDisallowedControlChar(char c) {
        return c <= 0x1F || (c >= 0x7F && c <= 0x9F) || c == '\u2028' || c == '\u2029';
    }

    public static boolean isAsciiAlnum(char c) {
        return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
    }

    public static boolean isAsciiHex(char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    private static boolean isHmacKeyChar(char c) {
        return isAsciiAlnum(c) || c == '_' || c == '.' || c == '-';
    }

    private static boolean isHmacSigChar(char c) {
        return isAsciiAlnum(c) || c == '+' || c == '/' || c == '=' || c == '_' || c == '-' || c == '.';
    }

    private static boolean isCredentialBodyChar(char c) {
        return isAsciiAlnum(c) || c == '_' || c == '+' || c == '/' || c == '=' || c == '.'
                || c == '~' || c == '*' || c == '-';
    }

    private static boolean isTrailingPunct(char c) {
        return c == '.' || c == '!' || c == '?' || c == ':';
    }

    private static String jsonEscapeContent(String s) {
        StringBuilder out = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\b' -> out.append("\\b");
                case '\f' -> out.append("\\f");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20) {
                        out.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        return out.toString();
    }
}
