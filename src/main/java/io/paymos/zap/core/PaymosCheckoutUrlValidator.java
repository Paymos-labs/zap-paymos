package io.paymos.zap.core;

import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Strict Paymos Hosted Checkout URL allowlist validator, API origin lock, API path validator,
 * identifier validator, and RFC 3986 percent-encoding engine.
 *
 * <p>Hosted Checkout URLs are strictly allowlisted to:
 * <ul>
 *   <li>{@code https://checkout.paymos.io/invoice/{safeId}}</li>
 *   <li>{@code https://pay.paymos.io/i/{safeId}}</li>
 * </ul>
 * Rejecting query strings ({@code ?}), fragments ({@code #}), percent escapes ({@code %}), path
 * traversal ({@code ..}), explicit ports ({@code :443}), trailing dots, userinfo ({@code @}),
 * cleartext {@code http://}, and control characters.
 */
public final class PaymosCheckoutUrlValidator {

    /** Maximum permitted URL or request path length in characters. */
    public static final int MAX_URL_LENGTH = 2048;

    /** Maximum percent-decoding passes allowed before failing closed on deeply nested encoding. */
    public static final int MAX_DECODE_PASSES = 6;

    private static final Pattern SAFE_CHECKOUT_ID_PATTERN = Pattern.compile("\\A[A-Za-z0-9_-]{1,128}\\z");
    private static final Pattern SAFE_IDENTIFIER_PATTERN = Pattern.compile("\\A[A-Za-z0-9_\\-.:]{1,128}\\z");
    private static final Pattern LOOPBACK_ORIGIN_PATTERN =
            Pattern.compile("\\Ahttp://(127\\.0\\.0\\.1|localhost|\\[::1])(?::([1-9][0-9]{0,4}))?/?\\z");
    private static final Pattern FORBIDDEN_PATH_PERCENT_PATTERN =
            Pattern.compile("(?i)%(?:2e|2f|25|5c|3f|23|0[0-9a-f]|1[0-9a-f]|7f)");

    private PaymosCheckoutUrlValidator() {
    }

    /** Multi-pass percent-decoding inspection result covering raw pass 0 through pass 6. */
    record MultiPassResult(List<String> passes, boolean exceededMaxPasses) {
    }

    /** Strictly locks the Paymos Merchant API origin to {@code https://api.paymos.io}. */
    public static String validateApiOrigin(String baseUrl) {
        return validateApiBaseUrl(baseUrl, false);
    }

    /** Validates and normalizes the Paymos Merchant API base URL. */
    public static String validateApiBaseUrl(String baseUrl, boolean allowLoopbackHttp) {
        if (baseUrl == null
                || baseUrl.isEmpty()
                || baseUrl.length() > MAX_URL_LENGTH
                || !isPrintableAsciiOnly(baseUrl)
                || containsUrlForbiddenMetaChars(baseUrl)) {
            throw new IllegalArgumentException(
                    "API origin is strictly locked to " + PaymosCatalog.API_BASE_URL + ".");
        }

        if (PaymosCatalog.API_BASE_URL.equals(baseUrl)
                || (PaymosCatalog.API_BASE_URL + "/").equals(baseUrl)) {
            return PaymosCatalog.API_BASE_URL;
        }

        if (allowLoopbackHttp) {
            var matcher = LOOPBACK_ORIGIN_PATTERN.matcher(baseUrl);
            if (matcher.matches()) {
                String portGroup = matcher.group(2);
                if (portGroup != null) {
                    int port = Integer.parseInt(portGroup);
                    if (port < 1 || port > 65535) {
                        throw new IllegalArgumentException("Loopback API port is out of range.");
                    }
                }
                final URI uri;
                try {
                    uri = URI.create(baseUrl);
                } catch (IllegalArgumentException ex) {
                    throw new IllegalArgumentException("API base URL is not a valid URI.");
                }
                String rawPath = uri.getRawPath();
                if ("http".equals(uri.getScheme())
                        && uri.getRawUserInfo() == null
                        && uri.getRawQuery() == null
                        && uri.getRawFragment() == null
                        && (rawPath == null || rawPath.isEmpty() || "/".equals(rawPath))) {
                    return baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
                }
            }
        }

        throw new IllegalArgumentException(
                "API origin is strictly locked to " + PaymosCatalog.API_BASE_URL + ".");
    }

    /** Returns {@code true} only when {@code baseUrl} is strictly {@code https://api.paymos.io}. */
    public static boolean isPaymosApiOrigin(String baseUrl) {
        try {
            return PaymosCatalog.API_BASE_URL.equals(validateApiOrigin(baseUrl));
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }

    /**
     * Strictly validates an API request path against traversal, smuggling, disallowed URI
     * delimiters ({@code { } [ ] | ^ < > " ` '}), multi-pass percent-encoding tricks, and raw or
     * decoded separator-anchored credential prefixes, verifying canonical {@link URI#create(String)}.
     */
    public static String validateApiPath(String path) {
        if (path == null
                || path.isEmpty()
                || path.length() > MAX_URL_LENGTH
                || path.charAt(0) != '/'
                || !isPrintableAsciiOnly(path)
                || containsDisallowedUriDelimiter(path)
                || path.contains("//")
                || path.indexOf('\\') >= 0
                || path.indexOf('?') >= 0
                || path.indexOf('#') >= 0
                || hasMalformedPercentEscape(path)
                || FORBIDDEN_PATH_PERCENT_PATTERN.matcher(path).find()) {
            throw new IllegalArgumentException(
                    "API request path must start with '/' and contain only safe printable ASCII segments.");
        }
        if (hasDotSegment(path)) {
            throw new IllegalArgumentException("API request path must not contain '.' or '..' segments.");
        }
        if (PaymosRedactor.containsAnchoredSecretPrefix(path)) {
            throw new IllegalArgumentException(
                    "API request path must not contain embedded Paymos credential prefixes.");
        }

        final URI parsedUri;
        try {
            parsedUri = URI.create(PaymosCatalog.API_BASE_URL + path);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("API request path is not a valid RFC 3986 URI path.");
        }
        if (!path.equals(parsedUri.getRawPath())
                || parsedUri.getRawQuery() != null
                || parsedUri.getRawFragment() != null) {
            throw new IllegalArgumentException("API request path failed canonical URI verification.");
        }

        String current = path;
        for (int pass = 0; pass < MAX_DECODE_PASSES; pass++) {
            if (current.indexOf('%') < 0) {
                break;
            }
            if (hasMalformedPercentEscape(current)
                    || FORBIDDEN_PATH_PERCENT_PATTERN.matcher(current).find()) {
                throw new IllegalArgumentException(
                        "API request path contains disallowed or malformed percent-encoding.");
            }
            String decoded = decodePercentStrictUtf8(current);
            if (decoded.equals(current)) {
                break;
            }
            current = decoded;
            if (!isPrintableAsciiOnly(current)
                    || containsDisallowedUriDelimiter(current)
                    || current.contains("//")
                    || current.indexOf('\\') >= 0
                    || current.indexOf('?') >= 0
                    || current.indexOf('#') >= 0
                    || hasDotSegment(current)
                    || PaymosRedactor.containsAnchoredSecretPrefix(current)
                    || FORBIDDEN_PATH_PERCENT_PATTERN.matcher(current).find()) {
                throw new IllegalArgumentException(
                        "API request path failed multi-pass traversal or credential validation.");
            }
            if (current.indexOf('%') >= 0 && hasMalformedPercentEscape(current)) {
                throw new IllegalArgumentException(
                        "API request path contains nested malformed percent-encoding.");
            }
        }

        if (current.indexOf('%') >= 0) {
            throw new IllegalArgumentException(
                    "API request path contains deeply nested percent-encoding.");
        }
        return path;
    }

    /**
     * Validates a Paymos invoice, user, event, or external order identifier.
     * Rejects control characters, unpaired surrogates, dot segments ({@code "."} and {@code ".."}),
     * {@code ".."} substrings, and separator-anchored Paymos credential prefixes.
     */
    public static String validateSafeIdentifier(String value, String label) {
        if (value == null) {
            throw new IllegalArgumentException(label + " is required.");
        }
        if (PaymosRedactor.containsControlChar(value) || PaymosRedactor.containsUnpairedSurrogate(value)) {
            throw new IllegalArgumentException(label + " must not contain control characters or unpaired surrogates.");
        }
        if (value.isBlank()) {
            throw new IllegalArgumentException(label + " is required.");
        }
        String trimmed = value.trim();
        if (".".equals(trimmed) || "..".equals(trimmed) || trimmed.contains("..")) {
            throw new IllegalArgumentException(label + " must not contain dot path segments.");
        }
        if (!SAFE_IDENTIFIER_PATTERN.matcher(trimmed).matches()) {
            throw new IllegalArgumentException(
                    label + " must be 1-128 characters using letters, digits, '-', '_', '.', or ':'.");
        }
        if (PaymosRedactor.containsAnchoredSecretPrefix(trimmed)) {
            throw new IllegalArgumentException(
                    label + " must not contain embedded Paymos credential prefixes.");
        }
        return trimmed;
    }

    /**
     * Returns {@code true} iff {@code url} is strictly
     * {@code https://checkout.paymos.io/invoice/{safeId}} or {@code https://pay.paymos.io/i/{safeId}}.
     */
    public static boolean isSafeCheckoutUrl(String url) {
        return diagnoseCheckoutUrl(url).isEmpty();
    }

    /**
     * Diagnoses why a candidate Hosted Checkout URL fails strict allowlist validation, or returns
     * {@link Optional#empty()} if the URL is canonical and safe.
     */
    public static Optional<String> diagnoseCheckoutUrl(String url) {
        try {
            validateCheckoutUrl(url);
            return Optional.empty();
        } catch (IllegalArgumentException ex) {
            return Optional.of(ex.getMessage());
        }
    }

    /** Strictly validates and parses a canonical hosted Paymos checkout URL. */
    public static URI validateCheckoutUrl(String url) {
        if (url == null || url.isEmpty() || url.length() > MAX_URL_LENGTH) {
            throw new IllegalArgumentException(
                    "Checkout URL must be a non-empty canonical URL within " + MAX_URL_LENGTH + " characters.");
        }
        if (!isPrintableAsciiOnly(url)) {
            throw new IllegalArgumentException(
                    "Checkout URL must contain only printable ASCII characters without whitespace or control characters.");
        }
        if (url.indexOf('?') >= 0) {
            throw new IllegalArgumentException("Checkout URL must not contain a query string ('?').");
        }
        if (url.indexOf('#') >= 0) {
            throw new IllegalArgumentException("Checkout URL must not contain a fragment ('#').");
        }
        if (url.indexOf('%') >= 0) {
            throw new IllegalArgumentException("Checkout URL must not contain percent-encoding ('%').");
        }
        if (url.indexOf('@') >= 0) {
            throw new IllegalArgumentException("Checkout URL must not contain userinfo ('@').");
        }
        if (url.indexOf('\\') >= 0 || containsDisallowedUriDelimiter(url)) {
            throw new IllegalArgumentException("Checkout URL contains disallowed URI delimiter characters.");
        }

        if (!url.startsWith("https://")) {
            throw new IllegalArgumentException("Checkout URL must use https://.");
        }
        String afterScheme = url.substring("https://".length());
        int slashIdx = afterScheme.indexOf('/');
        if (slashIdx <= 0) {
            throw new IllegalArgumentException("Checkout URL must include a canonical checkout path.");
        }
        String rawAuthority = afterScheme.substring(0, slashIdx);
        if (rawAuthority.indexOf(':') >= 0) {
            throw new IllegalArgumentException("Checkout URL must not specify an explicit port.");
        }
        if (rawAuthority.endsWith(".")) {
            throw new IllegalArgumentException("Checkout URL host must not have a trailing dot.");
        }

        final String expectedPrefix;
        final String expectedHost;
        if (PaymosCatalog.CHECKOUT_HOST.equals(rawAuthority)) {
            expectedHost = PaymosCatalog.CHECKOUT_HOST;
            expectedPrefix = "/invoice/";
        } else if (PaymosCatalog.SHORT_CHECKOUT_HOST.equals(rawAuthority)) {
            expectedHost = PaymosCatalog.SHORT_CHECKOUT_HOST;
            expectedPrefix = "/i/";
        } else {
            throw new IllegalArgumentException(
                    "Checkout URL host must be checkout.paymos.io or pay.paymos.io.");
        }

        String rawPath = afterScheme.substring(slashIdx);
        if (rawPath.contains("..") || rawPath.contains("//")) {
            throw new IllegalArgumentException("Checkout URL path must not contain traversal or empty segments.");
        }
        if (!rawPath.startsWith(expectedPrefix)) {
            throw new IllegalArgumentException(
                    "Checkout URL path must start with " + expectedPrefix + ".");
        }

        String safeId = rawPath.substring(expectedPrefix.length());
        if (!SAFE_CHECKOUT_ID_PATTERN.matcher(safeId).matches()) {
            throw new IllegalArgumentException(
                    "Checkout URL must contain a single safe invoice identifier segment.");
        }
        if (PaymosRedactor.containsAnchoredSecretPrefix(safeId)
                || PaymosRedactor.containsAnchoredSecretPrefix(url)) {
            throw new IllegalArgumentException(
                    "Checkout URL must not contain embedded Paymos credential prefixes.");
        }

        final URI uri;
        try {
            uri = URI.create(url);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("Checkout URL is not a valid URI.");
        }
        if (!"https".equals(uri.getScheme())
                || !expectedHost.equals(uri.getHost())
                || uri.getPort() != -1
                || uri.getRawUserInfo() != null
                || uri.getRawQuery() != null
                || uri.getRawFragment() != null
                || !rawPath.equals(uri.getRawPath())) {
            throw new IllegalArgumentException("Checkout URL failed canonical URI verification.");
        }
        return uri;
    }

    /** Builds a validated canonical hosted checkout URL ({@code https://checkout.paymos.io/invoice/{invoiceId}}). */
    public static String buildCheckoutUrl(String invoiceId) {
        if (invoiceId == null || !SAFE_CHECKOUT_ID_PATTERN.matcher(invoiceId).matches()) {
            throw new IllegalArgumentException("Invoice ID must match [A-Za-z0-9_-]{1,128}.");
        }
        return validateCheckoutUrl(PaymosCatalog.CHECKOUT_BASE_URL + invoiceId).toString();
    }

    /** RFC 3986 percent-encodes a single URL path segment after rejecting blank, dot-segments, controls, and unpaired surrogates. */
    public static String encodePathSegment(String segment) {
        if (segment == null || segment.isBlank()) {
            throw new IllegalArgumentException("Path segment is required.");
        }
        if (PaymosRedactor.containsControlChar(segment) || PaymosRedactor.containsUnpairedSurrogate(segment)) {
            throw new IllegalArgumentException("Path segment must not contain control characters or unpaired surrogates.");
        }
        if (".".equals(segment) || "..".equals(segment)) {
            throw new IllegalArgumentException("Path segment must not be '.' or '..'.");
        }
        return rfc3986Encode(segment);
    }

    /** RFC 3986 percent-encodes a UTF-8 string keeping only unreserved characters ({@code A-Z a-z 0-9 - . _ ~}). */
    public static String rfc3986Encode(String value) {
        if (value == null) {
            throw new IllegalArgumentException("Value to RFC 3986 encode must not be null.");
        }
        if (PaymosRedactor.containsUnpairedSurrogate(value)) {
            throw new IllegalArgumentException("Value to RFC 3986 encode must not contain unpaired UTF-16 surrogates.");
        }
        return rfc3986EncodeBytes(value.getBytes(StandardCharsets.UTF_8), true);
    }

    static String rfc3986EncodeBytes(byte[] bytes, boolean uppercaseHex) {
        StringBuilder out = new StringBuilder(bytes.length);
        for (byte raw : bytes) {
            int b = raw & 0xFF;
            boolean unreserved = (b >= 'a' && b <= 'z')
                    || (b >= 'A' && b <= 'Z')
                    || (b >= '0' && b <= '9')
                    || b == '-' || b == '.' || b == '_' || b == '~';
            if (unreserved) {
                out.append((char) b);
            } else {
                out.append('%');
                char hi = Character.forDigit(b >>> 4, 16);
                char lo = Character.forDigit(b & 0x0F, 16);
                out.append(uppercaseHex ? Character.toUpperCase(hi) : hi);
                out.append(uppercaseHex ? Character.toUpperCase(lo) : lo);
            }
        }
        return out.toString();
    }

    /** Returns {@code true} iff every character is printable non-space ASCII ({@code 0x21..0x7E}). */
    public static boolean isPrintableAsciiOnly(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x21 || c > 0x7E) {
                return false;
            }
        }
        return true;
    }

    static boolean containsDisallowedUriDelimiter(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '{' || c == '}' || c == '[' || c == ']' || c == '|' || c == '^'
                    || c == '<' || c == '>' || c == '"' || c == '`' || c == '\'') {
                return true;
            }
        }
        return false;
    }

    static boolean hasMalformedPercentEscape(String value) {
        for (int i = 0; i < value.length(); i++) {
            if (value.charAt(i) == '%') {
                if (i + 2 >= value.length()
                        || hexDigit(value.charAt(i + 1)) < 0
                        || hexDigit(value.charAt(i + 2)) < 0) {
                    return true;
                }
            }
        }
        return false;
    }

    static boolean hasValidPercentEscape(String value) {
        if (value == null) {
            return false;
        }
        int len = value.length();
        for (int i = 0; i + 2 < len; i++) {
            if (value.charAt(i) == '%'
                    && hexDigit(value.charAt(i + 1)) >= 0
                    && hexDigit(value.charAt(i + 2)) >= 0) {
                return true;
            }
        }
        return false;
    }

    static MultiPassResult inspectMultiPass(String value) {
        List<String> passes = new ArrayList<>(MAX_DECODE_PASSES + 1);
        if (value == null) {
            return new MultiPassResult(passes, false);
        }
        passes.add(value);
        String current = value;
        for (int pass = 0; pass < MAX_DECODE_PASSES; pass++) {
            if (!hasValidPercentEscape(current)) {
                return new MultiPassResult(passes, false);
            }
            String next = decodeValidPercentRunsOnce(current);
            if (next.equals(current)) {
                return new MultiPassResult(passes, false);
            }
            passes.add(next);
            current = next;
        }
        boolean stillDecodes = hasValidPercentEscape(current) && !decodeValidPercentRunsOnce(current).equals(current);
        return new MultiPassResult(passes, stillDecodes);
    }

    /**
     * Decodes contiguous runs of valid {@code %XX} escapes once in O(N) time using UTF-8 with
     * {@link CodingErrorAction#REPLACE}, leaving literal {@code %} and existing Unicode intact.
     */
    public static String decodeValidPercentRunsOnce(String value) {
        int len = value.length();
        StringBuilder out = new StringBuilder(len);
        int i = 0;
        while (i < len) {
            if (isValidPercentAt(value, i)) {
                ByteArrayOutputStream run = new ByteArrayOutputStream();
                while (i < len && isValidPercentAt(value, i)) {
                    int hi = hexDigit(value.charAt(i + 1));
                    int lo = hexDigit(value.charAt(i + 2));
                    run.write((hi << 4) | lo);
                    i += 3;
                }
                byte[] bytes = run.toByteArray();
                try {
                    out.append(StandardCharsets.UTF_8.newDecoder()
                            .onMalformedInput(CodingErrorAction.REPLACE)
                            .onUnmappableCharacter(CodingErrorAction.REPLACE)
                            .decode(ByteBuffer.wrap(bytes)));
                } catch (CharacterCodingException ex) {
                    out.append('\uFFFD');
                }
            } else {
                out.append(value.charAt(i));
                i++;
            }
        }
        return out.toString();
    }

    static String decodePercentStrictUtf8(String value) {
        int len = value.length();
        ByteArrayOutputStream out = new ByteArrayOutputStream(len);
        for (int i = 0; i < len; i++) {
            char c = value.charAt(i);
            if (c == '%') {
                if (i + 2 >= len) {
                    throw new IllegalArgumentException("Malformed percent-escape sequence.");
                }
                int hi = hexDigit(value.charAt(i + 1));
                int lo = hexDigit(value.charAt(i + 2));
                if (hi < 0 || lo < 0) {
                    throw new IllegalArgumentException("Malformed percent-escape sequence.");
                }
                out.write((hi << 4) | lo);
                i += 2;
            } else if (c < 0x80) {
                out.write(c);
            } else if (Character.isHighSurrogate(c)) {
                if (i + 1 >= len || !Character.isLowSurrogate(value.charAt(i + 1))) {
                    throw new IllegalArgumentException("Unpaired UTF-16 surrogate in percent-encoded string.");
                }
                byte[] utf8 = value.substring(i, i + 2).getBytes(StandardCharsets.UTF_8);
                out.writeBytes(utf8);
                i++;
            } else if (Character.isLowSurrogate(c)) {
                throw new IllegalArgumentException("Unpaired UTF-16 surrogate in percent-encoded string.");
            } else {
                byte[] utf8 = String.valueOf(c).getBytes(StandardCharsets.UTF_8);
                out.writeBytes(utf8);
            }
        }
        byte[] decodedBytes = out.toByteArray();
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(decodedBytes))
                    .toString();
        } catch (CharacterCodingException ex) {
            throw new IllegalArgumentException("Invalid UTF-8 percent-encoded sequence.");
        }
    }

    private static boolean isValidPercentAt(String value, int index) {
        return index + 2 < value.length()
                && value.charAt(index) == '%'
                && hexDigit(value.charAt(index + 1)) >= 0
                && hexDigit(value.charAt(index + 2)) >= 0;
    }

    private static boolean hasDotSegment(String path) {
        for (String segment : path.split("/", -1)) {
            if (".".equals(segment) || "..".equals(segment)) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsUrlForbiddenMetaChars(String value) {
        if (containsDisallowedUriDelimiter(value)) {
            return true;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '\\' || c == '?' || c == '#' || c == '@' || c == '%') {
                return true;
            }
        }
        return false;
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
}
