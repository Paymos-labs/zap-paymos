package io.paymos.zap.pscan;

import io.paymos.zap.core.PaymosCatalog;
import io.paymos.zap.core.PaymosCheckoutUrlValidator;
import io.paymos.zap.core.PaymosRedactor;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import net.htmlparser.jericho.Source;
import org.apache.commons.httpclient.URIException;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Plugin.AlertThreshold;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpHeaderField;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpResponseHeader;
import org.zaproxy.zap.extension.pscan.PluginPassiveScanner;

/**
 * OWASP ZAP passive scan rule ({@value #PLUGIN_ID}) that detects exposed Paymos signing secrets,
 * webhook secrets, {@code Authorization: HMAC-SHA256} signatures, and live merchant API keys in
 * HTTP traffic using a bounded, provably O(n) linear-time character scanner.
 *
 * <p><strong>Non-leak guarantee:</strong> Raw matched secrets, keys, and HMAC signatures are
 * strictly masked before constructing ZAP alerts so exported reports never leak credentials.
 */
public class PaymosCredentialLeakScanRule extends PluginPassiveScanner {

    /** Unique ZAP passive scan rule plugin ID. */
    public static final int PLUGIN_ID = 109101;

    /** Maximum number of body bytes scanned per HTTP message (1 MiB). */
    public static final int MAX_SCAN_CHARS = 1024 * 1024;

    /** Maximum number of header characters scanned per HTTP message (64 KiB). */
    public static final int MAX_HEADER_SCAN_CHARS = 64 * 1024;

    /** Minimum suffix length after a Paymos key/secret prefix to trigger a finding. */
    static final int MIN_TOKEN_SUFFIX_LEN = 6;

    /** Minimum unescaped signature length in an exposed {@code HMAC-SHA256 key:sig} token. */
    static final int MIN_HMAC_SIG_LEN = 16;

    public static final String ALERT_REF_LIVE_SECRET = PLUGIN_ID + "-1";
    public static final String ALERT_REF_TEST_SECRET = PLUGIN_ID + "-2";
    public static final String ALERT_REF_HMAC_SIGNATURE = PLUGIN_ID + "-3";
    public static final String ALERT_REF_LIVE_PAYOUT_KEY = PLUGIN_ID + "-4";
    public static final String ALERT_REF_LIVE_PAYMENT_KEY = PLUGIN_ID + "-5";

    private static final String MESSAGE_PREFIX = "paymos.pscan.credentialleak.";

    private static final String REFERENCES =
            PaymosCatalog.OVERVIEW_DOCS_URL + "\n" + PaymosCatalog.WEBHOOK_VERIFY_DOCS_URL;

    private static final Map<String, String> ALERT_TAGS;

    static {
        Map<String, String> tags = new LinkedHashMap<>();
        tags.put("OWASP_2021_A02", "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/");
        tags.put("OWASP_2021_A07", "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/");
        tags.put(
                "WSTG-v42-INFO-05",
                "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/01-Information_Gathering/05-Review_Webpage_Content_for_Information_Leakage");
        ALERT_TAGS = Collections.unmodifiableMap(tags);
    }

    private enum TokenClass {
        LIVE_SECRET(
                "sk_live_", ALERT_REF_LIVE_SECRET, Alert.RISK_HIGH, Alert.CONFIDENCE_HIGH, 798, true,
                "live Payment signing secret"),
        LIVE_PAYOUT_SECRET(
                "rs_live_", ALERT_REF_LIVE_SECRET, Alert.RISK_HIGH, Alert.CONFIDENCE_HIGH, 798, true,
                "live Payout signing secret"),
        WEBHOOK_SECRET(
                "whsec_", ALERT_REF_LIVE_SECRET, Alert.RISK_HIGH, Alert.CONFIDENCE_HIGH, 798, true,
                "webhook signing secret"),
        TEST_SECRET(
                "sk_test_", ALERT_REF_TEST_SECRET, Alert.RISK_MEDIUM, Alert.CONFIDENCE_HIGH, 798, true,
                "Sandbox Payment signing secret"),
        TEST_PAYOUT_SECRET(
                "rs_test_", ALERT_REF_TEST_SECRET, Alert.RISK_MEDIUM, Alert.CONFIDENCE_HIGH, 798, true,
                "Sandbox Payout signing secret"),
        LIVE_PAYOUT_KEY(
                "rk_live_", ALERT_REF_LIVE_PAYOUT_KEY, Alert.RISK_HIGH, Alert.CONFIDENCE_MEDIUM, 200, false,
                "live Payout API key"),
        LIVE_PAYMENT_KEY(
                "pk_live_", ALERT_REF_LIVE_PAYMENT_KEY, Alert.RISK_MEDIUM, Alert.CONFIDENCE_MEDIUM, 200, false,
                "live Payment API key");

        final String prefix;
        final String alertRef;
        final int risk;
        final int confidence;
        final int cweId;
        final boolean secret;
        final String label;

        TokenClass(
                String prefix,
                String alertRef,
                int risk,
                int confidence,
                int cweId,
                boolean secret,
                String label
        ) {
            this.prefix = prefix;
            this.alertRef = alertRef;
            this.risk = risk;
            this.confidence = confidence;
            this.cweId = cweId;
            this.secret = secret;
            this.label = label;
        }
    }

    private static final TokenClass[] SCANNED_CLASSES = TokenClass.values();

    @Override
    public int getPluginId() {
        return PLUGIN_ID;
    }

    @Override
    public String getName() {
        return msg("name", "Paymos Credential or Signing Secret Exposure");
    }

    @Override
    public Map<String, String> getAlertTags() {
        return ALERT_TAGS;
    }

    @Override
    public void scanHttpRequestSend(HttpMessage msg, int id) {
        if (msg == null) {
            return;
        }
        HttpRequestHeader req = msg.getRequestHeader();
        if (req == null || req.isEmpty()) {
            return;
        }

        Set<String> emittedKeys = new HashSet<>();

        // 1. Scan request URI for signing secrets AND for live API keys leaked in query strings.
        if (req.getURI() != null) {
            String rawUri = req.getURI().toString();
            if (rawUri != null && !rawUri.isEmpty()) {
                String boundedUri =
                        rawUri.length() > MAX_HEADER_SCAN_CHARS
                                ? rawUri.substring(0, MAX_HEADER_SCAN_CHARS)
                                : rawUri;
                // Secrets anywhere in URI
                scanWithOptionalPercentDecode(boundedUri, "request URI", false, true, false, emittedKeys);
                // Live API keys in query string
                String rawQuery = req.getURI().getEscapedQuery();
                if (rawQuery != null && !rawQuery.isEmpty()) {
                    String boundedQuery =
                            rawQuery.length() > MAX_HEADER_SCAN_CHARS
                                    ? rawQuery.substring(0, MAX_HEADER_SCAN_CHARS)
                                    : rawQuery;
                    scanWithOptionalPercentDecode(boundedQuery, "request query string", false, false, true, emittedKeys);
                }
            }
        }

        // 2. Scan request headers for signing secrets (sk_*, rs_*, whsec_*), excluding canonical
        //    Authorization: HMAC-SHA256 sent to https://api.paymos.io.
        boolean canonicalApiHttps = isCanonicalHttpsApiRequest(req);
        StringBuilder headerBuf = new StringBuilder();
        for (HttpHeaderField header : req.getHeaders()) {
            if (header == null || header.getName() == null) {
                continue;
            }
            if (canonicalApiHttps
                    && PaymosCatalog.AUTHORIZATION_HEADER.equalsIgnoreCase(header.getName())
                    && header.getValue() != null
                    && header.getValue().startsWith(PaymosCatalog.AUTHORIZATION_SCHEME_PREFIX)) {
                continue;
            }
            if (headerBuf.length() >= MAX_HEADER_SCAN_CHARS) {
                break;
            }
            String line = header.getName() + ": " + (header.getValue() == null ? "" : header.getValue()) + "\n";
            int remaining = MAX_HEADER_SCAN_CHARS - headerBuf.length();
            if (line.length() <= remaining) {
                headerBuf.append(line);
            } else {
                headerBuf.append(line, 0, remaining);
            }
        }
        if (headerBuf.length() > 0) {
            scanWithOptionalPercentDecode(headerBuf.toString(), "request header", false, true, false, emittedKeys);
        }

        // 3. Scan bounded text request body for signing secrets (sk_*, rs_*, whsec_*).
        String reqBody = PaymosScanSupport.readBoundedTextBody(
                msg.getRequestBody(), req.getHeader(HttpHeader.CONTENT_TYPE), MAX_SCAN_CHARS);
        if (!reqBody.isEmpty()) {
            scanWithOptionalPercentDecode(reqBody, "request body", false, true, false, emittedKeys);
        }
    }

    @Override
    public void scanHttpResponseReceive(HttpMessage msg, int id, Source source) {
        if (msg == null) {
            return;
        }
        HttpResponseHeader responseHeader = msg.getResponseHeader();
        if (responseHeader == null || responseHeader.isEmpty()) {
            return;
        }

        Set<String> emittedKeys = new HashSet<>();

        // 1. Scan response headers (bounded).
        StringBuilder headerBuf = new StringBuilder();
        for (HttpHeaderField header : responseHeader.getHeaders()) {
            if (header == null) {
                continue;
            }
            if (headerBuf.length() >= MAX_HEADER_SCAN_CHARS) {
                break;
            }
            String line = header.getName() + ": " + (header.getValue() == null ? "" : header.getValue()) + "\n";
            int remaining = MAX_HEADER_SCAN_CHARS - headerBuf.length();
            if (line.length() <= remaining) {
                headerBuf.append(line);
            } else {
                headerBuf.append(line, 0, remaining);
            }
        }
        if (headerBuf.length() > 0) {
            scanWithOptionalPercentDecode(headerBuf.toString(), "response header", true, true, true, emittedKeys);
        }

        // 2. Scan bounded text/HTML/JS/JSON/XML/SVG/CSS response body (skips binary responses).
        String boundedBody = PaymosScanSupport.readBoundedTextBody(
                msg.getResponseBody(), responseHeader.getHeader(HttpHeader.CONTENT_TYPE), MAX_SCAN_CHARS);
        if (!boundedBody.isEmpty()) {
            scanWithOptionalPercentDecode(boundedBody, "response body", true, true, true, emittedKeys);
        }
    }

    /**
     * Scans raw bounded text and — if it contains {@code '%'} — also runs one bounded O(n)
     * percent-decoding pass so URL-encoded secrets and HMAC tokens are detected.
     */
    private void scanWithOptionalPercentDecode(
            String text,
            String location,
            boolean scanHmacTokens,
            boolean scanSecrets,
            boolean scanLiveApiKeys,
            Set<String> emittedKeys
    ) {
        scanText(text, location, scanHmacTokens, scanSecrets, scanLiveApiKeys, emittedKeys);
        if (text.indexOf('%') >= 0) {
            String decoded = PaymosCheckoutUrlValidator.decodeValidPercentRunsOnce(text);
            if (!decoded.equals(text)) {
                String boundedDecoded =
                        decoded.length() > MAX_SCAN_CHARS ? decoded.substring(0, MAX_SCAN_CHARS) : decoded;
                scanText(boundedDecoded, location, scanHmacTokens, scanSecrets, scanLiveApiKeys, emittedKeys);
            }
        }
    }

    /**
     * Strictly O(n) single-pass scanner over {@code text} checking for exposed Paymos
     * {@code HMAC-SHA256} authorization tokens and Paymos secret/key prefixes.
     */
    private void scanText(
            String text,
            String location,
            boolean scanHmacTokens,
            boolean scanSecrets,
            boolean scanLiveApiKeys,
            Set<String> emittedKeys
    ) {
        int len = text.length();
        int i = 0;
        while (i < len) {
            // Check Paymos HMAC-SHA256 <paymos_key>:<sig> first so we do not double-count the embedded key.
            if (scanHmacTokens
                    && (text.charAt(i) == 'H' || text.charAt(i) == 'h')
                    && i + 11 < len
                    && (i == 0 || !PaymosRedactor.isAsciiAlnum(text.charAt(i - 1)))
                    && PaymosRedactor.startsWithIgnoreCaseAscii(text, i, "HMAC-SHA256")) {
                int consumed = tryScanHmacToken(text, i, location, emittedKeys);
                if (consumed > 0) {
                    i += consumed;
                    continue;
                }
            }

            if (i == 0 || !PaymosRedactor.isAsciiAlnum(text.charAt(i - 1))) {
                TokenClass matched = matchTokenPrefix(text, i);
                if (matched != null
                        && ((matched.secret && scanSecrets) || (!matched.secret && scanLiveApiKeys))) {
                    int tokenStart = i;
                    int suffixStart = i + matched.prefix.length();
                    int end = suffixStart;
                    if (matched.secret) {
                        while (end < len) {
                            char ch = text.charAt(end);
                            if (isSecretBodyChar(ch)) {
                                end++;
                            } else if (ch == '\\' && end + 1 < len && text.charAt(end + 1) == '/') {
                                end += 2;
                            } else {
                                break;
                            }
                        }
                        // Strip trailing sentence punctuation from secret token matches.
                        while (end > suffixStart && isTrailingPunct(text.charAt(end - 1))) {
                            end--;
                        }
                    } else {
                        while (end < len && isApiKeyBodyChar(text.charAt(end))) {
                            end++;
                        }
                    }

                    int suffixLen = end - suffixStart;
                    if (suffixLen >= MIN_TOKEN_SUFFIX_LEN
                            && !isPlaceholderSuffix(text, suffixStart, end)
                            && (end == len || !PaymosRedactor.isAsciiAlnum(text.charAt(end)))) {
                        if (shouldEmitForConfidence(matched.confidence)) {
                            String dedupeKey = matched.alertRef + ":" + matched.prefix + ":" + location;
                            if (emittedKeys.add(dedupeKey)) {
                                String rawToken = text.substring(tokenStart, end);
                                String unescapedToken = rawToken.replace("\\/", "/");
                                String masked = PaymosRedactor.maskKey(unescapedToken);
                                String evidence = PaymosScanSupport.sanitizeAndTruncate(
                                        masked + " (" + location + ", length=" + unescapedToken.length() + ")",
                                        160,
                                        rawToken,
                                        unescapedToken);
                                raiseCredentialAlert(matched, location, evidence);
                            }
                        }
                    }
                    i = Math.max(end, suffixStart);
                    continue;
                }
            }
            i++;
        }
    }

    private int tryScanHmacToken(String text, int start, String location, Set<String> emittedKeys) {
        int len = text.length();
        int p = start + 11;
        int wsStart = p;
        while (p < len && (text.charAt(p) == ' ' || text.charAt(p) == '\t')) {
            p++;
        }
        if (p == wsStart || p >= len) {
            return 0;
        }
        int keyStart = p;
        while (p < len && isHmacKeyChar(text.charAt(p))) {
            p++;
        }
        int keyEnd = p;
        if (keyEnd == keyStart || p >= len || text.charAt(p) != ':') {
            return 0;
        }
        String keyPart = text.substring(keyStart, keyEnd);
        if (keyPart.contains(PaymosRedactor.REDACTED) || isAllStars(keyPart)) {
            return 0;
        }
        // Strictly require a Paymos API key prefix so unrelated third-party HMAC-SHA256 headers do not false-positive.
        if (!isPaymosApiKeyPrefix(keyPart)) {
            return 0;
        }

        int sigStart = p + 1;
        int sigEnd = sigStart;
        int unescapedSigLen = 0;
        while (sigEnd < len) {
            char ch = text.charAt(sigEnd);
            if (isHmacSigChar(ch)) {
                sigEnd++;
                unescapedSigLen++;
            } else if (ch == '\\' && sigEnd + 1 < len && text.charAt(sigEnd + 1) == '/') {
                sigEnd += 2;
                unescapedSigLen++;
            } else {
                break;
            }
        }
        if (unescapedSigLen < MIN_HMAC_SIG_LEN) {
            return 0;
        }
        String rawSigPart = text.substring(sigStart, sigEnd);
        String unescapedSigPart = rawSigPart.replace("\\/", "/");
        if (unescapedSigPart.contains(PaymosRedactor.REDACTED) || isAllStars(unescapedSigPart)) {
            return 0;
        }

        String dedupeKey = ALERT_REF_HMAC_SIGNATURE + ":" + location;
        if (emittedKeys.add(dedupeKey)) {
            String maskedKey = PaymosRedactor.maskKey(keyPart);
            String evidence = PaymosScanSupport.sanitizeAndTruncate(
                    "HMAC-SHA256 " + maskedKey + ":" + PaymosRedactor.REDACTED
                            + " (" + location + ", sigLength=" + unescapedSigLen + ")",
                    160,
                    keyPart,
                    rawSigPart,
                    unescapedSigPart);
            raiseHmacAlert(location, evidence);
        }
        return sigEnd - start;
    }

    private void raiseCredentialAlert(TokenClass tokenClass, String location, String maskedEvidence) {
        String alertName = switch (tokenClass.alertRef) {
            case ALERT_REF_LIVE_SECRET -> msg("livesecret.name", "Paymos Live Signing or Webhook Secret Exposed");
            case ALERT_REF_TEST_SECRET -> msg("testsecret.name", "Paymos Sandbox Signing Secret Exposed");
            case ALERT_REF_LIVE_PAYOUT_KEY -> msg("livepayoutkey.name", "Paymos Live Payout API Key Exposed");
            default -> msg("livepaymentkey.name", "Paymos Live Payment API Key Exposed");
        };
        String description = switch (tokenClass.alertRef) {
            case ALERT_REF_LIVE_SECRET -> msg(
                    "livesecret.desc",
                    "An HTTP message exposes a Paymos live signing secret or webhook signing secret "
                            + "(sk_live_*, rs_live_*, or whsec_*). Signing secrets and webhook secrets must remain "
                            + "strictly server-side and must never be transmitted in HTTP requests or returned to clients.");
            case ALERT_REF_TEST_SECRET -> msg(
                    "testsecret.desc",
                    "An HTTP message exposes a Paymos Sandbox signing secret (sk_test_* or rs_test_*). "
                            + "Even Sandbox signing secrets should never be embedded in HTTP requests or client assets "
                            + "because configuration leaks commonly propagate into Production.");
            case ALERT_REF_LIVE_PAYOUT_KEY -> msg(
                    "livepayoutkey.desc",
                    "An HTTP message exposes a live Paymos Payout API key (rk_live_*), which authorizes "
                            + "withdrawal and balance operations. Payout keys must remain strictly server-side.");
            default -> msg(
                    "livepaymentkey.desc",
                    "An HTTP message exposes a live Paymos Payment API key (pk_live_*). Merchant Payment "
                            + "keys belong on backend servers only; public client widgets should use widget keys (wgt_*).");
        };
        String solution = msg(
                "solution",
                "Immediately revoke and rotate the exposed Paymos credential in the Merchant Dashboard "
                        + "(https://app.paymos.io), remove it from client bundles, URLs, and HTTP responses, "
                        + "and keep all HMAC-SHA256 signing and webhook verification strictly server-side.");
        String otherInfo =
                "Matched " + tokenClass.label + " (" + tokenClass.prefix + "*) in " + location
                        + ". The raw token value has been masked so this ZAP report does not leak secrets.";

        newAlert()
                .setAlertRef(tokenClass.alertRef)
                .setName(alertName)
                .setRisk(tokenClass.risk)
                .setConfidence(tokenClass.confidence)
                .setDescription(description)
                .setSolution(solution)
                .setReference(REFERENCES)
                .setOtherInfo(otherInfo)
                .setEvidence(maskedEvidence)
                .setCweId(tokenClass.cweId)
                .setWascId(13)
                .setTags(ALERT_TAGS)
                .raise();
    }

    private void raiseHmacAlert(String location, String maskedEvidence) {
        newAlert()
                .setAlertRef(ALERT_REF_HMAC_SIGNATURE)
                .setName(msg("hmac.name", "Paymos HMAC-SHA256 Authorization Signature Exposed in Response"))
                .setRisk(Alert.RISK_HIGH)
                .setConfidence(Alert.CONFIDENCE_HIGH)
                .setDescription(msg(
                        "hmac.desc",
                        "An HTTP response exposes a Paymos Authorization: HMAC-SHA256 signature token. "
                                + "Reflecting signed Merchant API credentials in responses enables request replay within "
                                + "the timestamp window and exposes key metadata to client scripts, caches, and intermediaries."))
                .setSolution(msg(
                        "hmac.solution",
                        "Strip Authorization and X-Request-Timestamp headers from debug endpoints, error handlers, "
                                + "and proxied responses, and never reflect signed outbound Paymos requests to clients."))
                .setReference(REFERENCES)
                .setOtherInfo("Detected Paymos HMAC-SHA256 token in " + location
                        + ". Both key and signature values have been masked in alert evidence.")
                .setEvidence(maskedEvidence)
                .setCweId(200)
                .setWascId(13)
                .setTags(ALERT_TAGS)
                .raise();
    }

    @Override
    public List<Alert> getExampleAlerts() {
        String defaultSolution = msg(
                "solution",
                "Immediately revoke and rotate the exposed Paymos credential in the Merchant Dashboard "
                        + "(https://app.paymos.io), remove it from client bundles, URLs, and HTTP responses, "
                        + "and keep all HMAC-SHA256 signing and webhook verification strictly server-side.");
        return List.of(
                Alert.builder()
                        .setPluginId(PLUGIN_ID)
                        .setAlertRef(ALERT_REF_LIVE_SECRET)
                        .setName(msg("livesecret.name", "Paymos Live Signing or Webhook Secret Exposed"))
                        .setRisk(Alert.RISK_HIGH)
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setDescription(msg("livesecret.desc", "A Paymos live signing secret or webhook secret was exposed."))
                        .setSolution(defaultSolution)
                        .setReference(REFERENCES)
                        .setEvidence("sk_" + "live_**** (response body, length=32)")
                        .setCweId(798)
                        .setWascId(13)
                        .setTags(ALERT_TAGS)
                        .build(),
                Alert.builder()
                        .setPluginId(PLUGIN_ID)
                        .setAlertRef(ALERT_REF_TEST_SECRET)
                        .setName(msg("testsecret.name", "Paymos Sandbox Signing Secret Exposed"))
                        .setRisk(Alert.RISK_MEDIUM)
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setDescription(msg("testsecret.desc", "A Paymos Sandbox signing secret was exposed."))
                        .setSolution(defaultSolution)
                        .setReference(REFERENCES)
                        .setEvidence("sk_" + "test_**** (response body, length=28)")
                        .setCweId(798)
                        .setWascId(13)
                        .setTags(ALERT_TAGS)
                        .build(),
                Alert.builder()
                        .setPluginId(PLUGIN_ID)
                        .setAlertRef(ALERT_REF_HMAC_SIGNATURE)
                        .setName(msg("hmac.name", "Paymos HMAC-SHA256 Authorization Signature Exposed in Response"))
                        .setRisk(Alert.RISK_HIGH)
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setDescription(msg("hmac.desc", "A Paymos Authorization: HMAC-SHA256 token was reflected in an HTTP response."))
                        .setSolution(msg("hmac.solution", "Never reflect outbound Authorization headers in HTTP responses."))
                        .setReference(REFERENCES)
                        .setEvidence("HMAC-SHA256 pk_live_****:[REDACTED] (response body, sigLength=44)")
                        .setCweId(200)
                        .setWascId(13)
                        .setTags(ALERT_TAGS)
                        .build(),
                Alert.builder()
                        .setPluginId(PLUGIN_ID)
                        .setAlertRef(ALERT_REF_LIVE_PAYOUT_KEY)
                        .setName(msg("livepayoutkey.name", "Paymos Live Payout API Key Exposed"))
                        .setRisk(Alert.RISK_HIGH)
                        .setConfidence(Alert.CONFIDENCE_MEDIUM)
                        .setDescription(msg("livepayoutkey.desc", "A live Paymos Payout API key (rk_live_*) was exposed."))
                        .setSolution(defaultSolution)
                        .setReference(REFERENCES)
                        .setEvidence("rk_live_**** (response body, length=28)")
                        .setCweId(200)
                        .setWascId(13)
                        .setTags(ALERT_TAGS)
                        .build(),
                Alert.builder()
                        .setPluginId(PLUGIN_ID)
                        .setAlertRef(ALERT_REF_LIVE_PAYMENT_KEY)
                        .setName(msg("livepaymentkey.name", "Paymos Live Payment API Key Exposed"))
                        .setRisk(Alert.RISK_MEDIUM)
                        .setConfidence(Alert.CONFIDENCE_MEDIUM)
                        .setDescription(msg("livepaymentkey.desc", "A live Paymos Payment API key (pk_live_*) was exposed."))
                        .setSolution(defaultSolution)
                        .setReference(REFERENCES)
                        .setEvidence("pk_live_**** (response body, length=28)")
                        .setCweId(200)
                        .setWascId(13)
                        .setTags(ALERT_TAGS)
                        .build()
        );
    }

    private boolean shouldEmitForConfidence(int confidence) {
        if (getAlertThreshold() == AlertThreshold.HIGH && confidence < Alert.CONFIDENCE_HIGH) {
            return false;
        }
        return true;
    }

    private static boolean isCanonicalHttpsApiRequest(HttpRequestHeader req) {
        if (req == null || req.getURI() == null) {
            return false;
        }
        String scheme = req.getURI().getScheme();
        if (scheme == null || !"https".equalsIgnoreCase(scheme)) {
            return false;
        }
        try {
            String host = req.getURI().getHost();
            return host != null && PaymosCatalog.API_HOST.equalsIgnoreCase(host);
        } catch (URIException ex) {
            return false;
        }
    }

    private static boolean isPaymosApiKeyPrefix(String keyPart) {
        return PaymosRedactor.startsWithIgnoreCaseAscii(keyPart, 0, "pk_live_")
                || PaymosRedactor.startsWithIgnoreCaseAscii(keyPart, 0, "pk_test_")
                || PaymosRedactor.startsWithIgnoreCaseAscii(keyPart, 0, "rk_live_")
                || PaymosRedactor.startsWithIgnoreCaseAscii(keyPart, 0, "rk_test_");
    }

    private static TokenClass matchTokenPrefix(String text, int offset) {
        for (TokenClass tc : SCANNED_CLASSES) {
            if (PaymosRedactor.startsWithIgnoreCaseAscii(text, offset, tc.prefix)) {
                return tc;
            }
        }
        return null;
    }

    private static boolean isPlaceholderSuffix(String text, int start, int end) {
        boolean allPlaceholderChars = true;
        for (int i = start; i < end; i++) {
            char c = text.charAt(i);
            if (c != '*' && c != 'x' && c != 'X' && c != '.') {
                allPlaceholderChars = false;
                break;
            }
        }
        if (allPlaceholderChars) {
            return true;
        }
        String suffix = text.substring(start, end);
        return suffix.equalsIgnoreCase("redacted") || suffix.contains(PaymosRedactor.REDACTED);
    }

    private static boolean isAllStars(String s) {
        if (s.isEmpty()) {
            return true;
        }
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) != '*') {
                return false;
            }
        }
        return true;
    }

    private static boolean isApiKeyBodyChar(char c) {
        return PaymosRedactor.isAsciiAlnum(c) || c == '_' || c == '-' || c == '*';
    }

    private static boolean isSecretBodyChar(char c) {
        return PaymosRedactor.isAsciiAlnum(c) || c == '_' || c == '-' || c == '+' || c == '/' || c == '=' || c == '*';
    }

    private static boolean isHmacKeyChar(char c) {
        return PaymosRedactor.isAsciiAlnum(c) || c == '_' || c == '-' || c == '.' || c == '*';
    }

    private static boolean isHmacSigChar(char c) {
        return PaymosRedactor.isAsciiAlnum(c) || c == '+' || c == '/' || c == '=' || c == '-' || c == '_';
    }

    private static boolean isTrailingPunct(char c) {
        return c == '.' || c == '!' || c == '?' || c == ':' || c == ',' || c == ';';
    }

    private static String msg(String suffix, String fallback) {
        String key = MESSAGE_PREFIX + suffix;
        if (Constant.messages != null && Constant.messages.containsKey(key)) {
            return Constant.messages.getString(key);
        }
        return fallback;
    }
}
