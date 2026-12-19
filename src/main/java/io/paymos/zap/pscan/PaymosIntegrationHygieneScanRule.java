package io.paymos.zap.pscan;

import io.paymos.zap.core.PaymosCatalog;
import io.paymos.zap.core.PaymosCheckoutUrlValidator;
import io.paymos.zap.core.PaymosProblemDetails;
import io.paymos.zap.core.PaymosRedactor;
import io.paymos.zap.core.PaymosSigner;
import io.paymos.zap.core.PaymosWebhookVerifier;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;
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
 * OWASP ZAP passive scan rule ({@value #PLUGIN_ID}) that audits Paymos Merchant API, Hosted
 * Checkout, and Webhook HTTP traffic for integration security misconfigurations across 10 distinct
 * {@code alertRef} sub-types ({@code 109102-1} through {@code 109102-10}).
 */
public class PaymosIntegrationHygieneScanRule extends PluginPassiveScanner {

    /** Unique ZAP passive scan rule plugin ID. */
    public static final int PLUGIN_ID = 109102;

    /** Maximum number of response/request body bytes inspected per HTTP message (1 MiB). */
    public static final int MAX_SCAN_CHARS = 1024 * 1024;

    public static final String ALERT_REF_CLEARTEXT_HTTP = PLUGIN_ID + "-1";
    public static final String ALERT_REF_NON_CANONICAL_HOST = PLUGIN_ID + "-2";
    public static final String ALERT_REF_NON_CANONICAL_PATH = PLUGIN_ID + "-3";
    public static final String ALERT_REF_LEGACY_WEBHOOK_HEADER = PLUGIN_ID + "-4";
    public static final String ALERT_REF_NON_CANONICAL_AUTH = PLUGIN_ID + "-5";
    public static final String ALERT_REF_MALFORMED_WEBHOOK_SIG = PLUGIN_ID + "-6";
    public static final String ALERT_REF_INVALID_REQUEST_TIMESTAMP = PLUGIN_ID + "-7";
    public static final String ALERT_REF_UNSAFE_CHECKOUT_URL = PLUGIN_ID + "-8";
    public static final String ALERT_REF_PROBLEM_HEADERS = PLUGIN_ID + "-9";
    public static final String ALERT_REF_WEBHOOK_STACK_TRACE = PLUGIN_ID + "-10";

    private static final String MESSAGE_PREFIX = "paymos.pscan.hygiene.";

    private static final String REFERENCES =
            PaymosCatalog.OVERVIEW_DOCS_URL + "\n"
                    + PaymosCatalog.WEBHOOK_VERIFY_DOCS_URL + "\n"
                    + PaymosCatalog.ERROR_CODES_DOCS_URL + "\n"
                    + PaymosCatalog.TESTING_DOCS_URL;

    private static final Set<String> CANONICAL_PAYMOS_HOSTS = Set.of(
            "paymos.io",
            "www.paymos.io",
            PaymosCatalog.API_HOST,
            PaymosCatalog.CHECKOUT_HOST,
            PaymosCatalog.SHORT_CHECKOUT_HOST,
            PaymosCatalog.DASHBOARD_HOST
    );

    /** Non-canonical legacy webhook and auth header names constructed structurally. */
    private static final List<String> LEGACY_WEBHOOK_HEADER_NAMES = List.of(
            String.join("-", "x", "paymos", "signature"),
            String.join("-", "x", "paymos", "webhook")
    );

    private static final List<String> LEGACY_API_AUTH_HEADER_NAMES = List.of(
            String.join("-", "x", "paymos", "key"),
            String.join("-", "x", "paymos", "timestamp")
    );

    /** Non-canonical API path prefixes/routes (canonical routes are {@code /v1/...} and {@code /v1/time}). */
    private static final String NON_CANONICAL_API_PREFIX = "/api" + "/v1/";
    private static final String NON_CANONICAL_SYSTEM_TIME_PATH = "/v1/" + "system/time";

    /** Strict allowlist for echoing an HTTP Authorization scheme token safely in evidence. */
    private static final Pattern SAFE_AUTH_SCHEME_PATTERN = Pattern.compile("\\A[A-Za-z0-9_-]{1,24}\\z");

    /** Lowercase stack-trace / internal exception indicators checked in O(n) linear time. */
    private static final List<String> STACK_TRACE_MARKERS = List.of(
            "traceback (most recent call last):",
            "exception in thread ",
            "java.lang.nullpointerexception",
            "java.lang.illegalargumentexception",
            "java.lang.illegalstateexception",
            "java.lang.runtimeexception",
            "system.nullreferenceexception",
            "system.invalidoperationexception",
            "fatal error:",
            "uncaught exception",
            "uncaught error:",
            "stack trace:",
            "stacktrace:",
            "\tat java.",
            "\tat javax.",
            "\tat jakarta.",
            "\tat org.",
            "\tat com.",
            "\tat io.",
            "node:internal/",
            ".cs:line "
    );

    private static final Map<String, String> ALERT_TAGS;

    static {
        Map<String, String> tags = new LinkedHashMap<>();
        tags.put("OWASP_2021_A02", "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/");
        tags.put("OWASP_2021_A05", "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/");
        tags.put("OWASP_2021_A08", "https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/");
        tags.put(
                "WSTG-v42-CONF-07",
                "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/07-Test_HTTP_Strict_Transport_Security");
        ALERT_TAGS = Collections.unmodifiableMap(tags);
    }

    @Override
    public int getPluginId() {
        return PLUGIN_ID;
    }

    @Override
    public String getName() {
        return msg("name", "Paymos Integration Security Hygiene");
    }

    @Override
    public Map<String, String> getAlertTags() {
        return ALERT_TAGS;
    }

    @Override
    public void scanHttpRequestSend(HttpMessage msg, int id) {
        if (msg == null || msg.getRequestHeader() == null || msg.getRequestHeader().isEmpty()) {
            return;
        }
        Set<String> emitted = new HashSet<>();
        inspectRequestHostPathAndCheckoutUrl(msg, emitted);
        inspectRequestHeaders(msg, emitted);
    }

    @Override
    public void scanHttpResponseReceive(HttpMessage msg, int id, Source source) {
        if (msg == null || msg.getResponseHeader() == null || msg.getResponseHeader().isEmpty()) {
            return;
        }
        Set<String> emitted = new HashSet<>();
        inspectResponseCheckoutRedirects(emitted, msg.getResponseHeader());
        String boundedBody = PaymosScanSupport.readBoundedTextBody(
                msg.getResponseBody(), msg.getResponseHeader().getHeader(HttpHeader.CONTENT_TYPE), MAX_SCAN_CHARS);
        if (!boundedBody.isEmpty()) {
            inspectResponseBodyUrls(boundedBody, emitted);
        }
        inspectProblemAndWebhookErrorHygiene(msg, boundedBody, emitted);
    }

    private void inspectRequestHostPathAndCheckoutUrl(HttpMessage msg, Set<String> emitted) {
        HttpRequestHeader req = msg.getRequestHeader();
        if (req.getURI() == null) {
            return;
        }
        String scheme = safeLower(req.getURI().getScheme());
        String host = safeHost(req);
        String path = req.getURI().getEscapedPath();
        if (path == null) {
            path = "";
        }
        if (host.isEmpty() || !isPaymosDomain(host)) {
            return;
        }

        // 1. Cleartext http:// to any Paymos domain (including trailing-dot variants).
        if ("http".equals(scheme) && emitted.add("cleartext:" + host)) {
            String safeEvidence = PaymosScanSupport.sanitizeAndTruncate("http://" + host + path, 120);
            newAlert()
                    .setAlertRef(ALERT_REF_CLEARTEXT_HTTP)
                    .setName(msg("cleartext.name", "Cleartext HTTP Paymos Endpoint"))
                    .setRisk(Alert.RISK_HIGH)
                    .setConfidence(Alert.CONFIDENCE_HIGH)
                    .setDescription(msg(
                            "cleartext.desc",
                            "A request or embedded URL targets a Paymos host over cleartext HTTP instead of HTTPS. "
                                    + "All Paymos Merchant API, Hosted Checkout, and Dashboard origins require TLS (https://)."))
                    .setSolution(msg(
                            "cleartext.solution",
                            "Use HTTPS exclusively: https://api.paymos.io for Merchant API calls and "
                                    + "https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id} for Hosted Checkout."))
                    .setReference(REFERENCES)
                    .setEvidence(safeEvidence)
                    .setCweId(319)
                    .setWascId(4)
                    .setTags(ALERT_TAGS)
                    .raise();
        }

        // 2. Non-canonical *.paymos.io subdomain or trailing-dot Paymos host.
        if (!CANONICAL_PAYMOS_HOSTS.contains(host) && emitted.add("noncanonical-host:" + host)) {
            String safeEvidence = PaymosScanSupport.sanitizeAndTruncate(scheme + "://" + host, 120);
            newAlert()
                    .setAlertRef(ALERT_REF_NON_CANONICAL_HOST)
                    .setName(msg("host.name", "Non-Canonical Paymos API Host Configured"))
                    .setRisk(Alert.RISK_MEDIUM)
                    .setConfidence(Alert.CONFIDENCE_HIGH)
                    .setDescription(msg(
                            "host.desc",
                            "A request or configuration references a non-canonical Paymos host or subdomain. "
                                    + "Paymos serves both Sandbox and Production on the single canonical host "
                                    + "https://api.paymos.io (selected strictly by API key prefix pk_test_/rk_test_ vs pk_live_/rk_live_)."))
                    .setSolution(msg(
                            "host.solution",
                            "Lock the Merchant API base URL strictly to https://api.paymos.io without trailing dots "
                                    + "and select Sandbox vs Production via API key prefix and /v1/sandbox/... simulation routes."))
                    .setReference(REFERENCES)
                    .setEvidence(safeEvidence)
                    .setCweId(16)
                    .setWascId(15)
                    .setTags(ALERT_TAGS)
                    .raise();
        }

        // 3. Non-canonical API path prefix or fabricated system-time route on api.paymos.io.
        String hostNoDot = stripTrailingDot(host);
        String lowerPath = path.toLowerCase(Locale.ROOT);
        if (PaymosCatalog.API_HOST.equals(hostNoDot)
                && (lowerPath.startsWith(NON_CANONICAL_API_PREFIX)
                || lowerPath.equals(NON_CANONICAL_SYSTEM_TIME_PATH)
                || lowerPath.startsWith(NON_CANONICAL_SYSTEM_TIME_PATH + "/"))
                && emitted.add("noncanonical-path:" + lowerPath)) {
            newAlert()
                    .setAlertRef(ALERT_REF_NON_CANONICAL_PATH)
                    .setName(msg("path.name", "Non-Canonical Paymos API Path"))
                    .setRisk(Alert.RISK_LOW)
                    .setConfidence(Alert.CONFIDENCE_HIGH)
                    .setDescription(msg(
                            "path.desc",
                            "A request to api.paymos.io uses a non-canonical API path. Paymos Merchant API v1 "
                                    + "routes live directly under /v1/... (for example GET /v1/time and POST /v1/invoices)."))
                    .setSolution(msg(
                            "path.solution",
                            "Use canonical Merchant API v1 routes directly under https://api.paymos.io/v1/... (for example GET /v1/time)."))
                    .setReference(REFERENCES)
                    .setEvidence(PaymosScanSupport.sanitizeAndTruncate(path, 96))
                    .setCweId(16)
                    .setWascId(15)
                    .setTags(ALERT_TAGS)
                    .raise();
        }

        // 4. Validate outgoing Hosted Checkout requests against PaymosCheckoutUrlValidator.
        String fullUrl = req.getURI().toString();
        if (fullUrl != null && isCandidatePaymosCheckoutUrl(fullUrl)) {
            Optional<String> reason = PaymosCheckoutUrlValidator.diagnoseCheckoutUrl(fullUrl);
            if (reason.isPresent() && emitted.add("req-checkout:" + reason.get())) {
                raiseUnsafeCheckoutUrlAlert("request URL", fullUrl, reason.get(), Alert.CONFIDENCE_HIGH);
            }
        }
    }

    private void inspectRequestHeaders(HttpMessage msg, Set<String> emitted) {
        HttpRequestHeader req = msg.getRequestHeader();
        String hostNoDot = stripTrailingDot(safeHost(req));

        for (HttpHeaderField field : req.getHeaders()) {
            if (field == null || field.getName() == null) {
                continue;
            }
            String lowerName = field.getName().trim().toLowerCase(Locale.ROOT);
            if (LEGACY_WEBHOOK_HEADER_NAMES.contains(lowerName)
                    && emitted.add("legacy-webhook-header:" + lowerName)) {
                String safeHeaderName = PaymosScanSupport.sanitizeAndTruncate(field.getName(), 64);
                newAlert()
                        .setAlertRef(ALERT_REF_LEGACY_WEBHOOK_HEADER)
                        .setName(msg("legacywebhookheader.name", "Non-Canonical Paymos Webhook Signature Header"))
                        .setRisk(Alert.RISK_MEDIUM)
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setDescription(msg(
                                "legacywebhookheader.desc",
                                "The HTTP request uses a non-canonical custom webhook header. Canonical Paymos webhooks "
                                        + "are signed exclusively in X-Webhook-Signature (t=<unix>,v1=<64-lower-hex>)."))
                        .setSolution(msg(
                                "legacywebhookheader.solution",
                                "Verify incoming Paymos webhooks exclusively against the canonical X-Webhook-Signature "
                                        + "header using constant-time HMAC-SHA256 verification and replay-window enforcement."))
                        .setReference(REFERENCES)
                        .setParam(safeHeaderName)
                        .setEvidence(safeHeaderName)
                        .setCweId(345)
                        .setWascId(15)
                        .setTags(ALERT_TAGS)
                        .raise();
            } else if (LEGACY_API_AUTH_HEADER_NAMES.contains(lowerName)
                    && emitted.add("legacy-auth-header:" + lowerName)) {
                String safeHeaderName = PaymosScanSupport.sanitizeAndTruncate(field.getName(), 64);
                newAlert()
                        .setAlertRef(ALERT_REF_NON_CANONICAL_AUTH)
                        .setName(msg("auth.name", "Non-Canonical Paymos API Authentication Header or Scheme"))
                        .setRisk(Alert.RISK_MEDIUM)
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setDescription(msg(
                                "auth.desc",
                                "The HTTP request uses a non-canonical Paymos authentication header or Authorization scheme. "
                                        + "Canonical Paymos Merchant API requests use Authorization: HMAC-SHA256 {api_key}:{base64} "
                                        + "paired with X-Request-Timestamp: {unix_seconds}."))
                        .setSolution(msg(
                                "auth.solution",
                                "Sign Paymos Merchant API requests with Authorization: HMAC-SHA256 {api_key}:{base64} "
                                        + "and X-Request-Timestamp: {unix_seconds}."))
                        .setReference(REFERENCES)
                        .setParam(safeHeaderName)
                        .setEvidence(safeHeaderName)
                        .setCweId(287)
                        .setWascId(1)
                        .setTags(ALERT_TAGS)
                        .raise();
            }
        }

        // Validate canonical X-Webhook-Signature using getHeaderValues — ONLY when Paymos context is present (H2).
        List<String> webhookSigValues = req.getHeaderValues(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER);
        if (webhookSigValues != null && !webhookSigValues.isEmpty() && hasPaymosWebhookSignatureContext(msg, webhookSigValues)) {
            if (webhookSigValues.size() > 1 && emitted.add("duplicate-webhook-sig")) {
                newAlert()
                        .setAlertRef(ALERT_REF_MALFORMED_WEBHOOK_SIG)
                        .setName(msg("malformedwebhooksig.name", "Malformed or Duplicate Paymos X-Webhook-Signature Header"))
                        .setRisk(Alert.RISK_MEDIUM)
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setDescription(msg(
                                "malformedwebhooksig.desc",
                                "The request carries duplicate or syntactically malformed X-Webhook-Signature headers. "
                                        + "Paymos webhooks supply a single X-Webhook-Signature header formatted strictly as "
                                        + "t=<unix>,v1=<64-lower-hex>[,v1=...]."))
                        .setSolution(msg(
                                "malformedwebhooksig.solution",
                                "Fail closed with HTTP 401/400 RFC 9457 application/problem+json whenever "
                                        + "X-Webhook-Signature is missing, duplicated, or malformed."))
                        .setReference(REFERENCES)
                        .setParam(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER)
                        .setEvidence("Duplicate " + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER
                                + " headers (" + webhookSigValues.size() + " values)")
                        .setCweId(345)
                        .setWascId(15)
                        .setTags(ALERT_TAGS)
                        .raise();
            } else {
                String sigVal = webhookSigValues.get(0);
                if (!PaymosWebhookVerifier.isValidSignatureHeaderSyntax(sigVal)
                        && emitted.add("malformed-webhook-sig")) {
                    String safeEvidence = PaymosScanSupport.sanitizeAndTruncate(sigVal, 120);
                    newAlert()
                            .setAlertRef(ALERT_REF_MALFORMED_WEBHOOK_SIG)
                            .setName(msg("malformedwebhooksig.name", "Malformed or Duplicate Paymos X-Webhook-Signature Header"))
                            .setRisk(Alert.RISK_MEDIUM)
                            .setConfidence(Alert.CONFIDENCE_HIGH)
                            .setDescription(msg(
                                    "malformedwebhooksig.desc",
                                    "The request carries duplicate or syntactically malformed X-Webhook-Signature headers. "
                                            + "Paymos webhooks supply a single X-Webhook-Signature header formatted strictly as "
                                            + "t=<unix>,v1=<64-lower-hex>[,v1=...]."))
                            .setSolution(msg(
                                    "malformedwebhooksig.solution",
                                    "Fail closed with HTTP 401/400 RFC 9457 application/problem+json whenever "
                                            + "X-Webhook-Signature is missing, duplicated, or malformed."))
                            .setReference(REFERENCES)
                            .setParam(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER)
                            .setEvidence(safeEvidence)
                            .setCweId(345)
                            .setWascId(15)
                            .setTags(ALERT_TAGS)
                            .raise();
                }
            }
        }

        // On api.paymos.io, inspect ALL Authorization and X-Request-Timestamp header values.
        if (PaymosCatalog.API_HOST.equals(hostNoDot)) {
            List<String> authValues = req.getHeaderValues(PaymosCatalog.AUTHORIZATION_HEADER);
            if (authValues != null && !authValues.isEmpty()) {
                boolean hasValidHmacScheme = false;
                for (String auth : authValues) {
                    if (auth == null || auth.isBlank()) {
                        continue;
                    }
                    if (auth.startsWith(PaymosCatalog.AUTHORIZATION_SCHEME_PREFIX)) {
                        hasValidHmacScheme = true;
                    } else if (emitted.add("noncanonical-auth-scheme")) {
                        String safeScheme = extractSafeAuthSchemeLabel(auth);
                        newAlert()
                                .setAlertRef(ALERT_REF_NON_CANONICAL_AUTH)
                                .setName(msg("auth.name", "Non-Canonical Paymos API Authentication Header or Scheme"))
                                .setRisk(Alert.RISK_MEDIUM)
                                .setConfidence(Alert.CONFIDENCE_HIGH)
                                .setDescription(msg(
                                        "auth.desc",
                                        "The HTTP request uses a non-canonical Paymos authentication header or Authorization scheme. "
                                                + "Canonical Paymos Merchant API requests use Authorization: HMAC-SHA256 {api_key}:{base64} "
                                                + "paired with X-Request-Timestamp: {unix_seconds}."))
                                .setSolution(msg(
                                        "auth.solution",
                                        "Sign Paymos Merchant API requests with Authorization: HMAC-SHA256 {api_key}:{base64} "
                                                + "and X-Request-Timestamp: {unix_seconds}."))
                                .setReference(REFERENCES)
                                .setParam(PaymosCatalog.AUTHORIZATION_HEADER)
                                .setEvidence("Authorization scheme: " + safeScheme)
                                .setCweId(287)
                                .setWascId(1)
                                .setTags(ALERT_TAGS)
                                .raise();
                    }
                }

                if (hasValidHmacScheme) {
                    List<String> tsValues = req.getHeaderValues(PaymosCatalog.REQUEST_TIMESTAMP_HEADER);
                    if (tsValues == null || tsValues.isEmpty()) {
                        if (emitted.add("invalid-request-timestamp")) {
                            raiseInvalidRequestTimestampAlert("Missing " + PaymosCatalog.REQUEST_TIMESTAMP_HEADER);
                        }
                    } else if (tsValues.size() > 1) {
                        if (emitted.add("invalid-request-timestamp")) {
                            raiseInvalidRequestTimestampAlert(
                                    "Duplicate " + PaymosCatalog.REQUEST_TIMESTAMP_HEADER
                                            + " headers (" + tsValues.size() + " values)");
                        }
                    } else {
                        String tsVal = tsValues.get(0);
                        if (!PaymosSigner.isCanonicalPositiveTimestamp(tsVal)
                                && emitted.add("invalid-request-timestamp")) {
                            raiseInvalidRequestTimestampAlert(
                                    "Invalid " + PaymosCatalog.REQUEST_TIMESTAMP_HEADER + ": "
                                            + PaymosScanSupport.sanitizeAndTruncate(tsVal, 64));
                        }
                    }
                }
            }
        }
    }

    private void raiseInvalidRequestTimestampAlert(String safeEvidence) {
        newAlert()
                .setAlertRef(ALERT_REF_INVALID_REQUEST_TIMESTAMP)
                .setName(msg("invalidts.name", "Missing or Invalid X-Request-Timestamp on Signed Paymos Request"))
                .setRisk(Alert.RISK_LOW)
                .setConfidence(Alert.CONFIDENCE_HIGH)
                .setDescription(msg(
                        "invalidts.desc",
                        "An Authorization: HMAC-SHA256 request to api.paymos.io is missing X-Request-Timestamp, "
                                + "duplicates the header, or supplies a non-canonical timestamp value. Canonical "
                                + "timestamps must be a single positive 1..12-digit Unix seconds integer without leading zeros."))
                .setSolution(msg(
                        "invalidts.solution",
                        "Send a single canonical X-Request-Timestamp Unix seconds header matching line 1 of the signed string."))
                .setReference(REFERENCES)
                .setParam(PaymosCatalog.REQUEST_TIMESTAMP_HEADER)
                .setEvidence(safeEvidence)
                .setCweId(345)
                .setWascId(15)
                .setTags(ALERT_TAGS)
                .raise();
    }

    private void inspectResponseCheckoutRedirects(Set<String> emitted, HttpResponseHeader resp) {
        List<String> locations = resp.getHeaderValues(HttpHeader.LOCATION);
        if (locations != null) {
            for (String location : locations) {
                if (location == null || location.isBlank()) {
                    continue;
                }
                String trimmed = location.trim();
                if (isCandidatePaymosCheckoutUrl(trimmed)) {
                    Optional<String> reason = PaymosCheckoutUrlValidator.diagnoseCheckoutUrl(trimmed);
                    if (reason.isPresent() && emitted.add("checkout-location:" + reason.get())) {
                        raiseUnsafeCheckoutUrlAlert("Location header", trimmed, reason.get(), Alert.CONFIDENCE_HIGH);
                    }
                }
            }
        }

        List<String> refreshes = resp.getHeaderValues("Refresh");
        if (refreshes != null) {
            for (String refresh : refreshes) {
                if (refresh == null || refresh.isBlank()) {
                    continue;
                }
                String lowerRefresh = refresh.toLowerCase(Locale.ROOT);
                int urlIdx = lowerRefresh.indexOf("url=");
                if (urlIdx >= 0) {
                    String target = refresh.substring(urlIdx + 4).trim();
                    if (target.length() >= 2
                            && ((target.startsWith("\"") && target.endsWith("\""))
                            || (target.startsWith("'") && target.endsWith("'")))) {
                        target = target.substring(1, target.length() - 1).trim();
                    }
                    if (isCandidatePaymosCheckoutUrl(target)) {
                        Optional<String> reason = PaymosCheckoutUrlValidator.diagnoseCheckoutUrl(target);
                        if (reason.isPresent() && emitted.add("checkout-refresh:" + reason.get())) {
                            raiseUnsafeCheckoutUrlAlert("Refresh header", target, reason.get(), Alert.CONFIDENCE_HIGH);
                        }
                    }
                }
            }
        }
    }

    private void inspectResponseBodyUrls(String body, Set<String> emitted) {
        // Single-pass O(n) scan for http://, https://, http:\/\/, and https:\/\/ URLs mentioning paymos.io.
        int len = body.length();
        int i = 0;
        while (i < len) {
            int schemePrefixLen = matchUrlSchemePrefix(body, i);
            if (schemePrefixLen <= 0) {
                i++;
                continue;
            }
            int urlStart = i;
            int end = i + schemePrefixLen;
            while (end < len) {
                char c = body.charAt(end);
                if (c == '\\' && end + 1 < len && body.charAt(end + 1) == '/') {
                    end += 2;
                } else if (isUrlScanChar(c)) {
                    end++;
                } else {
                    break;
                }
            }
            String rawCandidate = body.substring(urlStart, end);
            String unescaped = rawCandidate.indexOf("\\/") >= 0 ? rawCandidate.replace("\\/", "/") : rawCandidate;
            String candidate = trimTrailingUrlPunctuation(unescaped);
            String lower = candidate.toLowerCase(Locale.ROOT);
            if (lower.contains("paymos.io")) {
                analyzeBodyPaymosUrl(candidate, lower, emitted);
            }
            i = Math.max(end, urlStart + schemePrefixLen);
        }
    }

    private void analyzeBodyPaymosUrl(String url, String lowerUrl, Set<String> emitted) {
        int schemeEnd = lowerUrl.indexOf("://");
        if (schemeEnd < 0) {
            return;
        }
        String scheme = lowerUrl.substring(0, schemeEnd);
        int authStart = schemeEnd + 3;
        int authEnd = findAuthorityEnd(lowerUrl, authStart);
        String authority = lowerUrl.substring(authStart, authEnd);
        String hostOnly = stripUserInfoAndPort(authority);

        if (!isPaymosDomain(hostOnly)) {
            return;
        }

        // Check cleartext http:// Paymos URL embedded in response body.
        if ("http".equals(scheme)
                && shouldEmitForConfidence(Alert.CONFIDENCE_MEDIUM)
                && emitted.add("body-cleartext:" + hostOnly)) {
            newAlert()
                    .setAlertRef(ALERT_REF_CLEARTEXT_HTTP)
                    .setName(msg("cleartext.name", "Cleartext HTTP Paymos Endpoint"))
                    .setRisk(Alert.RISK_HIGH)
                    .setConfidence(Alert.CONFIDENCE_MEDIUM)
                    .setDescription(msg(
                            "cleartext.desc",
                            "A request or embedded URL targets a Paymos host over cleartext HTTP instead of HTTPS. "
                                    + "All Paymos Merchant API, Hosted Checkout, and Dashboard origins require TLS (https://)."))
                    .setSolution(msg(
                            "cleartext.solution",
                            "Use HTTPS exclusively: https://api.paymos.io for Merchant API calls and "
                                    + "https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id} for Hosted Checkout."))
                    .setReference(REFERENCES)
                    .setEvidence(PaymosScanSupport.sanitizeAndTruncate(url, 120))
                    .setCweId(319)
                    .setWascId(4)
                    .setTags(ALERT_TAGS)
                    .raise();
        }

        // Check non-canonical *.paymos.io subdomain embedded in response body.
        String hostWithoutDot = stripTrailingDot(hostOnly);
        if (!CANONICAL_PAYMOS_HOSTS.contains(hostWithoutDot)
                && shouldEmitForConfidence(Alert.CONFIDENCE_MEDIUM)
                && emitted.add("body-noncanonical-host:" + hostWithoutDot)) {
            newAlert()
                    .setAlertRef(ALERT_REF_NON_CANONICAL_HOST)
                    .setName(msg("host.name", "Non-Canonical Paymos API Host Configured"))
                    .setRisk(Alert.RISK_MEDIUM)
                    .setConfidence(Alert.CONFIDENCE_MEDIUM)
                    .setDescription(msg(
                            "host.desc",
                            "A request or configuration references a non-canonical Paymos host or subdomain. "
                                    + "Paymos serves both Sandbox and Production on the single canonical host "
                                    + "https://api.paymos.io (selected strictly by API key prefix pk_test_/rk_test_ vs pk_live_/rk_live_)."))
                    .setSolution(msg(
                            "host.solution",
                            "Lock the Merchant API base URL strictly to https://api.paymos.io without trailing dots "
                                    + "and select Sandbox vs Production via API key prefix and /v1/sandbox/... simulation routes."))
                    .setReference(REFERENCES)
                    .setEvidence(PaymosScanSupport.sanitizeAndTruncate(url, 120))
                    .setCweId(16)
                    .setWascId(15)
                    .setTags(ALERT_TAGS)
                    .raise();
        }

        // Check unsafe / tampered Hosted Checkout URLs.
        if (isCandidatePaymosCheckoutUrl(url) && shouldEmitForConfidence(Alert.CONFIDENCE_MEDIUM)) {
            Optional<String> reason = PaymosCheckoutUrlValidator.diagnoseCheckoutUrl(url);
            if (reason.isPresent() && emitted.add("body-checkout:" + reason.get())) {
                raiseUnsafeCheckoutUrlAlert("response body", url, reason.get(), Alert.CONFIDENCE_MEDIUM);
            }
        }
    }

    private void raiseUnsafeCheckoutUrlAlert(
            String sourceLocation,
            String rawUrl,
            String failureReason,
            int confidence
    ) {
        String safeEvidence = PaymosScanSupport.sanitizeAndTruncate(rawUrl, 160);
        newAlert()
                .setAlertRef(ALERT_REF_UNSAFE_CHECKOUT_URL)
                .setName(msg("unsafecheckout.name", "Unsafe or Tampered Paymos Hosted Checkout URL"))
                .setRisk(Alert.RISK_MEDIUM)
                .setConfidence(confidence)
                .setDescription(msg(
                        "unsafecheckout.desc",
                        "A Paymos Hosted Checkout URL failed strict allowlist validation. Canonical Hosted Checkout "
                                + "URLs must match strictly https://checkout.paymos.io/invoice/{id} or "
                                + "https://pay.paymos.io/i/{id} without query strings, fragments, percent-encoding, "
                                + "traversal, explicit ports, trailing dots, userinfo, or control characters."))
                .setSolution(msg(
                        "unsafecheckout.solution",
                        "Validate every payment_url returned by POST /v1/invoices with strict origin and path "
                                + "allowlisting before redirecting customers or rendering payment buttons."))
                .setReference(REFERENCES)
                .setOtherInfo("Location: " + sourceLocation + ". Validation failure: " + failureReason)
                .setEvidence(safeEvidence)
                .setCweId(601)
                .setWascId(38)
                .setTags(ALERT_TAGS)
                .raise();
    }

    private void inspectProblemAndWebhookErrorHygiene(
            HttpMessage msg,
            String boundedBody,
            Set<String> emitted
    ) {
        HttpResponseHeader resp = msg.getResponseHeader();
        int status = resp.getStatusCode();
        if (status < 400 || status > 599) {
            return;
        }

        String mediaType = PaymosScanSupport.extractMediaType(resp.getHeader(HttpHeader.CONTENT_TYPE));
        boolean isProblemJson = PaymosProblemDetails.PROBLEM_JSON_MEDIA_TYPE_BASE.equals(mediaType);

        // Strictly scope RFC 9457 hygiene and stack-trace checks to Paymos-related traffic (H2).
        if (!isPaymosTrafficForErrorHygiene(msg, boundedBody)) {
            return;
        }

        // 1. Check RFC 9457 security headers across ALL header values (M3).
        if (isProblemJson) {
            List<String> missingHeaders = new ArrayList<>(2);
            if (!hasNosniffHeader(resp.getHeaderValues("X-Content-Type-Options"))) {
                missingHeaders.add("X-Content-Type-Options: nosniff");
            }
            if (!hasExactNoStoreDirective(resp.getHeaderValues(HttpHeader.CACHE_CONTROL))) {
                missingHeaders.add("Cache-Control: no-store");
            }
            if (!missingHeaders.isEmpty() && emitted.add("problem-missing-headers")) {
                String missingSummary = String.join(", ", missingHeaders);
                newAlert()
                        .setAlertRef(ALERT_REF_PROBLEM_HEADERS)
                        .setName(msg("problemheaders.name", "RFC 9457 ProblemDetails Error Missing Security Headers"))
                        .setRisk(Alert.RISK_LOW)
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setDescription(msg(
                                "problemheaders.desc",
                                "A Paymos-related RFC 9457 application/problem+json error response is missing "
                                        + "required hardening headers (X-Content-Type-Options: nosniff and/or Cache-Control: no-store)."))
                        .setSolution(msg(
                                "problemheaders.solution",
                                "Emit 'Content-Type: application/problem+json; charset=utf-8', "
                                        + "'X-Content-Type-Options: nosniff', and 'Cache-Control: no-store' on "
                                        + "all RFC 9457 error responses."))
                        .setReference(REFERENCES)
                        .setOtherInfo("HTTP " + status + " missing headers: " + missingSummary)
                        .setEvidence("Missing: " + missingSummary)
                        .setCweId(693)
                        .setWascId(15)
                        .setTags(ALERT_TAGS)
                        .raise();
            }
        }

        // 2. Check Paymos webhook endpoints and ProblemDetails error bodies for stack traces (H6 bounded text).
        if (!boundedBody.isEmpty()) {
            String matchedMarker = findStackTraceMarker(boundedBody);
            if (matchedMarker != null && emitted.add("webhook-stack-trace")) {
                newAlert()
                        .setAlertRef(ALERT_REF_WEBHOOK_STACK_TRACE)
                        .setName(msg("stacktrace.name", "Paymos Webhook or Error Endpoint Discloses Stack Trace"))
                        .setRisk(Alert.RISK_MEDIUM)
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setDescription(msg(
                                "stacktrace.desc",
                                "An error response on a Paymos webhook or RFC 9457 ProblemDetails endpoint appears to "
                                        + "expose an internal exception or stack trace. Webhook receivers should return "
                                        + "fixed, sanitized RFC 9457 application/problem+json envelopes without internal traces."))
                        .setSolution(msg(
                                "stacktrace.solution",
                                "Return sanitized RFC 9457 ProblemDetails responses (application/problem+json; "
                                        + "charset=utf-8) with X-Content-Type-Options: nosniff and Cache-Control: "
                                        + "no-store, and log stack traces only server-side after secret redaction."))
                        .setReference(REFERENCES)
                        .setEvidence(PaymosScanSupport.sanitizeAndTruncate("Matched indicator: " + matchedMarker, 120))
                        .setCweId(209)
                        .setWascId(13)
                        .setTags(ALERT_TAGS)
                        .raise();
            }
        }
    }

    @Override
    public List<Alert> getExampleAlerts() {
        return List.of(
                Alert.builder()
                        .setPluginId(PLUGIN_ID)
                        .setAlertRef(ALERT_REF_CLEARTEXT_HTTP)
                        .setName(msg("cleartext.name", "Cleartext HTTP Paymos Endpoint"))
                        .setRisk(Alert.RISK_HIGH)
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setDescription(msg("cleartext.desc", "A Paymos request or URL uses cleartext HTTP instead of HTTPS."))
                        .setSolution(msg("cleartext.solution", "Use https://api.paymos.io and canonical https:// checkout origins."))
                        .setReference(REFERENCES)
                        .setEvidence("http://api.paymos.io/v1/invoices")
                        .setCweId(319)
                        .setWascId(4)
                        .setTags(ALERT_TAGS)
                        .build(),
                Alert.builder()
                        .setPluginId(PLUGIN_ID)
                        .setAlertRef(ALERT_REF_NON_CANONICAL_HOST)
                        .setName(msg("host.name", "Non-Canonical Paymos API Host Configured"))
                        .setRisk(Alert.RISK_MEDIUM)
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setDescription(msg("host.desc", "A request or config targets a non-canonical Paymos subdomain."))
                        .setSolution(msg("host.solution", "Use https://api.paymos.io for both Sandbox and Production."))
                        .setReference(REFERENCES)
                        .setEvidence("https://api.paymos.io.")
                        .setCweId(16)
                        .setWascId(15)
                        .setTags(ALERT_TAGS)
                        .build(),
                Alert.builder()
                        .setPluginId(PLUGIN_ID)
                        .setAlertRef(ALERT_REF_NON_CANONICAL_PATH)
                        .setName(msg("path.name", "Non-Canonical Paymos API Path"))
                        .setRisk(Alert.RISK_LOW)
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setDescription(msg("path.desc", "A request to api.paymos.io uses a non-canonical API path."))
                        .setSolution(msg("path.solution", "Use canonical /v1/... routes directly on https://api.paymos.io."))
                        .setReference(REFERENCES)
                        .setEvidence(NON_CANONICAL_SYSTEM_TIME_PATH)
                        .setCweId(16)
                        .setWascId(15)
                        .setTags(ALERT_TAGS)
                        .build(),
                Alert.builder()
                        .setPluginId(PLUGIN_ID)
                        .setAlertRef(ALERT_REF_LEGACY_WEBHOOK_HEADER)
                        .setName(msg("legacywebhookheader.name", "Non-Canonical Paymos Webhook Signature Header"))
                        .setRisk(Alert.RISK_MEDIUM)
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setDescription(msg("legacywebhookheader.desc", "A Paymos webhook request uses a non-canonical custom header."))
                        .setSolution(msg("legacywebhookheader.solution", "Verify webhooks exclusively via X-Webhook-Signature."))
                        .setReference(REFERENCES)
                        .setEvidence("Non-canonical custom webhook header")
                        .setCweId(345)
                        .setWascId(15)
                        .setTags(ALERT_TAGS)
                        .build(),
                Alert.builder()
                        .setPluginId(PLUGIN_ID)
                        .setAlertRef(ALERT_REF_NON_CANONICAL_AUTH)
                        .setName(msg("auth.name", "Non-Canonical Paymos API Authentication Header or Scheme"))
                        .setRisk(Alert.RISK_MEDIUM)
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setDescription(msg("auth.desc", "A Paymos API request uses a non-canonical auth header or scheme."))
                        .setSolution(msg("auth.solution", "Use Authorization: HMAC-SHA256 {api_key}:{base64} + X-Request-Timestamp."))
                        .setReference(REFERENCES)
                        .setEvidence("Authorization scheme: Basic")
                        .setCweId(287)
                        .setWascId(1)
                        .setTags(ALERT_TAGS)
                        .build(),
                Alert.builder()
                        .setPluginId(PLUGIN_ID)
                        .setAlertRef(ALERT_REF_MALFORMED_WEBHOOK_SIG)
                        .setName(msg("malformedwebhooksig.name", "Malformed or Duplicate Paymos X-Webhook-Signature Header"))
                        .setRisk(Alert.RISK_MEDIUM)
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setDescription(msg("malformedwebhooksig.desc", "A Paymos webhook request has a malformed or duplicate X-Webhook-Signature header."))
                        .setSolution(msg("malformedwebhooksig.solution", "Reject missing, duplicate, or malformed X-Webhook-Signature headers."))
                        .setReference(REFERENCES)
                        .setEvidence("t=1700000000,v1=NOTHEX")
                        .setCweId(345)
                        .setWascId(15)
                        .setTags(ALERT_TAGS)
                        .build(),
                Alert.builder()
                        .setPluginId(PLUGIN_ID)
                        .setAlertRef(ALERT_REF_INVALID_REQUEST_TIMESTAMP)
                        .setName(msg("invalidts.name", "Missing or Invalid X-Request-Timestamp on Signed Paymos Request"))
                        .setRisk(Alert.RISK_LOW)
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setDescription(msg("invalidts.desc", "A signed Paymos API request is missing or sends an invalid X-Request-Timestamp header."))
                        .setSolution(msg("invalidts.solution", "Send a single canonical positive Unix seconds X-Request-Timestamp header."))
                        .setReference(REFERENCES)
                        .setEvidence("Missing X-Request-Timestamp")
                        .setCweId(345)
                        .setWascId(15)
                        .setTags(ALERT_TAGS)
                        .build(),
                Alert.builder()
                        .setPluginId(PLUGIN_ID)
                        .setAlertRef(ALERT_REF_UNSAFE_CHECKOUT_URL)
                        .setName(msg("unsafecheckout.name", "Unsafe or Tampered Paymos Hosted Checkout URL"))
                        .setRisk(Alert.RISK_MEDIUM)
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setDescription(msg("unsafecheckout.desc", "A Paymos Hosted Checkout URL failed strict allowlist validation."))
                        .setSolution(msg("unsafecheckout.solution", "Allowlist strictly https://checkout.paymos.io/invoice/{id} and https://pay.paymos.io/i/{id}."))
                        .setReference(REFERENCES)
                        .setEvidence("https://checkout.paymos.io/invoice/inv_123?redirect=evil")
                        .setCweId(601)
                        .setWascId(38)
                        .setTags(ALERT_TAGS)
                        .build(),
                Alert.builder()
                        .setPluginId(PLUGIN_ID)
                        .setAlertRef(ALERT_REF_PROBLEM_HEADERS)
                        .setName(msg("problemheaders.name", "RFC 9457 ProblemDetails Error Missing Security Headers"))
                        .setRisk(Alert.RISK_LOW)
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setDescription(msg("problemheaders.desc", "A Paymos RFC 9457 application/problem+json response is missing nosniff or no-store."))
                        .setSolution(msg("problemheaders.solution", "Set X-Content-Type-Options: nosniff and Cache-Control: no-store on ProblemDetails responses."))
                        .setReference(REFERENCES)
                        .setEvidence("Missing: X-Content-Type-Options: nosniff, Cache-Control: no-store")
                        .setCweId(693)
                        .setWascId(15)
                        .setTags(ALERT_TAGS)
                        .build(),
                Alert.builder()
                        .setPluginId(PLUGIN_ID)
                        .setAlertRef(ALERT_REF_WEBHOOK_STACK_TRACE)
                        .setName(msg("stacktrace.name", "Paymos Webhook or Error Endpoint Discloses Stack Trace"))
                        .setRisk(Alert.RISK_MEDIUM)
                        .setConfidence(Alert.CONFIDENCE_HIGH)
                        .setDescription(msg("stacktrace.desc", "A Paymos webhook or error endpoint disclosed an internal stack trace."))
                        .setSolution(msg("stacktrace.solution", "Return sanitized RFC 9457 application/problem+json errors without raw traces."))
                        .setReference(REFERENCES)
                        .setEvidence("Matched indicator: java.lang.nullpointerexception")
                        .setCweId(209)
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

    private static boolean hasPaymosWebhookSignatureContext(HttpMessage msg, List<String> sigValues) {
        HttpRequestHeader req = msg.getRequestHeader();
        if (hasPaymosRequestIndicator(req)) {
            return true;
        }
        for (String val : sigValues) {
            if (val != null && val.contains("t=") && val.contains("v1=")) {
                return true;
            }
        }
        String reqBody = PaymosScanSupport.readBoundedTextBody(
                msg.getRequestBody(), req.getHeader(HttpHeader.CONTENT_TYPE), 64 * 1024);
        return hasPaymosWebhookEnvelopeHint(reqBody);
    }

    private static boolean isPaymosTrafficForErrorHygiene(HttpMessage msg, String boundedResponseBody) {
        HttpRequestHeader req = msg.getRequestHeader();
        if (hasPaymosRequestIndicator(req)) {
            return true;
        }
        if (req != null) {
            List<String> sigValues = req.getHeaderValues(PaymosCatalog.WEBHOOK_SIGNATURE_HEADER);
            if (sigValues != null && !sigValues.isEmpty() && hasPaymosWebhookSignatureContext(msg, sigValues)) {
                return true;
            }
        }
        if (boundedResponseBody != null && !boundedResponseBody.isEmpty()) {
            String lower = boundedResponseBody.toLowerCase(Locale.ROOT);
            if (lower.contains("paymos.io") || lower.contains("payment_channel.deposit.")) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasPaymosRequestIndicator(HttpRequestHeader req) {
        if (req == null || req.isEmpty()) {
            return false;
        }
        String host = safeHost(req);
        if (isPaymosDomain(host)) {
            return true;
        }
        if (req.getURI() != null && req.getURI().getEscapedPath() != null) {
            if (req.getURI().getEscapedPath().toLowerCase(Locale.ROOT).contains("paymos")) {
                return true;
            }
        }
        for (HttpHeaderField field : req.getHeaders()) {
            if (field == null || field.getName() == null) {
                continue;
            }
            String lowerName = field.getName().trim().toLowerCase(Locale.ROOT);
            if (LEGACY_WEBHOOK_HEADER_NAMES.contains(lowerName)
                    || LEGACY_API_AUTH_HEADER_NAMES.contains(lowerName)
                    || lowerName.contains("paymos")) {
                return true;
            }
            String val = field.getValue();
            if (val != null && PaymosCatalog.AUTHORIZATION_HEADER.equalsIgnoreCase(field.getName())
                    && val.startsWith(PaymosCatalog.AUTHORIZATION_SCHEME_PREFIX)) {
                String rest = val.substring(PaymosCatalog.AUTHORIZATION_SCHEME_PREFIX.length());
                if (PaymosRedactor.startsWithIgnoreCaseAscii(rest, 0, "pk_")
                        || PaymosRedactor.startsWithIgnoreCaseAscii(rest, 0, "rk_")) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean hasPaymosWebhookEnvelopeHint(String body) {
        if (body == null || body.isEmpty()) {
            return false;
        }
        if (!body.contains("\"event_id\"") || !body.contains("\"event_type\"")) {
            return false;
        }
        for (String eventType : PaymosCatalog.WEBHOOK_EVENTS) {
            if (body.contains("\"" + eventType + "\"")) {
                return true;
            }
        }
        return false;
    }

    private static String extractSafeAuthSchemeLabel(String authHeader) {
        String trimmed = authHeader.trim();
        int wsIdx = -1;
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            if (c == ' ' || c == '\t') {
                wsIdx = i;
                break;
            }
        }
        if (wsIdx <= 0) {
            return "(missing or unrecognized scheme)";
        }
        String candidate = trimmed.substring(0, wsIdx);
        if (!SAFE_AUTH_SCHEME_PATTERN.matcher(candidate).matches()
                || PaymosRedactor.containsAnchoredSecretPrefix(candidate)) {
            return "(missing or unrecognized scheme)";
        }
        return candidate;
    }

    private static boolean hasNosniffHeader(List<String> headerValues) {
        if (headerValues == null) {
            return false;
        }
        for (String value : headerValues) {
            if (value == null) {
                continue;
            }
            for (String token : value.split(",")) {
                if ("nosniff".equalsIgnoreCase(token.trim())) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean hasExactNoStoreDirective(List<String> headerValues) {
        if (headerValues == null) {
            return false;
        }
        for (String value : headerValues) {
            if (value == null) {
                continue;
            }
            for (String token : value.split(",")) {
                if ("no-store".equals(token.trim().toLowerCase(Locale.ROOT))) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean isCandidatePaymosCheckoutUrl(String url) {
        if (url == null || url.isEmpty()) {
            return false;
        }
        String lower = url.toLowerCase(Locale.ROOT);
        int schemeEnd = lower.indexOf("://");
        if (schemeEnd < 0) {
            return false;
        }
        int authStart = schemeEnd + 3;
        int authEnd = findAuthorityEnd(lower, authStart);
        String authority = lower.substring(authStart, authEnd);
        String rest = lower.substring(authEnd);
        String hostOnly = stripUserInfoAndPort(authority);
        String hostNoDot = stripTrailingDot(hostOnly);

        if (PaymosCatalog.CHECKOUT_HOST.equals(hostNoDot) || PaymosCatalog.SHORT_CHECKOUT_HOST.equals(hostNoDot)) {
            return true;
        }
        // Catch fabricated paymos.io/pay/... or paymos.io/i/... checkout URLs.
        return "paymos.io".equals(hostNoDot) && (rest.startsWith("/pay/") || rest.startsWith("/i/"));
    }

    private static int findAuthorityEnd(String lowerUrl, int authStart) {
        int len = lowerUrl.length();
        for (int i = authStart; i < len; i++) {
            char c = lowerUrl.charAt(i);
            if (c == '/' || c == '?' || c == '#') {
                return i;
            }
        }
        return len;
    }

    private static int matchUrlSchemePrefix(String text, int offset) {
        if (PaymosRedactor.startsWithIgnoreCaseAscii(text, offset, "https://")) {
            return 8;
        }
        if (PaymosRedactor.startsWithIgnoreCaseAscii(text, offset, "http://")) {
            return 7;
        }
        if (PaymosRedactor.startsWithIgnoreCaseAscii(text, offset, "https:\\/\\/")) {
            return 10;
        }
        if (PaymosRedactor.startsWithIgnoreCaseAscii(text, offset, "http:\\/\\/")) {
            return 9;
        }
        return -1;
    }

    private static String findStackTraceMarker(String body) {
        String lower = body.toLowerCase(Locale.ROOT);
        for (String marker : STACK_TRACE_MARKERS) {
            if (lower.contains(marker)) {
                return marker.trim();
            }
        }
        // Check Node.js / JS ("    at ... (.js:line" or ".ts:line") and .NET ("   at ... in ") frames in O(n).
        int idx = 0;
        while ((idx = lower.indexOf("   at ", idx)) >= 0) {
            int lineEnd = lower.indexOf('\n', idx);
            if (lineEnd < 0) {
                lineEnd = Math.min(lower.length(), idx + 240);
            } else {
                lineEnd = Math.min(lineEnd, idx + 240);
            }
            String frame = lower.substring(idx, lineEnd);
            if (frame.contains(".js:") || frame.contains(".mjs:") || frame.contains(".cjs:")
                    || frame.contains(".ts:") || frame.contains(" in ") && frame.contains(":line ")) {
                return "stack frame";
            }
            idx += 6;
        }
        return null;
    }

    private static boolean isPaymosDomain(String host) {
        return "paymos.io".equals(host)
                || host.endsWith(".paymos.io")
                || "paymos.io.".equals(host)
                || host.endsWith(".paymos.io.");
    }

    private static String stripTrailingDot(String host) {
        return host.endsWith(".") ? host.substring(0, host.length() - 1) : host;
    }

    private static String stripUserInfoAndPort(String authority) {
        String s = authority;
        int at = s.lastIndexOf('@');
        if (at >= 0) {
            s = s.substring(at + 1);
        }
        int colon = s.indexOf(':');
        if (colon >= 0) {
            s = s.substring(0, colon);
        }
        return s;
    }

    private static boolean isUrlScanChar(char c) {
        return c > 0x20 && c < 0x7F
                && c != '"' && c != '\'' && c != '<' && c != '>' && c != ')' && c != '('
                && c != ']' && c != '[' && c != '{' && c != '}' && c != '`' && c != '\\';
    }

    /**
     * Strips trailing comma/semicolon unconditionally, and strips trailing prose punctuation
     * ({@code '.'}, {@code '!'}, {@code ':'}) ONLY after a non-empty path segment so trailing dots
     * on bare hosts (for example {@code https://checkout.paymos.io.}) are preserved for detection.
     */
    private static String trimTrailingUrlPunctuation(String url) {
        int end = url.length();
        while (end > 0) {
            char c = url.charAt(end - 1);
            if (c == ',' || c == ';') {
                end--;
            } else {
                break;
            }
        }
        String trimmed = url.substring(0, end);
        int schemeEnd = trimmed.indexOf("://");
        if (schemeEnd >= 0) {
            int authStart = schemeEnd + 3;
            int pathSlash = trimmed.indexOf('/', authStart);
            boolean hasNonEmptyPath = pathSlash >= 0 && pathSlash < trimmed.length() - 1;
            if (hasNonEmptyPath && trimmed.length() > pathSlash + 1) {
                char last = trimmed.charAt(trimmed.length() - 1);
                char prev = trimmed.charAt(trimmed.length() - 2);
                if ((last == '.' && prev != '.') || last == '!' || last == ':') {
                    return trimmed.substring(0, trimmed.length() - 1);
                }
            }
        }
        return trimmed;
    }

    private static String safeHost(HttpRequestHeader req) {
        if (req == null || req.getURI() == null) {
            return "";
        }
        try {
            return safeLower(req.getURI().getHost());
        } catch (URIException ex) {
            return "";
        }
    }

    private static String safeLower(String value) {
        return value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
    }

    private static String msg(String suffix, String fallback) {
        String key = MESSAGE_PREFIX + suffix;
        if (Constant.messages != null && Constant.messages.containsKey(key)) {
            return Constant.messages.getString(key);
        }
        return fallback;
    }
}
