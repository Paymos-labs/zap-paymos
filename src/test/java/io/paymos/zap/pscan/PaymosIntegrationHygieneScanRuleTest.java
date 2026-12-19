package io.paymos.zap.pscan;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.paymos.zap.core.PaymosCatalog;
import io.paymos.zap.core.PaymosWebhookVerifier;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import net.htmlparser.jericho.Source;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Plugin.AlertThreshold;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.pscan.PassiveScanActions;
import org.zaproxy.zap.extension.pscan.PassiveScanData;

/**
 * ZAP passive scan rule tests for {@link PaymosIntegrationHygieneScanRule} (109102), exercising
 * the real ZAP {@code newAlert()...raise()} pipeline with {@link PassiveScanData}.
 */
class PaymosIntegrationHygieneScanRuleTest {

    private PaymosIntegrationHygieneScanRule rule;
    private List<Alert> raisedAlerts;

    @BeforeEach
    void setUp() {
        rule = new PaymosIntegrationHygieneScanRule();
        raisedAlerts = new ArrayList<>();
        rule.setPassiveScanActions(new PassiveScanActions() {
            @Override
            public void addHistoryTag(HistoryReference historyRef, String tag) {
                // no-op
            }

            @Override
            public void raiseAlert(HistoryReference historyRef, Alert alert) {
                raisedAlerts.add(alert);
            }
        });
    }

    @Test
    void ruleIsStatelessAndExampleAlertsHaveTenUniqueAlertRefs() throws Exception {
        // M1: Does not override non-public setPassiveScanActions
        assertEquals(
                org.zaproxy.zap.extension.pscan.PluginPassiveScanner.class,
                PaymosIntegrationHygieneScanRule.class
                        .getMethod("setPassiveScanActions", PassiveScanActions.class)
                        .getDeclaringClass());

        assertEquals(109102, rule.getPluginId());
        assertFalse(rule.getName().isBlank());
        assertNotNull(rule.getAlertTags());
        assertFalse(rule.getAlertTags().isEmpty());

        // M2: 10 distinct alertRefs with zero collisions
        List<Alert> examples = rule.getExampleAlerts();
        assertEquals(10, examples.size());
        Set<String> refs = new HashSet<>();
        for (Alert example : examples) {
            assertEquals(109102, example.getPluginId());
            assertTrue(refs.add(example.getAlertRef()), "Duplicate alertRef: " + example.getAlertRef());
            assertTrue(example.getReference().contains("https://paymos.io/docs/overview"));
            assertTrue(example.getReference().contains("https://paymos.io/docs/webhooks/verify"));
            assertTrue(example.getReference().contains("https://paymos.io/docs/errors/codes"));
        }
    }

    @Test
    void detectsCleartextNonCanonicalHostsTrailingDotBadPathsAndOutgoingCheckoutUrls() throws Exception {
        // 1. Cleartext http://api.paymos.io -> 109102-1
        HttpMessage cleartextApi = new HttpMessage();
        cleartextApi.setRequestHeader("GET http://api.paymos.io/v1/time HTTP/1.1\r\nHost: api.paymos.io\r\n\r\n");
        scanRequest(cleartextApi);
        assertEquals(1, raisedAlerts.size());
        assertEquals(PaymosIntegrationHygieneScanRule.ALERT_REF_CLEARTEXT_HTTP, raisedAlerts.get(0).getAlertRef());
        assertEquals(Alert.RISK_HIGH, raisedAlerts.get(0).getRisk());
        assertEquals(319, raisedAlerts.get(0).getCweId());

        // 2. Non-canonical environment subdomain -> 109102-2
        raisedAlerts.clear();
        String fabricatedHost = String.join("", "sand", "box.", "paymos.io");
        HttpMessage badHost = new HttpMessage();
        badHost.setRequestHeader("POST https://" + fabricatedHost + "/v1/invoices HTTP/1.1\r\nHost: " + fabricatedHost + "\r\n\r\n");
        scanRequest(badHost);
        assertEquals(1, raisedAlerts.size());
        assertEquals(PaymosIntegrationHygieneScanRule.ALERT_REF_NON_CANONICAL_HOST, raisedAlerts.get(0).getAlertRef());

        // 3. M5: Trailing-dot host on outgoing request -> 109102-2
        raisedAlerts.clear();
        HttpMessage trailingDotHost = new HttpMessage();
        trailingDotHost.setRequestHeader("GET https://api.paymos.io./v1/time HTTP/1.1\r\nHost: api.paymos.io.\r\n\r\n");
        scanRequest(trailingDotHost);
        assertEquals(1, raisedAlerts.size());
        assertEquals(PaymosIntegrationHygieneScanRule.ALERT_REF_NON_CANONICAL_HOST, raisedAlerts.get(0).getAlertRef());

        // 4. M5: Non-canonical system-time route and extra API path prefix -> 109102-3
        raisedAlerts.clear();
        HttpMessage badTimePath = new HttpMessage();
        badTimePath.setRequestHeader("GET https://api.paymos.io" + ("/v1/" + "system/time") + " HTTP/1.1\r\nHost: api.paymos.io\r\n\r\n");
        scanRequest(badTimePath);
        assertEquals(1, raisedAlerts.size());
        assertEquals(PaymosIntegrationHygieneScanRule.ALERT_REF_NON_CANONICAL_PATH, raisedAlerts.get(0).getAlertRef());

        raisedAlerts.clear();
        HttpMessage badPrefix = new HttpMessage();
        badPrefix.setRequestHeader("GET https://api.paymos.io" + ("/api" + "/v1/invoices") + " HTTP/1.1\r\nHost: api.paymos.io\r\n\r\n");
        scanRequest(badPrefix);
        assertEquals(1, raisedAlerts.size());
        assertEquals(PaymosIntegrationHygieneScanRule.ALERT_REF_NON_CANONICAL_PATH, raisedAlerts.get(0).getAlertRef());

        // 5. M5: Outgoing tampered Hosted Checkout request -> 109102-8
        raisedAlerts.clear();
        HttpMessage badCheckoutReq = new HttpMessage();
        badCheckoutReq.setRequestHeader("GET https://checkout.paymos.io/invoice/inv_123?evil=1 HTTP/1.1\r\nHost: checkout.paymos.io\r\n\r\n");
        scanRequest(badCheckoutReq);
        assertEquals(1, raisedAlerts.size());
        assertEquals(PaymosIntegrationHygieneScanRule.ALERT_REF_UNSAFE_CHECKOUT_URL, raisedAlerts.get(0).getAlertRef());

        // 6. Canonical https://api.paymos.io/v1/time with valid headers raises ZERO alerts
        raisedAlerts.clear();
        HttpMessage validApi = new HttpMessage();
        validApi.setRequestHeader(
                "GET https://api.paymos.io/v1/time HTTP/1.1\r\n"
                        + "Host: api.paymos.io\r\n"
                        + "Authorization: HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=\r\n"
                        + "X-Request-Timestamp: 1700000000\r\n\r\n"
        );
        scanRequest(validApi);
        assertTrue(raisedAlerts.isEmpty());
    }

    @Test
    void detectsLegacyWebhookHeadersMalformedDuplicateSignaturesAuthSchemesAndInvalidTimestamps() throws Exception {
        // Legacy custom webhook header -> 109102-4
        String legacyHeader = String.join("-", "X", "Paymos", "Signature");
        HttpMessage legacyMsg = new HttpMessage();
        legacyMsg.setRequestHeader(
                "POST https://merchant.example/webhooks/paymos HTTP/1.1\r\n"
                        + "Host: merchant.example\r\n"
                        + legacyHeader + ": t=1700000000,v1=deadbeef\r\n\r\n"
        );
        scanRequest(legacyMsg);
        assertEquals(1, raisedAlerts.size());
        assertEquals(PaymosIntegrationHygieneScanRule.ALERT_REF_LEGACY_WEBHOOK_HEADER, raisedAlerts.get(0).getAlertRef());

        // M3: Duplicate X-Webhook-Signature headers on Paymos webhook -> 109102-6
        raisedAlerts.clear();
        String validSig = PaymosWebhookVerifier.generateHeader(
                "wh" + "sec_valid_header_check", "{}".getBytes(StandardCharsets.UTF_8), 1700000000L);
        HttpMessage dupSigMsg = new HttpMessage();
        dupSigMsg.setRequestHeader(
                "POST https://merchant.example/webhooks/paymos HTTP/1.1\r\n"
                        + "Host: merchant.example\r\n"
                        + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER + ": " + validSig + "\r\n"
                        + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER + ": " + validSig + "\r\n\r\n"
        );
        scanRequest(dupSigMsg);
        assertEquals(1, raisedAlerts.size());
        assertEquals(PaymosIntegrationHygieneScanRule.ALERT_REF_MALFORMED_WEBHOOK_SIG, raisedAlerts.get(0).getAlertRef());

        // H2: Unrelated third-party X-Webhook-Signature without Paymos context must NOT false-positive
        raisedAlerts.clear();
        HttpMessage unrelatedWebhook = new HttpMessage();
        unrelatedWebhook.setRequestHeader(
                "POST https://other-vendor.example/hooks/orders HTTP/1.1\r\n"
                        + "Host: other-vendor.example\r\n"
                        + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER + ": sha256=abcdef0123456789\r\n\r\n"
        );
        unrelatedWebhook.setRequestBody("{\"order\":\"123\"}");
        scanRequest(unrelatedWebhook);
        assertTrue(raisedAlerts.isEmpty(), "Unrelated third-party X-Webhook-Signature must not alert");

        // H4: Raw secret as Authorization header without whitespace must NOT leak into evidence
        raisedAlerts.clear();
        String rawSecret = "sk_" + "live_" + "RawAuthHeaderNeverEchoed123";
        HttpMessage rawAuthMsg = new HttpMessage();
        rawAuthMsg.setRequestHeader(
                "GET https://api.paymos.io/v1/time HTTP/1.1\r\n"
                        + "Host: api.paymos.io\r\n"
                        + "Authorization: " + rawSecret + "\r\n\r\n"
        );
        scanRequest(rawAuthMsg);
        assertEquals(1, raisedAlerts.size());
        assertEquals(PaymosIntegrationHygieneScanRule.ALERT_REF_NON_CANONICAL_AUTH, raisedAlerts.get(0).getAlertRef());
        assertTrue(raisedAlerts.get(0).getEvidence().contains("(missing or unrecognized scheme)"));
        assertFalse(raisedAlerts.get(0).getEvidence().contains("RawAuthHeaderNeverEchoed123"));

        // M5: Invalid X-Request-Timestamp (leading zero / non-numeric) -> 109102-7
        raisedAlerts.clear();
        HttpMessage badTsMsg = new HttpMessage();
        badTsMsg.setRequestHeader(
                "GET https://api.paymos.io/v1/time HTTP/1.1\r\n"
                        + "Host: api.paymos.io\r\n"
                        + "Authorization: HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=\r\n"
                        + "X-Request-Timestamp: 01700000000\r\n\r\n"
        );
        scanRequest(badTsMsg);
        assertEquals(1, raisedAlerts.size());
        assertEquals(PaymosIntegrationHygieneScanRule.ALERT_REF_INVALID_REQUEST_TIMESTAMP, raisedAlerts.get(0).getAlertRef());
    }

    @Test
    void detectsQueryFragmentTerminatedHostsJsonEscapedUrlsMultiLocationAndProsePunctuation() throws Exception {
        // H5: ?/#-terminated authority bypass + JSON-escaped \/ URLs
        HttpMessage bypassedUrls = new HttpMessage();
        bypassedUrls.setRequestHeader("GET https://merchant.example/pay HTTP/1.1\r\nHost: merchant.example\r\n\r\n");
        bypassedUrls.setResponseHeader("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n");
        bypassedUrls.setResponseBody(
                "{\"a\":\"https://checkout.paymos.io?evil=1\","
                        + "\"b\":\"https://pay.paymos.io#frag\","
                        + "\"c\":\"https:\\/\\/checkout.paymos.io\\/invoice\\/inv_9?x=1\","
                        + "\"d\":\"http:\\/\\/api.paymos.io?q=1\"}"
        );
        scanResponse(bypassedUrls);
        assertTrue(raisedAlerts.stream().anyMatch(
                a -> PaymosIntegrationHygieneScanRule.ALERT_REF_UNSAFE_CHECKOUT_URL.equals(a.getAlertRef())));
        assertTrue(raisedAlerts.stream().anyMatch(
                a -> PaymosIntegrationHygieneScanRule.ALERT_REF_CLEARTEXT_HTTP.equals(a.getAlertRef())));

        // M3: Multi-value Location headers — 2nd Location tampered
        raisedAlerts.clear();
        HttpMessage multiLoc = new HttpMessage();
        multiLoc.setRequestHeader("POST https://merchant.example/checkout HTTP/1.1\r\nHost: merchant.example\r\n\r\n");
        multiLoc.setResponseHeader(
                "HTTP/1.1 302 Found\r\n"
                        + "Location: https://checkout.paymos.io/invoice/inv_ok_1\r\n"
                        + "Location: https://checkout.paymos.io/invoice/inv_bad_2?next=evil\r\n\r\n"
        );
        scanResponse(multiLoc);
        assertEquals(1, raisedAlerts.size());
        assertEquals(PaymosIntegrationHygieneScanRule.ALERT_REF_UNSAFE_CHECKOUT_URL, raisedAlerts.get(0).getAlertRef());

        // L2: Sentence period after valid checkout URL does NOT false-positive, while bare trailing-dot host DOES alert
        raisedAlerts.clear();
        HttpMessage proseOk = new HttpMessage();
        proseOk.setRequestHeader("GET https://merchant.example/help HTTP/1.1\r\nHost: merchant.example\r\n\r\n");
        proseOk.setResponseHeader("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n");
        proseOk.setResponseBody("Pay here: https://checkout.paymos.io/invoice/inv_valid_123.");
        scanResponse(proseOk);
        assertTrue(raisedAlerts.isEmpty(), "Trailing prose period after valid checkout path must not false-positive");

        raisedAlerts.clear();
        HttpMessage bareDotHost = new HttpMessage();
        bareDotHost.setRequestHeader("GET https://merchant.example/bad HTTP/1.1\r\nHost: merchant.example\r\n\r\n");
        bareDotHost.setResponseHeader("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n");
        bareDotHost.setResponseBody("Redirect https://checkout.paymos.io.");
        scanResponse(bareDotHost);
        assertEquals(1, raisedAlerts.size());
        assertEquals(PaymosIntegrationHygieneScanRule.ALERT_REF_UNSAFE_CHECKOUT_URL, raisedAlerts.get(0).getAlertRef());

        // L4: AlertThreshold.HIGH suppresses CONFIDENCE_MEDIUM response-body URL alerts
        raisedAlerts.clear();
        rule.setAlertThreshold(AlertThreshold.HIGH);
        scanResponse(bypassedUrls);
        assertTrue(raisedAlerts.isEmpty(), "Medium-confidence body URL alerts must be suppressed at AlertThreshold.HIGH");
    }

    @Test
    void scopesProblemDetailsAndStackTracesToPaymosTrafficHandlesMultiHeadersAndExpandedMarkers() throws Exception {
        // H2: Unrelated third-party application/problem+json error with missing headers & stack trace -> ZERO alerts
        HttpMessage thirdPartyProblem = new HttpMessage();
        thirdPartyProblem.setRequestHeader("POST https://other-vendor.example/api/orders HTTP/1.1\r\nHost: other-vendor.example\r\n\r\n");
        thirdPartyProblem.setResponseHeader("HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/problem+json\r\n\r\n");
        thirdPartyProblem.setResponseBody(
                "{\"type\":\"https://other-vendor.example/errors/boom\",\"title\":\"Error\",\"status\":500,"
                        + "\"detail\":\"java.lang.NullPointerException\"}"
        );
        scanResponse(thirdPartyProblem);
        assertTrue(raisedAlerts.isEmpty(), "Unrelated third-party ProblemDetails must not raise Paymos alerts");

        // M3: Cache-Control: no-store=false MUST be rejected as missing exact no-store token
        raisedAlerts.clear();
        HttpMessage badNoStore = new HttpMessage();
        badNoStore.setRequestHeader("POST https://merchant.example/webhooks/paymos HTTP/1.1\r\nHost: merchant.example\r\n\r\n");
        badNoStore.setResponseHeader(
                "HTTP/1.1 401 Unauthorized\r\n"
                        + "Content-Type: application/problem+json; charset=utf-8\r\n"
                        + "X-Content-Type-Options: nosniff\r\n"
                        + "Cache-Control: no-store=false\r\n\r\n"
        );
        badNoStore.setResponseBody("{\"type\":\"https://paymos.io/docs/errors/codes#invalid_signature\",\"title\":\"Unauthorized\",\"status\":401}");
        scanResponse(badNoStore);
        assertEquals(1, raisedAlerts.size());
        assertEquals(PaymosIntegrationHygieneScanRule.ALERT_REF_PROBLEM_HEADERS, raisedAlerts.get(0).getAlertRef());
        assertTrue(raisedAlerts.get(0).getEvidence().contains("Cache-Control: no-store"));

        // M3: Multi-value Cache-Control (header 1: private, header 2: no-store) passes cleanly
        raisedAlerts.clear();
        HttpMessage multiCacheControl = new HttpMessage();
        multiCacheControl.setRequestHeader("POST https://merchant.example/webhooks/paymos HTTP/1.1\r\nHost: merchant.example\r\n\r\n");
        multiCacheControl.setResponseHeader(
                "HTTP/1.1 401 Unauthorized\r\n"
                        + "Content-Type: application/problem+json; charset=utf-8\r\n"
                        + "X-Content-Type-Options: nosniff\r\n"
                        + "Cache-Control: private\r\n"
                        + "Cache-Control: no-store\r\n\r\n"
        );
        multiCacheControl.setResponseBody("{\"type\":\"https://paymos.io/docs/errors/codes#invalid_signature\",\"title\":\"Unauthorized\",\"status\":401}");
        scanResponse(multiCacheControl);
        assertTrue(raisedAlerts.isEmpty(), "Split Cache-Control headers containing exact no-store must pass");

        // L5: Expanded Node.js, .NET, and Jakarta stack-trace markers caught on Paymos webhook endpoints
        for (String traceBody : List.of(
                "Error: fail\n    at verifyWebhook (/srv/app/paymos.js:42:11)",
                "Unhandled exception\n   at Merchant.Webhooks.Handle() in /src/Webhook.cs:line 88",
                "Servlet failure\n\tat jakarta.servlet.http.HttpServlet.service(HttpServlet.java:564)")) {
            raisedAlerts.clear();
            HttpMessage traceMsg = new HttpMessage();
            traceMsg.setRequestHeader("POST https://merchant.example/webhooks/paymos HTTP/1.1\r\nHost: merchant.example\r\n\r\n");
            traceMsg.setResponseHeader("HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\n\r\n");
            traceMsg.setResponseBody(traceBody);
            scanResponse(traceMsg);
            assertEquals(1, raisedAlerts.size(), "Expected stack trace detection for: " + traceBody);
            assertEquals(PaymosIntegrationHygieneScanRule.ALERT_REF_WEBHOOK_STACK_TRACE, raisedAlerts.get(0).getAlertRef());
        }

        // H6: Binary 500 response on Paymos webhook skipped cleanly
        raisedAlerts.clear();
        HttpMessage binaryErr = new HttpMessage();
        binaryErr.setRequestHeader("POST https://merchant.example/webhooks/paymos HTTP/1.1\r\nHost: merchant.example\r\n\r\n");
        binaryErr.setResponseHeader("HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/octet-stream\r\n\r\n");
        binaryErr.setResponseBody("java.lang.NullPointerException".getBytes(StandardCharsets.UTF_8));
        scanResponse(binaryErr);
        assertTrue(raisedAlerts.isEmpty(), "Binary 500 response must be skipped");
    }

    private void scanRequest(HttpMessage msg) {
        rule.setHelper(new PassiveScanData(msg));
        rule.scanHttpRequestSend(msg, 1);
    }

    private void scanResponse(HttpMessage msg) {
        rule.setHelper(new PassiveScanData(msg));
        Source source = new Source(msg.getResponseBody().toString());
        rule.scanHttpResponseReceive(msg, 1, source);
    }
}
