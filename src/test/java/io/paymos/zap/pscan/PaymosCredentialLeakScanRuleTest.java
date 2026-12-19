package io.paymos.zap.pscan;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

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
import org.parosproxy.paros.network.HttpMalformedHeaderException;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.pscan.PassiveScanActions;
import org.zaproxy.zap.extension.pscan.PassiveScanData;

/**
 * ZAP passive scan rule tests for {@link PaymosCredentialLeakScanRule} (109101), exercising the
 * real ZAP {@code newAlert()...raise()} pipeline with {@link PassiveScanData}.
 */
class PaymosCredentialLeakScanRuleTest {

    private PaymosCredentialLeakScanRule rule;
    private List<Alert> raisedAlerts;

    @BeforeEach
    void setUp() {
        rule = new PaymosCredentialLeakScanRule();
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
    void ruleIsStatelessAndExampleAlertsHaveUniqueAlertRefs() {
        // M1: Rule does not override non-public setPassiveScanActions
        assertEquals(
                org.zaproxy.zap.extension.pscan.PluginPassiveScanner.class,
                getSetPassiveScanActionsDeclaringClass());

        assertEquals(109101, rule.getPluginId());
        assertFalse(rule.getName().isBlank());
        assertNotNull(rule.getAlertTags());
        assertFalse(rule.getAlertTags().isEmpty());

        // M2: 5 distinct alertRefs 1:1 with getExampleAlerts
        List<Alert> examples = rule.getExampleAlerts();
        assertEquals(5, examples.size());
        Set<String> refs = new HashSet<>();
        for (Alert example : examples) {
            assertEquals(109101, example.getPluginId());
            assertTrue(refs.add(example.getAlertRef()), "Duplicate alertRef: " + example.getAlertRef());
            assertTrue(example.getReference().contains("https://paymos.io/docs/overview"));
            assertTrue(example.getReference().contains("https://paymos.io/docs/webhooks/verify"));
        }
    }

    @Test
    void detectsExposedLiveSecretAndMasksEvidenceCompletely() throws Exception {
        String rawSuffix = "SuperSecretPayload9988776655";
        String liveSecret = "sk_" + "live_" + rawSuffix;
        HttpMessage msg = buildResponse(
                "https://shop.example/assets/checkout.js",
                "application/javascript; charset=utf-8",
                "window.__PAYMOS__ = { signingSecret: \"" + liveSecret + "\" };"
        );

        scanResponse(msg);

        assertEquals(1, raisedAlerts.size());
        Alert alert = raisedAlerts.get(0);
        assertEquals(PaymosCredentialLeakScanRule.ALERT_REF_LIVE_SECRET, alert.getAlertRef());
        assertEquals(Alert.RISK_HIGH, alert.getRisk());
        assertEquals(Alert.CONFIDENCE_HIGH, alert.getConfidence());
        assertTrue(alert.getEvidence().contains("sk_" + "live_****"));
        assertNoSecretLeakedInAlert(alert, rawSuffix, liveSecret);
    }

    @Test
    void detectsJsonEscapedBase64AndUrlEncodedSecretsAndHmacTokens() throws Exception {
        // H3: JSON-escaped \/ and Base64 (+, /, =) inside secret and HMAC signature
        String rawSecretPart = "Base64+Part\\/WithSlash=1234";
        String liveSecret = "sk_" + "live_" + rawSecretPart;
        String keySuffix = "JsonEscKey123456";
        String apiKey = "pk_" + "live_" + keySuffix;
        String escapedSig = "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx\\/dwak=";

        HttpMessage jsonEscaped = buildResponse(
                "https://shop.example/debug.json",
                "application/json",
                "{\"s\":\"" + liveSecret + "\",\"a\":\"HMAC-SHA256 " + apiKey + ":" + escapedSig + "\"}"
        );
        scanResponse(jsonEscaped);

        assertEquals(2, raisedAlerts.size());
        assertTrue(raisedAlerts.stream().anyMatch(
                a -> PaymosCredentialLeakScanRule.ALERT_REF_LIVE_SECRET.equals(a.getAlertRef())));
        assertTrue(raisedAlerts.stream().anyMatch(
                a -> PaymosCredentialLeakScanRule.ALERT_REF_HMAC_SIGNATURE.equals(a.getAlertRef())));
        for (Alert alert : raisedAlerts) {
            assertNoSecretLeakedInAlert(alert, "Base64+Part", "WithSlash=1234", keySuffix, "AS+pbf8GlSGee9Oh");
        }

        // H3: URL-percent-encoded secret, webhook secret, and HMAC-SHA256 token
        raisedAlerts.clear();
        String urlEncodedWh = "whsec%5FUrlEncodedWebhook998877";
        String urlEncodedHmac = "HMAC-SHA256%20" + apiKey + "%3AAS%2Bpbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx%2Bdwak%3D";
        HttpMessage encodedResp = buildResponse(
                "https://shop.example/redirect.txt",
                "text/plain",
                "next=https://merchant.example/cb?w=" + urlEncodedWh + "&auth=" + urlEncodedHmac
        );
        scanResponse(encodedResp);

        assertEquals(2, raisedAlerts.size());
        assertTrue(raisedAlerts.stream().anyMatch(
                a -> PaymosCredentialLeakScanRule.ALERT_REF_LIVE_SECRET.equals(a.getAlertRef())));
        assertTrue(raisedAlerts.stream().anyMatch(
                a -> PaymosCredentialLeakScanRule.ALERT_REF_HMAC_SIGNATURE.equals(a.getAlertRef())));
        for (Alert alert : raisedAlerts) {
            assertNoSecretLeakedInAlert(alert, "UrlEncodedWebhook998877", keySuffix, "AS+pbf8GlSGee9Oh");
        }
    }

    @Test
    void requiresPaymosKeyPrefixForHmacAlertAndSeparatesPayoutVsPaymentAlertRefs() throws Exception {
        // H2: Unrelated third-party HMAC-SHA256 header must NOT trigger Paymos alert
        HttpMessage thirdPartyHmac = buildResponse(
                "https://vendor.example/debug",
                "application/json",
                "{\"auth\":\"HMAC-SHA256 vendor_client_1:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=\"}"
        );
        scanResponse(thirdPartyHmac);
        assertTrue(raisedAlerts.isEmpty(), "Third-party non-Paymos HMAC-SHA256 must not trigger Paymos alert");

        // M2: rk_live_* -> 109101-4 (HIGH), pk_live_* -> 109101-5 (MEDIUM)
        String pkSuffix = "MerchantPaymentKey123456";
        String rkSuffix = "MerchantPayoutKey654321";
        HttpMessage msg = buildResponse(
                "https://shop.example/index.html",
                "text/html; charset=utf-8",
                "<script>const p = '" + ("pk_" + "live_" + pkSuffix) + "'; const r = '"
                        + ("rk_" + "live_" + rkSuffix) + "';</script>"
        );
        scanResponse(msg);

        assertEquals(2, raisedAlerts.size());
        assertTrue(raisedAlerts.stream().anyMatch(
                a -> PaymosCredentialLeakScanRule.ALERT_REF_LIVE_PAYOUT_KEY.equals(a.getAlertRef())
                        && a.getRisk() == Alert.RISK_HIGH));
        assertTrue(raisedAlerts.stream().anyMatch(
                a -> PaymosCredentialLeakScanRule.ALERT_REF_LIVE_PAYMENT_KEY.equals(a.getAlertRef())
                        && a.getRisk() == Alert.RISK_MEDIUM));
        for (Alert alert : raisedAlerts) {
            assertNoSecretLeakedInAlert(alert, pkSuffix, rkSuffix);
        }

        // L4: AlertThreshold.HIGH suppresses CONFIDENCE_MEDIUM key alerts while keeping CONFIDENCE_HIGH secret alerts
        raisedAlerts.clear();
        rule.setAlertThreshold(AlertThreshold.HIGH);
        scanResponse(msg);
        assertTrue(raisedAlerts.isEmpty(), "Medium-confidence live key alerts should be suppressed at AlertThreshold.HIGH");

        HttpMessage highConfMsg = buildResponse(
                "https://shop.example/leak.js",
                "application/javascript",
                "const s = '" + ("sk_" + "live_" + "HighThresholdStillFires123") + "';"
        );
        scanResponse(highConfMsg);
        assertEquals(1, raisedAlerts.size());
    }

    @Test
    void scansOutgoingRequestsAndAlignsUnderscoreBoundary() throws Exception {
        // M4: Secrets in outgoing request URI, header, and body + live keys in query string
        String secretSuffix = "ReqSecretLeak887766";
        String pkSuffix = "QueryLiveKey445566";
        HttpMessage reqLeak = new HttpMessage();
        reqLeak.setRequestHeader(
                "POST https://shop.example/proxy?api_key=" + ("pk_" + "live_" + pkSuffix) + " HTTP/1.1\r\n"
                        + "Host: shop.example\r\n"
                        + "Content-Type: application/json\r\n"
                        + "X-Custom-Secret: " + ("wh" + "sec_" + secretSuffix) + "\r\n\r\n"
        );
        reqLeak.setRequestBody("{\"secret\":\"" + ("sk_" + "live_" + secretSuffix) + "\"}");
        scanRequest(reqLeak);

        assertEquals(3, raisedAlerts.size());
        assertTrue(raisedAlerts.stream().anyMatch(
                a -> PaymosCredentialLeakScanRule.ALERT_REF_LIVE_PAYMENT_KEY.equals(a.getAlertRef())));
        assertTrue(raisedAlerts.stream().anyMatch(
                a -> PaymosCredentialLeakScanRule.ALERT_REF_LIVE_SECRET.equals(a.getAlertRef())
                        && a.getEvidence().contains("request header")));
        assertTrue(raisedAlerts.stream().anyMatch(
                a -> PaymosCredentialLeakScanRule.ALERT_REF_LIVE_SECRET.equals(a.getAlertRef())
                        && a.getEvidence().contains("request body")));
        for (Alert alert : raisedAlerts) {
            assertNoSecretLeakedInAlert(alert, secretSuffix, pkSuffix);
        }

        // M4: Canonical signed request to https://api.paymos.io raises ZERO alerts
        raisedAlerts.clear();
        HttpMessage canonicalReq = new HttpMessage();
        canonicalReq.setRequestHeader(
                "GET https://api.paymos.io/v1/time HTTP/1.1\r\n"
                        + "Host: api.paymos.io\r\n"
                        + "Authorization: HMAC-SHA256 " + ("pk_" + "live_" + "canonical12345")
                        + ":AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=\r\n"
                        + "X-Request-Timestamp: 1700000000\r\n\r\n"
        );
        scanRequest(canonicalReq);
        assertTrue(raisedAlerts.isEmpty(), "Canonical Authorization: HMAC-SHA256 to api.paymos.io must not alert");

        // M4: Underscore-prefixed secrets (_sk_live_*, PAYMOS_whsec_*) ARE detected; alphanumeric-prefixed ignored
        raisedAlerts.clear();
        String underSuffix = "UnderscoreBoundary12345";
        HttpMessage underscoreMsg = buildResponse(
                "https://shop.example/env.txt",
                "text/plain",
                "PAYMOS_" + ("wh" + "sec_" + underSuffix) + " _" + ("sk_" + "live_" + underSuffix)
                        + " prefix" + ("sk_" + "live_" + "NotAnchoredAlnum12345")
        );
        scanResponse(underscoreMsg);
        assertEquals(2, raisedAlerts.size());
        for (Alert alert : raisedAlerts) {
            assertNoSecretLeakedInAlert(alert, underSuffix, "NotAnchoredAlnum12345");
        }
    }

    @Test
    void scansSvgAllowsTextAndSkipsBinaryAndNulSniffedPayloads() throws Exception {
        // H6: image/svg+xml MUST be scanned
        String svgSuffix = "SvgEmbeddedSecret998877";
        HttpMessage svgMsg = buildResponse(
                "https://shop.example/badge.svg",
                "image/svg+xml; charset=utf-8",
                "<svg><script>const k = '" + ("sk_" + "live_" + svgSuffix) + "';</script></svg>"
        );
        scanResponse(svgMsg);
        assertEquals(1, raisedAlerts.size());
        assertNoSecretLeakedInAlert(raisedAlerts.get(0), svgSuffix);

        // H6: Binary media types (gzip, woff2, protobuf, docx) skipped
        for (String ct : List.of(
                "application/gzip",
                "application/font-woff2",
                "application/protobuf",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                "image/png")) {
            raisedAlerts.clear();
            HttpMessage binMsg = buildResponse(
                    "https://shop.example/asset.bin",
                    ct,
                    "BIN " + ("sk_" + "live_" + "BinarySkippedPayload1234")
            );
            scanResponse(binMsg);
            assertTrue(raisedAlerts.isEmpty(), "Binary Content-Type must be skipped: " + ct);
        }

        // H6: Missing Content-Type with NUL byte in first 512 bytes skipped
        raisedAlerts.clear();
        HttpMessage nulMsg = new HttpMessage();
        nulMsg.setRequestHeader("GET https://shop.example/raw HTTP/1.1\r\nHost: shop.example\r\n\r\n");
        nulMsg.setResponseHeader("HTTP/1.1 200 OK\r\n\r\n");
        byte[] binBytes = ("RAW\0DATA " + ("sk_" + "live_" + "NulSniffedBinary123456")).getBytes(StandardCharsets.UTF_8);
        nulMsg.setResponseBody(binBytes);
        scanResponse(nulMsg);
        assertTrue(raisedAlerts.isEmpty(), "NUL-containing payload without Content-Type must be skipped");
    }

    @Test
    void ignoresWidgetKeysMaskedPlaceholdersAndEnforcesBoundedLinearScan() throws Exception {
        HttpMessage benign = buildResponse(
                "https://shop.example/checkout.html",
                "text/html; charset=utf-8",
                "<div data-paymos-widget=\"wgt_public_widget_12345678\"></div>"
                        + "<p>Example masked keys: " + ("sk_" + "live_****") + ", whsec_****, pk_live_****</p>"
                        + "<p>Redacted auth: HMAC-SHA256 [REDACTED]:[REDACTED]</p>"
        );
        scanResponse(benign);
        assertTrue(raisedAlerts.isEmpty());

        StringBuilder sb = new StringBuilder(600_000);
        for (int i = 0; i < 15_000; i++) {
            sb.append("HMAC-SHA256    ").append("sk_live_").append("**** ");
        }
        String tailSuffix = "LinearTailCheck991122";
        sb.append(" ").append("sk_" + "live_" + tailSuffix);

        HttpMessage msg = buildResponse("https://shop.example/bundle.js", "application/javascript", sb.toString());
        long startNs = System.nanoTime();
        scanResponse(msg);
        long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;

        assertEquals(1, raisedAlerts.size());
        assertTrue(elapsedMs < 1500L, "Passive scan must remain strictly linear time, took " + elapsedMs + "ms");
        assertNoSecretLeakedInAlert(raisedAlerts.get(0), tailSuffix);

        // Bounded at MAX_SCAN_CHARS bytes
        raisedAlerts.clear();
        String overCap = "a".repeat(PaymosCredentialLeakScanRule.MAX_SCAN_CHARS + 16)
                + " " + ("sk_" + "live_" + "PastOneMegabyteCap123456");
        HttpMessage hugeMsg = buildResponse("https://shop.example/huge.js", "application/javascript", overCap);
        scanResponse(hugeMsg);
        assertTrue(raisedAlerts.isEmpty(), "Scanner must bound body reading at MAX_SCAN_CHARS bytes");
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

    private static Class<?> getSetPassiveScanActionsDeclaringClass() {
        try {
            return PaymosCredentialLeakScanRule.class
                    .getMethod("setPassiveScanActions", PassiveScanActions.class)
                    .getDeclaringClass();
        } catch (NoSuchMethodException ex) {
            throw new AssertionError(ex);
        }
    }

    private static HttpMessage buildResponse(String url, String contentType, String body)
            throws HttpMalformedHeaderException {
        HttpMessage msg = new HttpMessage();
        msg.setRequestHeader("GET " + url + " HTTP/1.1\r\nHost: shop.example\r\n\r\n");
        msg.setResponseHeader("HTTP/1.1 200 OK\r\nContent-Type: " + contentType + "\r\n\r\n");
        msg.setResponseBody(body);
        return msg;
    }

    private static void assertNoSecretLeakedInAlert(Alert alert, String... rawSecrets) {
        String combined = String.join(
                "\n",
                safe(alert.getName()),
                safe(alert.getDescription()),
                safe(alert.getSolution()),
                safe(alert.getOtherInfo()),
                safe(alert.getEvidence()),
                safe(alert.getParam()),
                safe(alert.getAttack())
        );
        for (String secret : rawSecrets) {
            assertFalse(combined.contains(secret), "ZAP alert leaked raw secret material!");
        }
    }

    private static String safe(String s) {
        return s == null ? "" : s;
    }
}
