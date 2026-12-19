package io.paymos.zap.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * Self-contained Paymos SDK conformance test suite verifying all 20/20 canonical vectors from
 * {@code src/test/resources/contract.json} (3 request-signing + 1 dual-v1 webhook + 16 TON
 * webhooks), plus RFC 9457 Problem Details and invoice Hosted Checkout URL contract shapes.
 */
class ConformanceVectorsTest {

    private static Map<String, Object> contract;
    private static Map<String, Object> vectors;

    @BeforeAll
    static void loadContract() throws IOException {
        try (InputStream in = ConformanceVectorsTest.class.getResourceAsStream("/contract.json")) {
            assertNotNull(in, "src/test/resources/contract.json must be present on test classpath");
            String json = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            contract = PaymosJson.parseObject(json);
            vectors = PaymosJson.getObject(contract, "vectors");
            assertNotNull(vectors, "contract.json must contain vectors");
        }
    }

    @Test
    void baseUrlAndUserAgentMatchContract() {
        assertEquals("https://api.paymos.io", PaymosJson.getString(contract, "base_url"));
        assertEquals(PaymosCatalog.API_BASE_URL, PaymosJson.getString(contract, "base_url"));
        assertEquals("1.0.0", PaymosCatalog.ADDON_VERSION);
        assertTrue(PaymosCatalog.USER_AGENT.startsWith(PaymosJson.getString(contract, "user_agent_prefix")));
    }

    @Test
    void vector01_postSigning() {
        Map<String, Object> v = PaymosJson.getObject(vectors, "post_signing");
        assertNotNull(v);

        String apiKey = PaymosJson.getString(v, "api_key");
        String apiSecret = PaymosJson.getString(v, "api_secret");
        String ts = PaymosJson.getString(v, "timestamp");
        String method = PaymosJson.getString(v, "method");
        String path = PaymosJson.getString(v, "path");
        String query = PaymosJson.getString(v, "query");
        String body = PaymosJson.getString(v, "body");

        assertEquals(
                PaymosJson.getString(v, "body_sha256"),
                PaymosSigner.bodyHash(body.getBytes(StandardCharsets.UTF_8))
        );

        String canonical = PaymosSigner.stringToSign(ts, method, path, query, body);
        String sig = PaymosSigner.sign(apiSecret, canonical);
        assertEquals("AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=", sig);
        assertEquals(PaymosJson.getString(v, "signature"), sig);

        String auth = PaymosSigner.authorizationHeader(apiKey, apiSecret, ts, method, path, query, body);
        assertEquals(PaymosJson.getString(v, "authorization"), auth);

        PaymosSigner.SignedRequest signed = PaymosSigner.signRequest(
                apiKey, apiSecret, method, path, null, body, Long.parseLong(ts));
        assertEquals(auth, signed.authorization());
        assertEquals(ts, signed.headers().get("X-Request-Timestamp"));
        assertFalse(signed.toString().contains(sig));
    }

    @Test
    void vector02_postEmptyBodySigning() {
        Map<String, Object> v = PaymosJson.getObject(vectors, "post_empty_body_signing");
        assertNotNull(v);

        assertEquals("", PaymosSigner.bodyHash(new byte[0]));
        assertEquals("", PaymosSigner.bodyHash(null));
        assertEquals(PaymosJson.getString(v, "body_sha256"), PaymosSigner.bodyHash(new byte[0]));

        String apiKey = PaymosJson.getString(v, "api_key");
        String apiSecret = PaymosJson.getString(v, "api_secret");
        String ts = PaymosJson.getString(v, "timestamp");
        String method = PaymosJson.getString(v, "method");
        String path = PaymosJson.getString(v, "path");
        String query = PaymosJson.getString(v, "query");
        String body = PaymosJson.getString(v, "body");

        String canonical = PaymosSigner.stringToSign(ts, method, path, query, body);
        assertTrue(canonical.endsWith("\n"), "Body-less canonical string must end with trailing newline");

        String sig = PaymosSigner.sign(apiSecret, canonical);
        assertEquals("3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=", sig);
        assertEquals(PaymosJson.getString(v, "signature"), sig);

        String auth = PaymosSigner.authorizationHeader(apiKey, apiSecret, ts, method, path, query, body);
        assertEquals(PaymosJson.getString(v, "authorization"), auth);
    }

    @Test
    void vector03_getQuerySigning() {
        Map<String, Object> v = PaymosJson.getObject(vectors, "get_query_signing");
        assertNotNull(v);

        Map<String, Object> filters = new LinkedHashMap<>();
        filters.put("status", List.of("paid_over", "paid"));
        filters.put("project_id", "prj/a");
        filters.put("limit", 50);

        String builtQuery = PaymosSigner.buildQuery(filters);
        assertEquals(PaymosJson.getString(v, "query"), builtQuery);

        String canonical = PaymosSigner.stringToSign(
                PaymosJson.getString(v, "timestamp"),
                PaymosJson.getString(v, "method"),
                PaymosJson.getString(v, "path"),
                builtQuery,
                PaymosJson.getString(v, "body")
        );
        String sig = PaymosSigner.sign(PaymosJson.getString(v, "api_secret"), canonical);
        assertEquals("O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=", sig);
        assertEquals(PaymosJson.getString(v, "signature"), sig);
    }

    @Test
    void vector04_webhookDualV1Signature() {
        Map<String, Object> v = PaymosJson.getObject(vectors, "webhook");
        assertNotNull(v);

        String secret = PaymosJson.getString(v, "secret");
        long ts = PaymosJson.getLong(v, "timestamp");
        long now = PaymosJson.getLong(v, "now");
        long tol = PaymosJson.getLong(v, "tolerance_seconds");
        String rawBody = PaymosJson.getString(v, "raw_body");
        String expectedSig = PaymosJson.getString(v, "signature");
        String header = PaymosJson.getString(v, "header");

        assertEquals("8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b", expectedSig);
        assertEquals(
                "t=" + ts + ",v1=" + expectedSig,
                PaymosWebhookVerifier.generateHeader(secret, rawBody.getBytes(StandardCharsets.UTF_8), ts)
        );
        assertTrue(PaymosWebhookVerifier.isValidSignatureHeaderSyntax(header));

        PaymosWebhookVerifier.VerificationResult result = PaymosWebhookVerifier.verifyAndParseEnvelope(
                List.of(secret),
                header,
                rawBody.getBytes(StandardCharsets.UTF_8),
                now,
                tol
        );

        assertTrue(result.valid(), () -> "Expected valid dual-v1 webhook: " + result.message());
        assertEquals(ts, result.timestamp());
        assertEquals(0, result.matchedSecretIndex());
        assertEquals(1, result.matchedSignatureIndex());
        assertNotNull(result.event());
        assertEquals("evt_123", result.event().eventId());
        assertEquals("invoice.paid", result.event().eventType());
        assertEquals(1, result.event().version());
        assertEquals(1700000000L, result.event().occurredAt());
        assertEquals("inv_123", PaymosJson.getPath(result.event().data(), "invoice_id"));
    }

    @SuppressWarnings("unchecked")
    static Stream<Map<String, Object>> tonWebhookVectors() {
        Map<String, Object> tonBlock = PaymosJson.getObject(vectors, "ton_webhooks");
        assertNotNull(tonBlock);
        List<Object> tonVectors = PaymosJson.getArray(tonBlock, "vectors");
        assertNotNull(tonVectors);
        assertEquals(16, tonVectors.size(), "Expected all 16 TON webhook vectors (vectors 5..20)");
        return tonVectors.stream().map(item -> (Map<String, Object>) item);
    }

    @ParameterizedTest(name = "TON webhook vector #{index}")
    @MethodSource("tonWebhookVectors")
    @SuppressWarnings("unchecked")
    void vectors05to20_tonWebhookVector(Map<String, Object> vec) {
        Map<String, Object> tonBlock = PaymosJson.getObject(vectors, "ton_webhooks");
        String secret = PaymosJson.getString(tonBlock, "secret");
        long now = PaymosJson.getLong(tonBlock, "now");

        String name = PaymosJson.getString(vec, "name");
        String header = PaymosJson.getString(vec, "header");
        String rawBody = PaymosJson.getString(vec, "raw_body");

        PaymosWebhookVerifier.VerificationResult result = PaymosWebhookVerifier.verifyAndParseEnvelope(
                List.of(secret),
                header,
                rawBody.getBytes(StandardCharsets.UTF_8),
                now,
                PaymosCatalog.DEFAULT_WEBHOOK_TOLERANCE_SECONDS
        );
        assertTrue(result.valid(), () -> "TON vector '" + name + "' failed: " + result.message());
        assertNotNull(result.event(), name);
        assertEquals(PaymosJson.getString(vec, "event_id"), result.event().eventId(), name);
        assertEquals(PaymosJson.getString(vec, "event_type"), result.event().eventType(), name);
        assertTrue(PaymosCatalog.isWebhookEventType(result.event().eventType()), name);
        assertEquals(PaymosJson.getLong(vec, "version").intValue(), result.event().version(), name);
        assertEquals(now, result.event().occurredAt(), name);

        List<Object> expectations = PaymosJson.getArray(vec, "expect");
        assertNotNull(expectations, name);
        for (Object expObj : expectations) {
            Map<String, Object> exp = (Map<String, Object>) expObj;
            List<Object> rawPath = PaymosJson.getArray(exp, "path");
            String[] path = rawPath.stream().map(String::valueOf).toArray(String[]::new);
            assertEquals(
                    exp.get("value"),
                    PaymosJson.getPath(result.event().data(), path),
                    () -> name + " mismatch at " + String.join(".", path)
            );
        }
    }

    @Test
    void problemDetailsAndInvoiceCheckoutUrlsMatchContract() {
        Map<String, Object> pdBlock = PaymosJson.getObject(vectors, "problem_details");
        assertNotNull(pdBlock);

        Map<String, Object> flatMap = PaymosJson.getObject(pdBlock, "flat");
        Optional<PaymosProblemDetails> flatOpt =
                PaymosProblemDetails.parseStrict(PaymosJson.stringify(flatMap), 409);
        assertTrue(flatOpt.isPresent());
        PaymosProblemDetails flat = flatOpt.get();
        assertEquals("about:blank", flat.type());
        assertEquals(409, flat.status());
        assertEquals("conflict", flat.code());
        assertEquals("client_request_id", flat.field());

        Map<String, Object> multiMap = PaymosJson.getObject(pdBlock, "multi");
        Optional<PaymosProblemDetails> multiOpt =
                PaymosProblemDetails.parseStrict(PaymosJson.stringify(multiMap), 400);
        assertTrue(multiOpt.isPresent());
        PaymosProblemDetails multi = multiOpt.get();
        assertEquals(400, multi.status());
        assertEquals("validation_failed", multi.code());
        assertEquals(1, multi.errors().size());
        assertEquals("address", multi.errors().get(0).field());

        Map<String, Object> invoicesBlock = PaymosJson.getObject(vectors, "invoices");
        assertNotNull(invoicesBlock);
        for (String key : List.of("create_single_product", "create_multi_product", "legacy_without_products", "null_products")) {
            Map<String, Object> sample = PaymosJson.getObject(invoicesBlock, key);
            Map<String, Object> resp = PaymosJson.getObject(sample, "response");
            String paymentUrl = PaymosJson.getString(resp, "payment_url");
            assertTrue(PaymosCheckoutUrlValidator.isSafeCheckoutUrl(paymentUrl), "Expected valid payment_url: " + paymentUrl);
        }
    }
}
