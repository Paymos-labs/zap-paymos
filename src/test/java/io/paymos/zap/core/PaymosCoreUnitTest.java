package io.paymos.zap.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** Unit tests for {@code io.paymos.zap.core} catalog, URL validator, signer, webhook verifier, redactor, and ProblemDetails. */
class PaymosCoreUnitTest {

    @Test
    void catalogEnforcesExactPaymosAssetsNetworksFiatsStatusesAndEvents() {
        assertEquals(List.of("USDT", "USDC", "USD1", "DAI"), PaymosCatalog.STABLECOINS);
        assertEquals(List.of("XAUT"), PaymosCatalog.GOLD_BACKED_ASSETS);
        assertEquals(5, PaymosCatalog.SUPPORTED_ASSETS.size());
        assertTrue(PaymosCatalog.isStablecoin("USDT"));
        assertFalse(PaymosCatalog.isStablecoin("XAUT"));
        assertTrue(PaymosCatalog.isGoldBackedAsset("XAUT"));
        assertEquals(2, PaymosCatalog.getCurrencyDecimals("USDT"));
        assertEquals(6, PaymosCatalog.getCurrencyDecimals("XAUT"));

        assertEquals(13, PaymosCatalog.DEPOSIT_NETWORKS.size());
        assertEquals(11, PaymosCatalog.WITHDRAWAL_NETWORKS.size());
        assertEquals(List.of("NEAR", "SUI"), PaymosCatalog.DEPOSIT_ONLY_NETWORKS);
        assertTrue(PaymosCatalog.isDepositNetwork("NEAR"));
        assertFalse(PaymosCatalog.isWithdrawalNetwork("NEAR"));
        assertTrue(PaymosCatalog.isDepositOnlyNetwork("SUI"));

        assertEquals(45, PaymosCatalog.FIAT_CURRENCIES.size());
        assertEquals(0, PaymosCatalog.getCurrencyDecimals("JPY"));
        assertEquals(0, PaymosCatalog.getCurrencyDecimals("KRW"));
        assertEquals(0, PaymosCatalog.getCurrencyDecimals("VND"));
        assertEquals(0, PaymosCatalog.getCurrencyDecimals("CLP"));
        assertEquals(3, PaymosCatalog.getCurrencyDecimals("BHD"));
        assertEquals(3, PaymosCatalog.getCurrencyDecimals("KWD"));
        assertEquals(2, PaymosCatalog.getCurrencyDecimals("USD"));
        long twoDecimalCount = PaymosCatalog.FIAT_CURRENCIES.values().stream().filter(d -> d == 2).count();
        assertEquals(39, twoDecimalCount);

        assertEquals(9, PaymosCatalog.InvoiceStatus.values().length);
        assertEquals(18, PaymosCatalog.WEBHOOK_EVENTS.size());
        assertEquals("1.0", PaymosCatalog.STANDARD_INCOMING_FEE_PERCENT);
        assertEquals("0.3", PaymosCatalog.HIGH_VOLUME_INCOMING_FEE_PERCENT);
        assertEquals("0", PaymosCatalog.PAYMOS_WITHDRAWAL_COMMISSION_PERCENT);

        assertEquals("10.00", PaymosCatalog.validateInvoiceAmount("10.00", "USD"));
        assertEquals("1000", PaymosCatalog.validateInvoiceAmount("1000", "JPY"));
        assertEquals("1.125", PaymosCatalog.validateInvoiceAmount("1.125", "KWD"));
        assertEquals("0.123456", PaymosCatalog.validateInvoiceAmount("0.123456", "XAUT"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCatalog.validateInvoiceAmount("10.5", "JPY"));
        assertThrows(IllegalArgumentException.class, () -> PaymosCatalog.validateInvoiceAmount("010.00", "USD"));
    }

    @Test
    void checkoutUrlValidatorEnforcesStrictAllowlist() {
        assertTrue(PaymosCheckoutUrlValidator.isSafeCheckoutUrl("https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX"));
        assertTrue(PaymosCheckoutUrlValidator.isSafeCheckoutUrl("https://pay.paymos.io/i/inv_74BPZFhr9qy9Uz2fbRkdJX"));
        assertEquals(
                "https://checkout.paymos.io/invoice/inv_123",
                PaymosCheckoutUrlValidator.buildCheckoutUrl("inv_123")
        );

        List<String> rejected = List.of(
                "http://checkout.paymos.io/invoice/inv_123",
                "http://pay.paymos.io/i/inv_123",
                "https://checkout.paymos.io/invoice/inv_123?foo=bar",
                "https://checkout.paymos.io/invoice/inv_123#frag",
                "https://checkout.paymos.io?evil=1",
                "https://pay.paymos.io#frag",
                "https://checkout.paymos.io/invoice/inv_%31%32%33",
                "https://checkout.paymos.io/invoice/../inv_123",
                "https://checkout.paymos.io:443/invoice/inv_123",
                "https://checkout.paymos.io./invoice/inv_123",
                "https://checkout.paymos.io.",
                "https://user@checkout.paymos.io/invoice/inv_123",
                "https://checkout.paymos.io/invoice/inv_123\r\nX-Test: 1",
                "https://checkout.paymos.io/i/inv_123",
                "https://pay.paymos.io/invoice/inv_123",
                "https://evil.example/invoice/inv_123"
        );
        for (String url : rejected) {
            assertFalse(PaymosCheckoutUrlValidator.isSafeCheckoutUrl(url), "Must reject: " + url);
            assertTrue(PaymosCheckoutUrlValidator.diagnoseCheckoutUrl(url).isPresent(), "Must diagnose: " + url);
        }

        assertTrue(PaymosCheckoutUrlValidator.isPaymosApiOrigin("https://api.paymos.io"));
        String fabricatedHost = "https://" + "sand" + "box." + "paymos.io";
        assertFalse(PaymosCheckoutUrlValidator.isPaymosApiOrigin(fabricatedHost));
    }

    @Test
    void signerRejectsDisallowedDelimitersUnencodedEqualsLongMethodAndPaddedSecret() {
        // M7: Reject disallowed URI delimiters and backslash in canonicalizeQuery & validateFormattedQuery
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.canonicalizeQuery("?a=1<2"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.canonicalizeQuery("?a=1\\2"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.canonicalizeQuery("?a={1}"));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosSigner.stringToSign("1700000000", "GET", "/v1/invoices", "?a=1\\2", ""));
        // M7: Reject unencoded '=' in query value (must use %3D)
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.canonicalizeQuery("?cursor=abc=def"));
        assertEquals("?cursor=abc%3Ddef", PaymosSigner.canonicalizeQuery("?cursor=abc%3Ddef"));
        // M7: Cap HTTP method length <= 32
        assertThrows(IllegalArgumentException.class,
                () -> PaymosSigner.stringToSign("1700000000", "A".repeat(33), "/v1/time", "", ""));
        // M7: Reject leading/trailing whitespace on API secret
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRedactor.validateApiSecret(" " + ("sk_" + "test_secret")));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosRedactor.validateApiSecret(("sk_" + "test_secret") + " "));
        // Timestamp validator public
        assertTrue(PaymosSigner.isCanonicalPositiveTimestamp("1700000000"));
        assertFalse(PaymosSigner.isCanonicalPositiveTimestamp("01700000000"));
        assertFalse(PaymosSigner.isCanonicalPositiveTimestamp("0"));
        assertFalse(PaymosSigner.isCanonicalPositiveTimestamp("1000000000000"));
    }

    @Test
    void webhookVerifierSupportsDualSecretRotationAndRejectsSkew() {
        String primary = "wh" + "sec_primary_rotation_key_1";
        String previous = "wh" + "sec_previous_rotation_key_2";
        byte[] body = "{\"event_id\":\"evt_rot_1\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\"}}"
                .getBytes(StandardCharsets.UTF_8);

        String rotatedHeader = PaymosWebhookVerifier.generateRotatedHeader(primary, previous, body, 1700000000L);
        assertTrue(PaymosWebhookVerifier.isValidSignatureHeaderSyntax(rotatedHeader));

        PaymosWebhookVerifier.VerificationResult okPrimary =
                PaymosWebhookVerifier.verifyAndParseEnvelope(List.of(primary, previous), rotatedHeader, body, 1700000100L, 300L);
        assertTrue(okPrimary.valid());
        assertEquals(0, okPrimary.matchedSecretIndex());

        PaymosWebhookVerifier.VerificationResult okPrevious =
                PaymosWebhookVerifier.verifyAndParseEnvelope(List.of(previous), rotatedHeader, body, 1700000100L, 300L);
        assertTrue(okPrevious.valid());
        assertEquals(0, okPrevious.matchedSecretIndex());
        assertEquals(1, okPrevious.matchedSignatureIndex());

        PaymosWebhookVerifier.VerificationResult stale =
                PaymosWebhookVerifier.verify(List.of(primary), rotatedHeader, body, 1700000301L, 300L);
        assertFalse(stale.valid());
        assertEquals(PaymosWebhookVerifier.FailureReason.TIMESTAMP_SKEW, stale.reason());

        PaymosWebhookVerifier.VerificationResult future =
                PaymosWebhookVerifier.verify(List.of(primary), rotatedHeader, body, 1699999699L, 300L);
        assertFalse(future.valid());
        assertEquals(PaymosWebhookVerifier.FailureReason.TIMESTAMP_SKEW, future.reason());

        assertFalse(PaymosWebhookVerifier.isValidSignatureHeaderSyntax(
                "t=1700000000,v1=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
        assertFalse(PaymosWebhookVerifier.isValidSignatureHeaderSyntax(
                "t=1700000000,t=1700000000,v1=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    }

    @Test
    void redactorHandlesPercentEscapesUnderscoreV1SafeTruncateAndLinearTime() {
        String dynSecret = "sk_" + "live_" + "redactorFixture987654321";
        String dynWhsec = "wh" + "sec_" + "webhookFixture987654321";
        String dynKey = "pk_" + "live_" + "keyFixture123456";

        assertEquals("sk_" + "live_****", PaymosRedactor.maskKey(dynSecret));
        assertEquals("wh" + "sec_****", PaymosRedactor.maskKey(dynWhsec));
        assertEquals("pk_" + "live_****", PaymosRedactor.maskKey(dynKey));

        // H4: Percent-encoded credentials, percent-encoded HMAC tokens, and _v1=<hex>
        String encodedText = "url=HMAC-SHA256%20" + dynKey + "%3AAS%2Bpbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx%2Bdwak%3D&"
                + "s=" + ("sk%5Flive%5FPercentEncodedSecret9988") + "&sig_v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
        String redactedEncoded = PaymosRedactor.redact(encodedText);
        assertFalse(redactedEncoded.contains("keyFixture123456"));
        assertFalse(redactedEncoded.contains("PercentEncodedSecret9988"));
        assertFalse(redactedEncoded.contains("8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"));
        assertTrue(redactedEncoded.contains("sig_v1=[REDACTED]"));

        // H4: safeTruncate never splits [REDACTED] or UTF-16 surrogate pairs
        String withRedacted = "prefix [REDACTED] suffix";
        String truncated = PaymosRedactor.safeTruncate(withRedacted, 12);
        assertEquals("prefix ...", truncated);
        String withEmoji = "abc\uD83D\uDE80xyz";
        String truncatedEmoji = PaymosRedactor.safeTruncate(withEmoji, 4);
        assertFalse(PaymosRedactor.containsUnpairedSurrogate(truncatedEmoji));

        // Adversarial 512 KiB O(n) redaction
        String adversarial = ("HMAC-SHA256 " + "a".repeat(64) + " ").repeat(4000) + dynSecret;
        long startNs = System.nanoTime();
        String cleaned = PaymosRedactor.redact(adversarial);
        long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;
        assertFalse(cleaned.contains("redactorFixture987654321"));
        assertTrue(elapsedMs < 1500L, "Redactor took too long: " + elapsedMs + "ms");
    }

    @Test
    void problemDetailsRejectsNullsAndWrongTypedFields() {
        assertEquals("application/problem+json; charset=utf-8", PaymosProblemDetails.PROBLEM_JSON_MEDIA_TYPE);
        PaymosProblemDetails local = PaymosProblemDetails.localError(
                401, "invalid_signature", "Unauthorized", "Webhook signature verification failed.");
        assertEquals("https://paymos.io/docs/errors/codes#invalid_signature", local.type());
        String json = local.toJson();
        assertTrue(json.contains("\"status\":401"));
        assertTrue(PaymosProblemDetails.parseStrict(json, 401).isPresent());

        // L5: Compact ctor rejects null title/detail
        assertThrows(NullPointerException.class,
                () -> new PaymosProblemDetails("about:blank", null, 400, "Detail", "bad", null, null, List.of()));
        assertThrows(NullPointerException.class,
                () -> new PaymosProblemDetails("about:blank", "Title", 400, null, "bad", null, null, List.of()));

        // L5: parseStrictMap rejects wrong-typed title/detail/field/trace_id
        assertTrue(PaymosProblemDetails.parseStrictMap(
                Map.of("status", 400L, "title", 123L, "detail", "Bad"), 400).isEmpty());
        assertTrue(PaymosProblemDetails.parseStrictMap(
                Map.of("status", 400L, "title", "Bad", "detail", List.of("oops")), 400).isEmpty());
        assertTrue(PaymosProblemDetails.parseStrictMap(
                Map.of("status", 400L, "title", "Bad", "field", true), 400).isEmpty());
        assertTrue(PaymosProblemDetails.parseStrictMap(
                Map.of("status", 400L, "title", "Bad", "trace_id", 42L), 400).isEmpty());
    }
}
