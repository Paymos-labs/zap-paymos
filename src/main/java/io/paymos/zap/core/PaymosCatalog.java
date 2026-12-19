package io.paymos.zap.core;

import java.math.BigDecimal;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Immutable Paymos Merchant API v1 constants, invoice lifecycle statuses, asset and network
 * catalogs, 45 ISO 4217 fiat currency minor units, and 18 canonical webhook event types.
 *
 * <p>Paymos is a custodial crypto payment processor with unified double-entry merchant balances
 * per asset. It accepts 4 stablecoins ({@code USDT}, {@code USDC}, {@code USD1}, {@code DAI};
 * 2 invoice decimal places) and gold-backed {@code XAUT} (6 invoice decimal places, strictly
 * separate from stablecoins) across 13 mainnet deposit networks (11 withdrawal networks;
 * {@code NEAR} and {@code SUI} are deposit-only), invoicing in 45 ISO 4217 fiat currencies or
 * supported crypto assets, with a 1.0% standard incoming processing fee (down to 0.3% on request
 * for high-volume merchants) and 0% Paymos withdrawal commission (disclosed network fee only).
 */
public final class PaymosCatalog {

    /** Single shared Merchant API origin for both Production and Sandbox (selected by API key prefix). */
    public static final String API_BASE_URL = "https://api.paymos.io";

    /** Canonical Merchant API hostname. */
    public static final String API_HOST = "api.paymos.io";

    /** Paymos Merchant Dashboard hostname. */
    public static final String DASHBOARD_HOST = "app.paymos.io";

    /** Paymos Merchant Dashboard URL. */
    public static final String DASHBOARD_URL = "https://app.paymos.io";

    /** Canonical hosted checkout hostname ({@code checkout.paymos.io}). */
    public static final String CHECKOUT_HOST = "checkout.paymos.io";

    /** Canonical short hosted checkout hostname ({@code pay.paymos.io}). */
    public static final String SHORT_CHECKOUT_HOST = "pay.paymos.io";

    /** Canonical hosted checkout URL prefix ({@code https://checkout.paymos.io/invoice/{invoice_id}}). */
    public static final String CHECKOUT_BASE_URL = "https://checkout.paymos.io/invoice/";

    /** Canonical short checkout URL prefix ({@code https://pay.paymos.io/i/{invoice_id}}). */
    public static final String SHORT_CHECKOUT_BASE_URL = "https://pay.paymos.io/i/";

    /** Official Paymos product homepage. */
    public static final String HOMEPAGE_URL = "https://paymos.io";

    /** Official Paymos API overview documentation URL. */
    public static final String OVERVIEW_DOCS_URL = "https://paymos.io/docs/overview";

    /** Official Paymos webhook signature verification documentation URL. */
    public static final String WEBHOOK_VERIFY_DOCS_URL = "https://paymos.io/docs/webhooks/verify";

    /** Official Paymos RFC 9457 error codes documentation URL. */
    public static final String ERROR_CODES_DOCS_URL = "https://paymos.io/docs/errors/codes";

    /** Official Paymos Sandbox testing documentation URL. */
    public static final String TESTING_DOCS_URL = "https://paymos.io/docs/testing";

    /** Official Paymos privacy policy URL. */
    public static final String PRIVACY_URL = "https://paymos.io/privacy";

    /** Canonical HTTP Authorization header name. */
    public static final String AUTHORIZATION_HEADER = "Authorization";

    /** Canonical Authorization scheme prefix ({@code HMAC-SHA256 {api_key}:{base64}}). */
    public static final String AUTHORIZATION_SCHEME_PREFIX = "HMAC-SHA256 ";

    /** Canonical request Unix timestamp HTTP header name. */
    public static final String REQUEST_TIMESTAMP_HEADER = "X-Request-Timestamp";

    /** Canonical webhook signature HTTP header name. */
    public static final String WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature";

    /** Add-on semantic version matching {@code gradle.properties}. */
    public static final String ADDON_VERSION = "1.0.0";

    /** Canonical User-Agent string for the Paymos OWASP ZAP add-on. */
    public static final String USER_AGENT = "paymos-zap/" + ADDON_VERSION;

    /** Maximum positive Unix timestamp in seconds accepted by request signing and webhooks (12 digits). */
    public static final long MAX_UNIX_TIMESTAMP = 999_999_999_999L;

    /** Default webhook replay protection tolerance window in seconds (5 minutes). */
    public static final long DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300L;

    /** Minimum allowed webhook replay tolerance window in seconds (strictly positive). */
    public static final long MIN_WEBHOOK_TOLERANCE_SECONDS = 1L;

    /** Maximum allowed webhook replay tolerance window in seconds (24 hours). */
    public static final long MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400L;

    /** Maximum accepted raw webhook payload size in bytes (1 MiB). */
    public static final int MAX_WEBHOOK_PAYLOAD_BYTES = 1024 * 1024;

    /** Maximum accepted {@code X-Webhook-Signature} header size in UTF-8 bytes. */
    public static final int MAX_WEBHOOK_HEADER_BYTES = 4096;

    /** Maximum RFC 9457 error body size in bytes (1 MiB). */
    public static final int MAX_PROBLEM_BODY_BYTES = 1024 * 1024;

    /** Standard incoming processing fee percentage. */
    public static final String STANDARD_INCOMING_FEE_PERCENT = "1.0";

    /** High-volume incoming processing fee percentage available on request. */
    public static final String HIGH_VOLUME_INCOMING_FEE_PERCENT = "0.3";

    /** Paymos withdrawal commission percentage (disclosed network fee only). */
    public static final String PAYMOS_WITHDRAWAL_COMMISSION_PERCENT = "0";

    /** Canonical positive decimal syntax rejecting leading zeros (for example {@code "010.00"}). */
    private static final Pattern STRICT_DECIMAL_PATTERN =
            Pattern.compile("\\A(?:0|[1-9]\\d{0,19})(?:\\.\\d{1,18})?\\z");

    /** Exact 9 canonical Paymos invoice lifecycle statuses. */
    public enum InvoiceStatus {
        AWAITING_CLIENT("awaiting_client", false, false),
        AWAITING_PAYMENT("awaiting_payment", false, false),
        CONFIRMING("confirming", false, false),
        UNDERPAID_WAITING("underpaid_waiting", false, false),
        PAID("paid", true, true),
        PAID_OVER("paid_over", true, true),
        UNDERPAID("underpaid", true, false),
        EXPIRED("expired", true, false),
        CANCELLED("cancelled", true, false);

        private final String wireValue;
        private final boolean terminal;
        private final boolean paid;

        InvoiceStatus(String wireValue, boolean terminal, boolean paid) {
            this.wireValue = wireValue;
            this.terminal = terminal;
            this.paid = paid;
        }

        public String wireValue() {
            return wireValue;
        }

        public boolean isTerminal() {
            return terminal;
        }

        public boolean isPaid() {
            return paid;
        }

        public static InvoiceStatus fromWireValue(String value) {
            if (value == null || PaymosRedactor.containsControlChar(value) || value.isBlank()) {
                return null;
            }
            String normalized = value.trim().toLowerCase(Locale.ROOT);
            for (InvoiceStatus status : values()) {
                if (status.wireValue.equals(normalized)) {
                    return status;
                }
            }
            return null;
        }
    }

    /** Supported Paymos settlement crypto asset metadata. */
    public record SupportedAsset(String symbol, String category, int invoiceDecimals, String description) {
        public SupportedAsset {
            Objects.requireNonNull(symbol, "symbol");
            Objects.requireNonNull(category, "category");
            Objects.requireNonNull(description, "description");
        }
    }

    /** Supported Paymos mainnet blockchain network metadata. */
    public record SupportedNetwork(
            String code,
            String displayName,
            boolean depositsEnabled,
            boolean withdrawalsEnabled
    ) {
        public SupportedNetwork {
            Objects.requireNonNull(code, "code");
            Objects.requireNonNull(displayName, "displayName");
        }
    }

    /** The 4 supported stablecoins (2 invoice decimal places). */
    public static final List<String> STABLECOINS = List.of("USDT", "USDC", "USD1", "DAI");

    /** The 1 supported gold-backed asset (6 invoice decimal places; strictly separate from stablecoins). */
    public static final List<String> GOLD_BACKED_ASSETS = List.of("XAUT");

    /** All 5 supported settlement assets: 4 stablecoins and 1 gold-backed asset ({@code XAUT}). */
    public static final List<SupportedAsset> SUPPORTED_ASSETS = List.of(
            new SupportedAsset("USDT", "Stablecoin", 2, "Tether USD stablecoin"),
            new SupportedAsset("USDC", "Stablecoin", 2, "USD Coin stablecoin"),
            new SupportedAsset("USD1", "Stablecoin", 2, "USD1 stablecoin"),
            new SupportedAsset("DAI", "Stablecoin", 2, "DAI stablecoin"),
            new SupportedAsset("XAUT", "Gold-backed asset", 6, "Tether Gold (gold-backed asset)")
    );

    /** Invoice decimal precision for each of the 5 supported crypto assets. */
    public static final Map<String, Integer> CRYPTO_ASSET_DECIMALS = Map.of(
            "USDT", 2,
            "USDC", 2,
            "USD1", 2,
            "DAI", 2,
            "XAUT", 6
    );

    /** All 13 supported mainnet deposit networks (11 withdrawal networks; {@code NEAR} and {@code SUI} are deposit-only). */
    public static final List<SupportedNetwork> SUPPORTED_NETWORKS = List.of(
            new SupportedNetwork("TRC20", "Tron", true, true),
            new SupportedNetwork("ERC20", "Ethereum", true, true),
            new SupportedNetwork("BEP20", "BNB Smart Chain", true, true),
            new SupportedNetwork("POLYGON", "Polygon", true, true),
            new SupportedNetwork("ARBITRUM", "Arbitrum", true, true),
            new SupportedNetwork("OPTIMISM", "Optimism", true, true),
            new SupportedNetwork("BASE", "Base", true, true),
            new SupportedNetwork("TON", "TON", true, true),
            new SupportedNetwork("AVAX", "Avalanche", true, true),
            new SupportedNetwork("SOL", "Solana", true, true),
            new SupportedNetwork("NEAR", "NEAR", true, false),
            new SupportedNetwork("SUI", "Sui", true, false),
            new SupportedNetwork("PLASMA", "Plasma", true, true)
    );

    /** Canonical wire codes of all 13 mainnet deposit networks. */
    public static final List<String> DEPOSIT_NETWORKS = List.of(
            "TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM",
            "BASE", "TON", "AVAX", "SOL", "NEAR", "SUI", "PLASMA"
    );

    /** Canonical wire codes of all 11 mainnet withdrawal networks. */
    public static final List<String> WITHDRAWAL_NETWORKS = List.of(
            "TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM",
            "BASE", "TON", "AVAX", "SOL", "PLASMA"
    );

    /** Deposit-only networks that do not support withdrawals ({@code NEAR} and {@code SUI}). */
    public static final List<String> DEPOSIT_ONLY_NETWORKS = List.of("NEAR", "SUI");

    /** All 45 supported ISO 4217 fiat invoicing currencies mapped to minor-unit decimal precision. */
    public static final Map<String, Integer> FIAT_CURRENCIES;

    static {
        Map<String, Integer> fiats = new LinkedHashMap<>();
        String[] twoDecimal = {
                "USD", "EUR", "GBP", "CHF", "CAD", "AUD", "NZD",
                "PLN", "CZK", "DKK", "SEK", "NOK", "HUF",
                "RUB", "UAH", "GEL",
                "CNY", "HKD", "INR", "IDR", "MYR", "PHP", "THB", "PKR", "SGD",
                "BRL", "MXN", "ARS",
                "TRY", "AED", "ILS", "NGN", "ZAR",
                "BDT", "BMD", "LKR", "MMK", "SAR", "TWD"
        };
        for (String code : twoDecimal) {
            fiats.put(code, 2);
        }
        for (String code : new String[]{"JPY", "KRW", "VND", "CLP"}) {
            fiats.put(code, 0);
        }
        for (String code : new String[]{"BHD", "KWD"}) {
            fiats.put(code, 3);
        }
        FIAT_CURRENCIES = Collections.unmodifiableMap(fiats);
    }

    /** Canonical invoice webhook event types (9). */
    public static final List<String> INVOICE_WEBHOOK_EVENTS = List.of(
            "invoice.awaiting_payment",
            "invoice.confirming",
            "invoice.underpaid_waiting",
            "invoice.paid",
            "invoice.paid_over",
            "invoice.underpaid",
            "invoice.expired",
            "invoice.cancelled",
            "invoice.paid_late"
    );

    /** Canonical withdrawal webhook event types (6). */
    public static final List<String> WITHDRAWAL_WEBHOOK_EVENTS = List.of(
            "withdrawal.created",
            "withdrawal.processing",
            "withdrawal.completed",
            "withdrawal.failed",
            "withdrawal.cancelled",
            "withdrawal.completion_rewound"
    );

    /** Canonical payment channel deposit webhook event types (3). */
    public static final List<String> PAYMENT_CHANNEL_WEBHOOK_EVENTS = List.of(
            "payment_channel.deposit.confirming",
            "payment_channel.deposit.reorged",
            "payment_channel.deposit.confirmed"
    );

    /** All 18 canonical Paymos webhook event types. */
    public static final List<String> WEBHOOK_EVENTS = List.of(
            "invoice.awaiting_payment",
            "invoice.confirming",
            "invoice.underpaid_waiting",
            "invoice.paid",
            "invoice.paid_over",
            "invoice.underpaid",
            "invoice.expired",
            "invoice.cancelled",
            "invoice.paid_late",
            "withdrawal.created",
            "withdrawal.processing",
            "withdrawal.completed",
            "withdrawal.failed",
            "withdrawal.cancelled",
            "withdrawal.completion_rewound",
            "payment_channel.deposit.confirming",
            "payment_channel.deposit.reorged",
            "payment_channel.deposit.confirmed"
    );

    /** Canonical HTTP status to contract error category mapping from {@code contract.json}. */
    public static final Map<Integer, String> HTTP_ERROR_CATEGORIES = Map.of(
            400, "validation",
            401, "authentication",
            403, "permission",
            404, "not_found",
            409, "conflict",
            410, "gone",
            429, "rate_limit",
            500, "server",
            503, "unavailable"
    );

    private static final Set<String> STABLECOIN_SET = Set.copyOf(STABLECOINS);
    private static final Set<String> GOLD_BACKED_SET = Set.copyOf(GOLD_BACKED_ASSETS);
    private static final Set<String> DEPOSIT_NETWORK_SET = Set.copyOf(DEPOSIT_NETWORKS);
    private static final Set<String> WITHDRAWAL_NETWORK_SET = Set.copyOf(WITHDRAWAL_NETWORKS);
    private static final Set<String> DEPOSIT_ONLY_NETWORK_SET = Set.copyOf(DEPOSIT_ONLY_NETWORKS);
    private static final Set<String> WEBHOOK_EVENT_SET = Set.copyOf(WEBHOOK_EVENTS);

    private PaymosCatalog() {
    }

    public static boolean isStablecoin(String symbol) {
        return symbol != null
                && !PaymosRedactor.containsControlChar(symbol)
                && STABLECOIN_SET.contains(symbol.trim().toUpperCase(Locale.ROOT));
    }

    public static boolean isGoldBackedAsset(String symbol) {
        return symbol != null
                && !PaymosRedactor.containsControlChar(symbol)
                && GOLD_BACKED_SET.contains(symbol.trim().toUpperCase(Locale.ROOT));
    }

    public static boolean isCryptoAsset(String symbol) {
        return symbol != null
                && !PaymosRedactor.containsControlChar(symbol)
                && CRYPTO_ASSET_DECIMALS.containsKey(symbol.trim().toUpperCase(Locale.ROOT));
    }

    public static boolean isFiatCurrency(String code) {
        return code != null
                && !PaymosRedactor.containsControlChar(code)
                && FIAT_CURRENCIES.containsKey(code.trim().toUpperCase(Locale.ROOT));
    }

    public static boolean isSupportedInvoiceCurrency(String code) {
        return isCryptoAsset(code) || isFiatCurrency(code);
    }

    public static int getCurrencyDecimals(String currency) {
        if (currency == null) {
            throw new IllegalArgumentException("Currency code is required.");
        }
        if (PaymosRedactor.containsControlChar(currency)) {
            throw new IllegalArgumentException("Currency code must not contain control characters.");
        }
        if (currency.isBlank()) {
            throw new IllegalArgumentException("Currency code is required.");
        }
        String normalized = currency.trim().toUpperCase(Locale.ROOT);
        Integer crypto = CRYPTO_ASSET_DECIMALS.get(normalized);
        if (crypto != null) {
            return crypto;
        }
        Integer fiat = FIAT_CURRENCIES.get(normalized);
        if (fiat != null) {
            return fiat;
        }
        throw new IllegalArgumentException("Unsupported Paymos currency.");
    }

    public static String validateInvoiceAmount(String rawAmount, String currency) {
        int maxDecimals = getCurrencyDecimals(currency);
        if (rawAmount == null) {
            throw new IllegalArgumentException("Invoice amount is required.");
        }
        if (PaymosRedactor.containsControlChar(rawAmount)) {
            throw new IllegalArgumentException("Invoice amount must not contain control characters.");
        }
        if (rawAmount.isBlank()) {
            throw new IllegalArgumentException("Invoice amount is required.");
        }
        String trimmed = rawAmount.trim();
        if (!STRICT_DECIMAL_PATTERN.matcher(trimmed).matches()) {
            throw new IllegalArgumentException(
                    "Amount must be a canonical positive decimal number without leading zeros (for example 10.00).");
        }
        int dot = trimmed.indexOf('.');
        int decimals = dot < 0 ? 0 : trimmed.length() - dot - 1;
        if (decimals > maxDecimals) {
            throw new IllegalArgumentException(
                    "Currency " + currency.trim().toUpperCase(Locale.ROOT)
                            + " supports at most " + maxDecimals + " decimal places.");
        }
        BigDecimal parsed = new BigDecimal(trimmed);
        if (parsed.compareTo(BigDecimal.ZERO) <= 0) {
            throw new IllegalArgumentException("Invoice amount must be greater than zero.");
        }
        return trimmed;
    }

    public static boolean isDepositNetwork(String network) {
        return network != null
                && !PaymosRedactor.containsControlChar(network)
                && DEPOSIT_NETWORK_SET.contains(network.trim().toUpperCase(Locale.ROOT));
    }

    public static boolean isWithdrawalNetwork(String network) {
        return network != null
                && !PaymosRedactor.containsControlChar(network)
                && WITHDRAWAL_NETWORK_SET.contains(network.trim().toUpperCase(Locale.ROOT));
    }

    public static boolean isDepositOnlyNetwork(String network) {
        return network != null
                && !PaymosRedactor.containsControlChar(network)
                && DEPOSIT_ONLY_NETWORK_SET.contains(network.trim().toUpperCase(Locale.ROOT));
    }

    public static boolean isWebhookEventType(String eventType) {
        return eventType != null
                && !PaymosRedactor.containsControlChar(eventType)
                && WEBHOOK_EVENT_SET.contains(eventType.trim());
    }

    public static String httpErrorCategory(int httpStatus) {
        return HTTP_ERROR_CATEGORIES.get(httpStatus);
    }
}
