# Paymos Security Scanner — OWASP ZAP Add-on

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Java 17+](https://img.shields.io/badge/Java-17%20%7C%2021-orange.svg)](https://adoptium.net/)
[![ZAP 2.16+](https://img.shields.io/badge/OWASP%20ZAP-2.16%2B-informational.svg)](https://www.zaproxy.org/)

Official OWASP ZAP passive security scanner add-on (`paymos`, package `io.paymos.zap`) for auditing web applications, APIs, checkout redirects, and webhook endpoints that integrate with [Paymos](https://paymos.io).

## About Paymos

[Paymos](https://paymos.io) is a custodial crypto payment processor with unified double-entry merchant balances per asset. It accepts 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`; 2 invoice decimal places) and gold-backed `XAUT` (6 invoice decimal places) across 13 mainnet deposit networks (11 withdrawal networks; `NEAR` and `SUI` are deposit-only), supports invoicing in 45 ISO 4217 fiat currencies or supported crypto assets, offers self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up, and charges a 1.0% standard incoming processing fee (down to 0.3% on request for high-volume merchants) with 0% Paymos withdrawal commission (disclosed network fee only).

All Sandbox and Production API requests share a single canonical host (`https://api.paymos.io`), authenticated with `Authorization: HMAC-SHA256 {api_key}:{base64}` and `X-Request-Timestamp: {unix_seconds}`. Webhooks are authenticated exclusively via `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}`).

## Passive Scan Rules

### 1. Paymos Credential & Signing Secret Exposure (`109101` — `PaymosCredentialLeakScanRule`)

Scans intercepted HTTP requests and responses (headers, URIs, and bounded 1 MiB text/HTML/JS/JSON/XML/SVG/CSS bodies, including JSON-escaped `\/` and single-pass URL-encoded tokens, while skipping binary payloads) using a provably linear-time O(n) character scanner (zero backtracking regexes):

- **Signing & Webhook Secrets (`109101-1` / `109101-2`):** Detects exposed `sk_live_*`, `rs_live_*`, `whsec_*` (High risk) and `sk_test_*`, `rs_test_*` (Medium risk) in HTTP requests and responses while ignoring already-masked placeholders (`sk_live_****`, `whsec_****`).
- **Exposed `Authorization: HMAC-SHA256` Signatures (`109101-3`):** Detects signed Paymos `HMAC-SHA256 {key}:{signature}` tokens reflected or leaked in HTTP responses (High risk).
- **Live Merchant Keys (`109101-4` / `109101-5`):** Detects live Payout keys (`rk_live_*`, High risk) and live Payment keys (`pk_live_*`, Medium risk) in client-facing responses or request query strings, while allowing public widget keys (`wgt_*`) and canonical `Authorization: HMAC-SHA256` headers to `https://api.paymos.io`.
- **Masked Evidence Only:** Raw matched secrets are never copied into ZAP alert `evidence`, `description`, `param`, or `otherInfo` fields so exported ZAP reports never leak credentials.

### 2. Paymos Integration Security Hygiene (`109102` — `PaymosIntegrationHygieneScanRule`)

Audits outgoing requests and incoming responses across 10 distinct alert sub-types (`109102-1` through `109102-10`):

- **Cleartext HTTP, Non-Canonical Hosts, and Non-Canonical Paths (`109102-1`..`109102-3`):** Flags cleartext `http://` traffic or embedded URLs targeting Paymos domains, non-canonical `*.paymos.io` subdomains or trailing-dot hostnames (all environments share `https://api.paymos.io`), and non-canonical API paths instead of `/v1/...` (for example `GET /v1/time`).
- **Webhook Signature, Auth Scheme, and Timestamp Hygiene (`109102-4`..`109102-7`):** Detects legacy custom webhook/auth headers, non-`HMAC-SHA256` `Authorization` schemes on `api.paymos.io`, duplicate or malformed `X-Webhook-Signature` headers on Paymos webhook requests, and missing, duplicate, or invalid `X-Request-Timestamp` headers.
- **Unsafe Hosted Checkout URLs (`109102-8`):** Validates outgoing Hosted Checkout requests, multi-value `Location`/`Refresh` redirect headers, and response links (including JSON-escaped URLs) against the strict allowlist (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`), flagging query parameters (`?`), fragments (`#`), percent escapes (`%`), path traversal (`..`), explicit ports (`:443`), trailing dots, userinfo (`@`), control characters, or cleartext `http://`.
- **Paymos-Scoped RFC 9457 Error Hygiene & Stack Trace Disclosure (`109102-9`..`109102-10`):** Audits Paymos-related `application/problem+json` error responses for missing `X-Content-Type-Options: nosniff` and exact `Cache-Control: no-store` directives across all header values, and flags raw Java, Node.js/JS, .NET, Python, or PHP stack traces disclosed by Paymos webhook or error endpoints.

## Core Cryptographic & Conformance Engine (`io.paymos.zap.core`)

Zero-dependency Java 17 utilities verified against all **20/20** official Paymos conformance vectors (`src/test/resources/contract.json`):

- `PaymosCatalog` — Canonical host, headers, 4 stablecoins + gold-backed `XAUT`, 13 deposit / 11 withdrawal networks, 45 ISO 4217 fiats (`0`, `2`, and `3` decimal places), 9 `InvoiceStatus` values, 18 webhook event types, and error categories.
- `PaymosSigner` — Canonical `Authorization: HMAC-SHA256` and `X-Request-Timestamp` signer with RFC 3986 encode-before-sort query canonicalization and empty body hash `""` (never `sha256("")`).
- `PaymosWebhookVerifier` — Constant-time `X-Webhook-Signature` verifier evaluating every `(secret, v1)` pair with zero early exit, dual-secret rotation, replay tolerance, and future-skew protection.
- `PaymosCheckoutUrlValidator` — Fail-closed allowlist validator for canonical Hosted Checkout URLs and API paths.
- `PaymosRedactor` — Linear-time O(n) secret redactor, key classifier, key masker, and ANSI/control-character scrubber.
- `PaymosProblemDetails` — Strict RFC 9457 `ProblemDetails` parser, validator, and serializer (`application/problem+json; charset=utf-8`).

## Building & Testing

Requires Java 17 or Java 21:

```bash
./gradlew check jarZapAddOn
```

The assembled `.zap` add-on archive (containing `ZapAddOn.xml`, compiled classes, `Messages.properties`, and indexed JavaHelp documentation) is written to:

```text
build/zapAddOn/bin/paymos-beta-1.0.0.zap
```

Install in OWASP ZAP Desktop via **File → Load Add-on File...** and select the `.zap` archive.

## Documentation & Links

- [Paymos API Overview](https://paymos.io/docs/overview)
- [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [RFC 9457 Error Codes](https://paymos.io/docs/errors/codes)
- [Sandbox Testing Guide](https://paymos.io/docs/testing)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Pricing](https://paymos.io/pricing)
- [Privacy Policy](https://paymos.io/privacy)
- [Source Repository](https://github.com/Paymos-labs/zap-paymos)

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Copyright 2026 Paymos Labs.
