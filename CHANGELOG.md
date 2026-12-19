# Changelog

All notable changes to this ZAP add-on will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.1] - 2026-12-19

### Changed
- Updated add-on manifest description, JAR metadata, documentation, and Javadoc comments to use canonical "ZAP" naming.

## [1.0.0] - 2026-12-19

### Added
- `ExtensionPaymos` ZAP add-on entry point with Apache-2.0 licensing, i18n message bundle, and integrated JavaHelp documentation.
- Passive scan rule `PaymosCredentialLeakScanRule` (plugin ID `109101`) with bounded, linear-time O(n) scanning for leaked Paymos secrets, exposed `Authorization: HMAC-SHA256` headers in responses, and live merchant keys in browser assets, emitting masked evidence so ZAP reports never leak credentials.
- Passive scan rule `PaymosIntegrationHygieneScanRule` (plugin ID `109102`) detecting cleartext or non-canonical Paymos API hosts, non-canonical or malformed `X-Webhook-Signature` headers, unsafe Hosted Checkout URLs, and missing security headers or stack-trace disclosures on RFC 9457 `application/problem+json` error responses.
- Zero-dependency `io.paymos.zap.core` engine (`PaymosCatalog`, `PaymosSigner`, `PaymosWebhookVerifier`, `PaymosCheckoutUrlValidator`, `PaymosRedactor`, `PaymosProblemDetails`, `PaymosJson`) passing all 20/20 official Paymos conformance vectors.
