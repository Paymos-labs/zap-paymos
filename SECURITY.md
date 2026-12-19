# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.x` | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability in `zap-paymos` (for example, a false negative in credential leak detection, an unmasked credential in an alert evidence field, or a parser/DoS bug), please report it privately rather than opening a public issue:

- Email: `security@paymos.io` (or `support@paymos.io`)
- Maintainer: Alex Volkov (`alex@paymos.io`), Paymos Labs

Please include:

1. Affected version of `zap-paymos` and OWASP ZAP.
2. Minimal synthetic HTTP message reproduction steps (never send live production merchant keys or signing secrets).
3. Impact assessment and suggested remediation if available.

## Design Guarantees

- **Zero credential leakage in ZAP alerts:** All matched keys, signing secrets, webhook secrets, and `HMAC-SHA256` tokens are masked via `PaymosRedactor` before alert construction. Raw matched secrets are never placed into ZAP `evidence`, `otherInfo`, `param`, or `description` fields.
- **Bounded linear-time O(n) scanning:** Both passive scan rules enforce a strict body scan cap (1 MiB) and use character-level linear-time scanners with zero backtracking regular expressions.
- **Constant-time webhook verification:** `PaymosWebhookVerifier` verifies every `(secret, v1)` candidate pair using `MessageDigest.isEqual` with zero early exit and strict replay-window checks.
- **Strict URL allowlisting:** `PaymosCheckoutUrlValidator` permits only canonical `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` URLs and rejects query strings, fragments, percent escapes, path traversal, explicit ports, trailing dots, userinfo, and control characters.

For Paymos Merchant API security documentation, see [Paymos Overview](https://paymos.io/docs/overview), [Webhook Verification](https://paymos.io/docs/webhooks/verify), [Error Codes](https://paymos.io/docs/errors/codes), and [Privacy Policy](https://paymos.io/privacy).
