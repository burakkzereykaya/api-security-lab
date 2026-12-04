# KeenSafe API Security Lab

**Group 4 - API Security Ecosystem**

This repository contains an intentionally vulnerable API ecosystem developed from scratch for the KeenSafe Cyber Range project, designed to demonstrate OWASP API Top 10 vulnerabilities along with additional advanced security flaws, complete with vulnerable and secure implementation pairs.

## Tech Stack
- **Backend:** FastAPI (Python)
- **Database:** PostgreSQL
- **Containerization:** Docker & Docker Compose
- **Dependencies & Libraries:** Jinja2, python-multipart, PyJWT, SQLAlchemy, psycopg2-binary, requests

---

## Vulnerability Scope & Endpoints

### 1. BOLA & Excessive Data Exposure (API1)
- **Vulnerable:** `GET /api/v1/users/{target_id}/vulnerable`
- **Secure:** `GET /api/v1/users/{target_id}/secure`
- **Description:** Accessing sensitive data and testing object-level authorization flaws without proper checks.

### 2. BFLA - Broken Function Level Authorization (API5)
- **Vulnerable:** `GET /api/v1/admin/users/{target_id}/vulnerable`
- **Secure:** `GET /api/v1/admin/users/{target_id}/secure`
- **Description:** Restricting standard users from accessing administrative functions.

### 3. Mass Assignment (API3)
- **Vulnerable:** `PUT /api/v1/users/{target_id}/vulnerable`
- **Secure:** `PUT /api/v1/users/{target_id}/secure`
- **Description:** Using Pydantic DTO whitelisting to prevent unauthorized parameter binding (e.g., privilege escalation via role modification).

### 4. Unrestricted Resource Consumption / Rate Limiting (API4)
- **Vulnerable:** `POST /api/v1/auth/otp/vulnerable`
- **Secure:** `POST /api/v1/auth/otp/secure`
- **Description:** IP-based request tracking to protect against brute-force attacks with rate limiting responses.

### 5. Server-Side Request Forgery - SSRF (API10)
- **Vulnerable:** `POST /api/v1/users/{target_id}/picture/vulnerable`
- **Secure:** `POST /api/v1/users/{target_id}/picture/secure`
- **Description:** URL scheme validation and internal IP blacklisting (localhost, 169.254.x.x) to prevent internal requests.

### 6. Improper Inventory Management / Zombie API (API9)
- **Vulnerable:** `GET /api/v0/export/users`
- **Secure:** `GET /api/v1/export/users/secure`
- **Description:** Deprecated version management and role-based authorization enforcement on data exports.

### 7. Security Misconfiguration / Verbose Errors (API8)
- **Vulnerable:** `GET /api/v1/calc/vulnerable`
- **Secure:** `GET /api/v1/calc/secure`
- **Description:** Suppressing stack traces and internal system details in error handling.

### 8. Broken Authentication / JWT Signature Bypass (API2)
- **Vulnerable:** `GET /api/v1/auth/profile/vulnerable`
- **Secure:** `GET /api/v1/auth/profile/secure`
- **Description:** Exploiting missing signature verification in JWT tokens to escalate privileges, mitigated by strict cryptographic validation.

### 9. Path Traversal / Local File Inclusion (LFI)
- **Vulnerable:** `GET /api/v1/files/download/vulnerable`
- **Secure:** `GET /api/v1/files/download/secure`
- **Description:** Reading sensitive internal files (e.g., /etc/passwd) by manipulating file paths, prevented by basename extraction and directory validation.

### 10. Command Injection
- **Vulnerable:** `GET /api/v1/network/ping/vulnerable`
- **Secure:** `GET /api/v1/network/ping/secure`
- **Description:** Executing arbitrary OS commands via unsanitized inputs, mitigated by strict format validation and safe subprocess execution.

### 11. SQL Injection (SQLi)
- **Vulnerable:** `GET /api/v1/search/users/vulnerable`
- **Secure:** `GET /api/v1/search/users/secure`
- **Description:** Exploiting unparameterized database queries to manipulate SQL execution, mitigated by using parameterized queries.

### 12. Insecure Deserialization
- **Vulnerable:** `POST /api/v1/data/import/vulnerable`
- **Secure:** `POST /api/v1/data/import/secure`
- **Description:** Processing untrusted serialized objects (pickle/base64) leading to arbitrary execution, prevented by using safe data formats like JSON (Pydantic/Dict). (Includes a helper endpoint at `/api/v1/data/helper/generate_payload` for robust payload generation).

### 13. Business Logic Flaw
- **Vulnerable:** `POST /api/v1/wallet/transfer/vulnerable`
- **Secure:** `POST /api/v1/wallet/transfer/secure`
- **Description:** Manipulating application logic by sending negative values to increase wallet balance, mitigated by strict business rule validation.

### 14. Open Redirect
- **Vulnerable:** `GET /api/v1/auth/redirect/vulnerable`
- **Secure:** `GET /api/v1/auth/redirect/secure`
- **Description:** Redirecting users to arbitrary external domains, secured by enforcing a strict whitelist of allowed domains.

### 15. Regex Denial of Service (ReDoS)
- **Vulnerable:** `POST /api/v1/regex/validate/vulnerable`
- **Secure:** `POST /api/v1/regex/validate/secure`
- **Description:** Locking server resources via complex, backtracking regular expressions, prevented by input length limits and optimized regex patterns.

### 16. Server-Side Template Injection (SSTI)
- **Vulnerable:** `GET /api/v1/template/render/vulnerable`
- **Secure:** `GET /api/v1/template/render/secure`
- **Description:** Unsafe evaluation of template expressions using Jinja2 without proper sandboxing.

### 17. Race Condition (Concurrency Flaw)
- **Vulnerable:** `POST /api/v1/coupon/use/vulnerable`
- **Secure:** `POST /api/v1/coupon/use/secure`
- **Description:** Flaws caused by lack of synchronization during simultaneous state checks, mitigated by thread locks (`threading.Lock`).

### 18. HTTP Parameter Pollution (HPP)
- **Vulnerable:** `GET /api/v1/finance/balance/vulnerable`
- **Secure:** `GET /api/v1/finance/balance/secure`
- **Description:** Handling duplicate query parameters insecurely, mitigated by input validation and strict uniqueness checks.

### 19. CSV Injection (Formula Injection)
- **Vulnerable:** `GET /api/v1/export/csv/vulnerable`
- **Secure:** `GET /api/v1/export/csv/secure`
- **Description:** Injecting formula triggers (`=`, `+`, `-`, `@`) into exported spreadsheet values, neutralized with proper prefix escaping.

### 20. CORS Misconfiguration
- **Vulnerable:** `GET /api/v1/user/private-data/vulnerable`
- **Secure:** `GET /api/v1/user/private-data/secure`
- **Description:** Overly permissive wildcard CORS policies (`*`), restricted via trusted domain whitelisting.

### 21. Host Header Injection
- **Vulnerable:** `GET /api/v1/auth/reset-password/vulnerable`
- **Secure:** `GET /api/v1/auth/reset-password/secure`
- **Description:** Unverified incoming `Host` headers used for link generation, secured through strict domain whitelisting.

### 22. Unrestricted File Upload
- **Vulnerable:** `POST /api/v1/files/upload/vulnerable`
- **Secure:** `POST /api/v1/files/upload/secure`
- **Description:** Lack of extension and MIME type validation during file uploads, mitigated by strict file type whitelisting.

### 23. JWT Algorithm Confusion (None Algorithm)
- **Vulnerable:** `POST /api/v1/auth/verify/vulnerable`
- **Secure:** `POST /api/v1/auth/verify/secure`
- **Description:** Acceptance of unsigned or unconstrained JWT algorithms, secured by enforcing strict algorithm restrictions (e.g., HS256).

### 24. Insecure Randomness
- **Vulnerable:** `GET /api/v1/token/generate/vulnerable`
- **Secure:** `GET /api/v1/token/generate/secure`
- **Description:** Use of non-cryptographic random number generators (`random`), replaced by cryptographically secure generators (`secrets`).

### 25. XML External Entity (XXE) Injection
- **Vulnerable:** `POST /api/v1/xml/parse/vulnerable`
- **Secure:** `POST /api/v1/xml/parse/secure`
- **Description:** Processing untrusted XML containing external entity references, fully mitigated by enforcing safe JSON parsing schemas.

### 26. Broken Object Property Level Authorization (BOPLA)
- **Vulnerable:** `GET /api/v1/bopla/user/{user_id}/vulnerable`
- **Secure:** `GET /api/v1/bopla/user/{user_id}/secure`
- **Description:** Filtering sensitive object properties (such as internal tokens) on responses to prevent unauthorized property exposure.

### 27. Missing Security Headers
- **Vulnerable:** `GET /api/v1/headers/check/vulnerable`
- **Secure:** `GET /api/v1/headers/check/secure`
- **Description:** Enforcing protective HTTP response headers (`X-Content-Type-Options`, `X-Frame-Options`, `Cache-Control`).

### 28. Insufficient Audit Logging
- **Vulnerable:** `POST /api/v1/audit/settings/vulnerable`
- **Secure:** `POST /api/v1/audit/settings/secure`
- **Description:** Recording structured audit trail entries containing timestamp, actor, action, and value for sensitive configuration changes.

### 29. Unauthenticated Debug / Diagnostic Endpoint
- **Vulnerable:** `GET /api/v1/debug/env/vulnerable`
- **Secure:** `GET /api/v1/debug/env/secure`
- **Description:** Restricting diagnostic and environment endpoints behind explicit administrative key verification.

### 30. JWT Key Confusion (RS256 to HS256)
- **Vulnerable:** `POST /api/v1/auth/key-confusion/vulnerable`
- **Secure:** `POST /api/v1/auth/key-confusion/secure`
- **Description:** Enforcing strict algorithm validation to prevent key confusion attacks where a public/verification key is misused with symmetric algorithms.

### 31. GraphQL Introspection & Query Depth Bypass
- **Vulnerable:** `POST /api/v1/graphql/query/vulnerable`
- **Secure:** `POST /api/v1/graphql/query/secure`
- **Description:** Blocking `__schema`/`__type` introspection queries and enforcing nested query depth limits to prevent schema discovery and resource abuse.

### 32. WebSocket Unauthenticated Broadcast / Origin Bypass
- **Vulnerable:** `POST /api/v1/ws/events/vulnerable`
- **Secure:** `POST /api/v1/ws/events/secure`
- **Description:** Enforcing allowed `Origin` validation and `Bearer` token authentication before accepting event/connection requests.

### 33. OAuth 2.0 Missing PKCE (`code_challenge`)
- **Vulnerable:** `POST /api/v1/oauth/token/vulnerable`
- **Secure:** `POST /api/v1/oauth/token/secure`
- **Description:** Requiring and verifying `code_verifier` against the expected SHA-256 `code_challenge` during token exchange.

### 34. Sensitive Data Leakage in Logs (Insecure Logging)
- **Vulnerable:** `POST /api/v1/logging/session/vulnerable`
- **Secure:** `POST /api/v1/logging/session/secure`
- **Description:** Masking sensitive fields such as passwords and API keys before writing application and session log entries.

### 35. Nested Object / Deep Merge Override
- **Vulnerable:** `PATCH /api/v1/users/{target_id}/settings/vulnerable`
- **Secure:** `PATCH /api/v1/users/{target_id}/settings/secure`
- **Description:** The vulnerable endpoint recursively merges client input into nested settings, including protected security fields. The secure endpoint only applies allowlisted profile fields.

### 36. JWT Missing or Expired `exp` Claim
- **Vulnerable:** `POST /api/v1/jwt/exp/verify/vulnerable`
- **Secure:** `POST /api/v1/jwt/exp/verify/secure`
- **Description:** Demonstrates acceptance of tokens without `exp` or with an expired `exp`, then requires and validates the claim in the secure implementation. Both endpoints accept a `{"token":"..."}` JSON body signed with the lab's `WEAK_SECRET` and HS256.

### 37. Batch Endpoint BOLA
- **Vulnerable:** `POST /api/v1/batch/users/vulnerable`
- **Secure:** `POST /api/v1/batch/users/secure`
- **Description:** Both endpoints use the lab's `X-Authorization: Bearer <user_id>` identity simulation. The vulnerable batch endpoint does not check requested object ownership; the secure endpoint rejects a batch containing another user's ID.

### 38. Missing `Content-Type` Validation
- **Vulnerable:** `POST /api/v1/content-type/check/vulnerable`
- **Secure:** `POST /api/v1/content-type/check/secure`
- **Description:** The vulnerable endpoint parses JSON regardless of the request media type. The secure endpoint requires `Content-Type: application/json` and returns HTTP 415 otherwise.

### 39. Account / Reset Enumeration via Distinct Error Messages
- **Vulnerable:** `POST /api/v1/auth/reset/request/vulnerable`
- **Secure:** `POST /api/v1/auth/reset/request/secure`
- **Description:** The vulnerable endpoint returns different responses for registered and unknown email addresses. The secure endpoint always returns the same status and message. Seeded accounts are `admin@keensafe.local` and `burak@keensafe.local`.

### 40. Missing Webhook HMAC Signature Verification
- **Vulnerable:** `POST /api/v1/webhooks/events/vulnerable`
- **Secure:** `POST /api/v1/webhooks/events/secure`
- **Description:** The vulnerable endpoint accepts unsigned events. The secure endpoint validates `X-Webhook-Signature` as `sha256=<hex HMAC-SHA256>` using the demo secret `keensafe-demo-webhook-secret` over the exact raw request body.

### 41. JWT Issuer / Audience Validation Missing
- **Vulnerable:** `POST /api/v1/jwt/claims/verify/vulnerable`
- **Secure:** `POST /api/v1/jwt/claims/verify/secure`
- **Description:** The vulnerable verifier accepts a correctly signed token without checking `iss` or `aud`; the secure verifier requires the expected issuer and audience claims.

### 42. JWT Revocation / Logout Bypass
- **Vulnerable:** `POST /api/v1/jwt/session/verify/vulnerable`
- **Secure:** `POST /api/v1/jwt/session/verify/secure`
- **Description:** The vulnerable verifier accepts a token whose `jti` has been revoked. The secure verifier requires `jti` and rejects revoked IDs; the demo revoked ID is `revoked-demo-001`.

### 43. Password Reset Token Replay
- **Vulnerable:** `POST /api/v1/auth/reset/consume/vulnerable`
- **Secure:** `POST /api/v1/auth/reset/consume/secure`
- **Description:** The vulnerable endpoint accepts expired or already used reset tokens. The secure endpoint enforces expiry and consumes each token once. Demo tokens: `reset-replay-demo` and `reset-expired-demo`.

### 44. MFA Recovery Code Reuse
- **Vulnerable:** `POST /api/v1/auth/mfa/recovery/vulnerable`
- **Secure:** `POST /api/v1/auth/mfa/recovery/secure`
- **Description:** The vulnerable endpoint allows a recovery code to be replayed. The secure endpoint consumes the code after one successful use. Demo code: `RECOVERY-DEMO-002` for user 2.

### 45. Unbounded Pagination
- **Vulnerable:** `GET /api/v1/catalog/page/vulnerable?limit=...`
- **Secure:** `GET /api/v1/catalog/page/secure?limit=...`
- **Description:** The vulnerable endpoint accepts arbitrarily large page sizes. The secure endpoint restricts `limit` to 1–100; the vulnerable demo caps synthetic row creation at 500 to keep the lab safe to run.

### 46. Rate Limit Bypass via `X-Forwarded-For`
- **Vulnerable:** `POST /api/v1/auth/forwarded-limit/vulnerable`
- **Secure:** `POST /api/v1/auth/forwarded-limit/secure`
- **Description:** The vulnerable endpoint trusts the caller-controlled `X-Forwarded-For` value as the rate-limit key. The secure endpoint keys limits to the direct peer address; production deployments should trust forwarded headers only from configured proxies.

### 47. Missing Payment Idempotency
- **Vulnerable:** `POST /api/v1/payments/charge/vulnerable`
- **Secure:** `POST /api/v1/payments/charge/secure`
- **Description:** Repeating a charge request with the same idempotency key charges again on the vulnerable endpoint. The secure endpoint records processed keys and ignores duplicate retries.

### 48. API Key in Query String
- **Vulnerable:** `GET /api/v1/integrations/check/vulnerable?api_key=...`
- **Secure:** `GET /api/v1/integrations/check/secure` with `X-API-Key`
- **Description:** The vulnerable endpoint accepts credentials in URLs, where they can leak through history and logs. The secure endpoint reads the key from a request header. Demo key: `lab-demo-api-key`.

### 49. Password Change Without Reauthentication
- **Vulnerable:** `PUT /api/v1/users/{target_id}/password/vulnerable`
- **Secure:** `PUT /api/v1/users/{target_id}/password/secure`
- **Description:** The vulnerable endpoint changes the caller's password without checking the current password. The secure endpoint requires the current password as well as the lab's `X-Authorization: Bearer <user_id>` identity header.

### 50. HTTP Method Override Authorization Bypass
- **Vulnerable:** `POST /api/v1/admin/records/vulnerable`
- **Secure:** `POST /api/v1/admin/records/secure`
- **Description:** The vulnerable endpoint honors `X-HTTP-Method-Override: DELETE` without checking admin authorization. The secure endpoint rejects override headers and checks the caller's role.

### 51. OAuth `state` Validation Missing
- **Vulnerable:** `POST /api/v1/oauth/callback/vulnerable`
- **Secure:** `POST /api/v1/oauth/callback/secure`
- **Description:** The vulnerable callback accepts an authorization response without checking its state value. The secure endpoint requires the matching demo state `oauth-state-demo-001`.

### 52. Session Fixation
- **Vulnerable:** `POST /api/v1/auth/session/login/vulnerable`
- **Secure:** `POST /api/v1/auth/session/login/secure`
- **Description:** The vulnerable login preserves a caller-supplied pre-authentication session ID. The secure endpoint rotates the session ID after checking credentials.

### 53. Weak Password Policy
- **Vulnerable:** `POST /api/v1/auth/password-policy/vulnerable`
- **Secure:** `POST /api/v1/auth/password-policy/secure`
- **Description:** The vulnerable validator accepts trivial passwords. The secure validator requires at least 12 characters with mixed case, a digit, and a symbol.

### 54. Email Ownership Verification Missing
- **Vulnerable:** `PUT /api/v1/users/{target_id}/email/ownership/vulnerable`
- **Secure:** `PUT /api/v1/users/{target_id}/email/ownership/secure`
- **Description:** The vulnerable endpoint changes the signed-in user's email without proving control of the new address. The secure endpoint requires demo code `email-verify-demo-002`.

### 55. Old API Key Remains Valid After Rotation
- **Vulnerable:** `POST /api/v1/auth/api-key/rotate/vulnerable`
- **Secure:** `POST /api/v1/auth/api-key/rotate/secure`
- **Description:** The vulnerable rotation adds a new key but leaves the old key active. The secure endpoint replaces the active key set and invalidates the old key.

### 56. OAuth Authorization Code Replay
- **Vulnerable:** `POST /api/v1/oauth/exchange/vulnerable`
- **Secure:** `POST /api/v1/oauth/exchange/secure`
- **Description:** The vulnerable token exchange accepts a demo authorization code repeatedly. The secure endpoint consumes it after one exchange. Demo code: `oauth-code-demo-001`.

### 57. OAuth Scope Enforcement Missing
- **Vulnerable:** `POST /api/v1/oauth/reports/vulnerable`
- **Secure:** `POST /api/v1/oauth/reports/secure`
- **Description:** The vulnerable endpoint accepts any validly signed access token. The secure endpoint requires the `reports:export` scope.

### 58. Email Case-Normalization Bypass
- **Vulnerable:** `POST /api/v1/auth/register/email/vulnerable`
- **Secure:** `POST /api/v1/auth/register/email/secure`
- **Description:** The vulnerable registration check treats differently cased versions of an email as separate accounts. The secure endpoint trims and case-folds addresses before checking uniqueness.

### 59. Signed Webhook Replay
- **Vulnerable:** `POST /api/v1/webhooks/replay/vulnerable`
- **Secure:** `POST /api/v1/webhooks/replay/secure`
- **Description:** Both endpoints verify an HMAC, but the vulnerable endpoint accepts the same signed event repeatedly. The secure endpoint signs the timestamp and body, enforces a five-minute window, and rejects repeated `event_id` values. Demo secret: `keensafe-webhook-replay-demo-secret`.

### 60. GraphQL Batch Amplification
- **Vulnerable:** `POST /api/v1/graphql/batch/vulnerable`
- **Secure:** `POST /api/v1/graphql/batch/secure`
- **Description:** The vulnerable endpoint accepts arbitrarily large query batches. The secure endpoint limits each batch to 10 queries; the lab simulates resolver fan-out without running database queries.

### 61. NoSQL Operator Injection
- **Vulnerable:** `POST /api/v1/auth/nosql-login/vulnerable`
- **Secure:** `POST /api/v1/auth/nosql-login/secure`
- **Description:** A client-supplied `$ne` operator alters the vulnerable login filter. The secure endpoint only accepts a plain-text password value.

### 62. LDAP Filter Injection
- **Vulnerable:** `POST /api/v1/auth/directory-login/vulnerable`
- **Secure:** `POST /api/v1/auth/directory-login/secure`
- **Description:** The vulnerable directory-login simulation lets wildcard and filter characters change the lookup. The secure endpoint rejects LDAP filter metacharacters before matching credentials.

### 63. XPath Injection
- **Vulnerable:** `POST /api/v1/auth/xpath-login/vulnerable`
- **Secure:** `POST /api/v1/auth/xpath-login/secure`
- **Description:** The vulnerable XML-login simulation allows quote characters to alter the XPath predicate. The secure endpoint rejects XPath syntax in the username.

### 64. XML Entity Expansion Denial of Service
- **Vulnerable:** `POST /api/v1/xml/entity-expansion/vulnerable`
- **Secure:** `POST /api/v1/xml/entity-expansion/secure`
- **Description:** The vulnerable simulator accepts DTD entity declarations and reports their potential expansion. The secure endpoint rejects DTD/entity declarations without expanding them.

### 65. Missing Request Body Size Limit
- **Vulnerable:** `POST /api/v1/requests/body-size/vulnerable`
- **Secure:** `POST /api/v1/requests/body-size/secure`
- **Description:** The vulnerable endpoint accepts any request body size. The secure endpoint rejects bodies over 64 KiB with HTTP 413.

### 66. Missing Session Cookie Security Attributes
- **Vulnerable:** `GET /api/v1/session/cookie/vulnerable`
- **Secure:** `GET /api/v1/session/cookie/secure`
- **Description:** The vulnerable response omits `HttpOnly`, `Secure`, and `SameSite` cookie attributes. The secure response sets all three.

### 67. JWT `kid` Path Traversal
- **Vulnerable:** `POST /api/v1/jwt/kid/verify/vulnerable`
- **Secure:** `POST /api/v1/jwt/kid/verify/secure`
- **Description:** The vulnerable verifier resolves an untrusted `kid` through a simulated path-based key map. The secure verifier accepts only `primary.key`; no filesystem access occurs in the lab.

### 68. Inventory Overselling
- **Vulnerable:** `POST /api/v1/inventory/reserve/vulnerable`
- **Secure:** `POST /api/v1/inventory/reserve/secure`
- **Description:** The vulnerable endpoint reserves more units than the available stock. The secure endpoint rejects quantities that exceed inventory.

### 69. MFA Code Not Bound to User
- **Vulnerable:** `POST /api/v1/auth/mfa/verify-binding/vulnerable`
- **Secure:** `POST /api/v1/auth/mfa/verify-binding/secure`
- **Description:** The vulnerable endpoint accepts a valid MFA code for any requested user ID. The secure endpoint checks that the code belongs to that user.

### 70. TLS Certificate Validation Disabled
- **Vulnerable:** `POST /api/v1/outbound/tls/vulnerable`
- **Secure:** `POST /api/v1/outbound/tls/secure`
- **Description:** This no-network simulator shows an outbound client accepting an invalid certificate when verification is disabled. The secure endpoint rejects invalid certificate status.

### 71. JWT `nbf` Claim Validation Missing
- **Vulnerable:** `POST /api/v1/jwt/nbf/verify/vulnerable`
- **Secure:** `POST /api/v1/jwt/nbf/verify/secure`
- **Description:** The vulnerable verifier accepts a token before its `nbf` time. The secure verifier enforces the not-before claim.

### 72. JWT Maximum Age Not Enforced
- **Vulnerable:** `POST /api/v1/jwt/max-age/verify/vulnerable`
- **Secure:** `POST /api/v1/jwt/max-age/verify/secure`
- **Description:** The vulnerable verifier accepts an old token while its `exp` is still valid. The secure verifier requires `iat` and limits token age to five minutes.

### 73. OIDC Nonce Validation Missing
- **Vulnerable:** `POST /api/v1/oidc/id-token/vulnerable`
- **Secure:** `POST /api/v1/oidc/id-token/secure`
- **Description:** The vulnerable endpoint accepts an ID token without checking its nonce. The secure endpoint validates and consumes the expected demo nonce `oidc-nonce-demo-001` once.

### 74. OAuth Redirect URI Prefix Matching
- **Vulnerable:** `POST /api/v1/oauth/redirect/validate/vulnerable`
- **Secure:** `POST /api/v1/oauth/redirect/validate/secure`
- **Description:** The vulnerable callback validator accepts URI strings that merely start with the trusted URL. The secure endpoint requires an exact allowlist match.

### 75. SAML Assertion Signature Wrapping
- **Vulnerable:** `POST /api/v1/saml/assertion/vulnerable`
- **Secure:** `POST /api/v1/saml/assertion/secure`
- **Description:** The vulnerable simulation authenticates a subject from an assertion different from the signed subject. The secure endpoint binds the signed identity to the assertion.

### 76. WebSocket Message Authorization Missing
- **Vulnerable:** `POST /api/v1/ws/message/vulnerable`
- **Secure:** `POST /api/v1/ws/message/secure`
- **Description:** The vulnerable message handler checks identity but not room ownership or action permissions. The secure handler checks both for every message.

### 77. API Key Scope Not Enforced
- **Vulnerable:** `POST /api/v1/api-keys/action/vulnerable`
- **Secure:** `POST /api/v1/api-keys/action/secure`
- **Description:** The vulnerable endpoint accepts any valid API key for every action. The secure endpoint checks the key's action scopes.

### 78. Cache Poisoning via Unkeyed Header
- **Vulnerable:** `GET /api/v1/cache/profile/vulnerable`
- **Secure:** `GET /api/v1/cache/profile/secure`
- **Description:** The vulnerable cache uses a key that omits `X-Forwarded-Host`, allowing a supplied host to poison the cached profile link. The secure endpoint uses a fixed trusted host.

### 79. HTTP Request Smuggling Framing Ambiguity
- **Vulnerable:** `POST /api/v1/http/framing/vulnerable`
- **Secure:** `POST /api/v1/http/framing/secure`
- **Description:** The simulation accepts conflicting `Content-Length` and `Transfer-Encoding` metadata. The secure endpoint rejects the ambiguous framing; no raw proxy traffic is generated.

### 80. HTTP TRACE Method Enabled
- **Vulnerable:** `TRACE /api/v1/http/trace/vulnerable`
- **Secure:** `TRACE /api/v1/http/trace/secure`
- **Description:** The vulnerable endpoint reflects request headers, which can expose sensitive metadata. The secure endpoint returns HTTP 405.

### 81. MFA Downgrade via Client Flag
- **Vulnerable:** `POST /api/v1/auth/mfa/login/vulnerable`
- **Secure:** `POST /api/v1/auth/mfa/login/secure`
- **Description:** The vulnerable login trusts `skip_mfa` and skips the second factor. The secure endpoint always requires the user's bound MFA code.

### 82. External Account Linking Without Proof
- **Vulnerable:** `POST /api/v1/auth/accounts/link/vulnerable`
- **Secure:** `POST /api/v1/auth/accounts/link/secure`
- **Description:** The vulnerable endpoint links an external provider subject without proving control of it. The secure endpoint requires the one-use demo code `link-account-demo-002`.

### 83. JWT Token Type Confusion
- **Vulnerable:** `POST /api/v1/jwt/token-type/verify/vulnerable`
- **Secure:** `POST /api/v1/jwt/token-type/verify/secure`
- **Description:** The vulnerable endpoint accepts a signed ID token as an API access token. The secure endpoint requires `token_use: access_token`.

### 84. OAuth Client Secret Not Verified
- **Vulnerable:** `POST /api/v1/oauth/client-token/vulnerable`
- **Secure:** `POST /api/v1/oauth/client-token/secure`
- **Description:** The vulnerable token endpoint issues tokens based only on `client_id`. The secure endpoint verifies the client secret. Demo credentials: `keensafe-web` / `keensafe-web-secret-demo`.

### 85. SAML Audience Restriction Missing
- **Vulnerable:** `POST /api/v1/saml/audience/vulnerable`
- **Secure:** `POST /api/v1/saml/audience/secure`
- **Description:** The vulnerable endpoint accepts a signed assertion intended for another service. The secure endpoint checks the audience against `https://keensafe.local/saml`.

### 86. SAML Assertion Replay
- **Vulnerable:** `POST /api/v1/saml/replay/vulnerable`
- **Secure:** `POST /api/v1/saml/replay/secure`
- **Description:** The vulnerable endpoint accepts a valid assertion ID repeatedly. The secure endpoint records and rejects previously processed assertion IDs.

### 87. API Key Expiration Not Enforced
- **Vulnerable:** `POST /api/v1/api-keys/expiry/vulnerable`
- **Secure:** `POST /api/v1/api-keys/expiry/secure`
- **Description:** The vulnerable endpoint accepts expired keys. The secure endpoint checks the key's expiration timestamp. Demo keys: `expired-demo-api-key` and `active-demo-api-key`.

### 88. Discount Stacking Bypass
- **Vulnerable:** `POST /api/v1/orders/discounts/vulnerable`
- **Secure:** `POST /api/v1/orders/discounts/secure`
- **Description:** The vulnerable checkout applies the same discount code multiple times. The secure endpoint allows one valid code per order.

### 89. Client-Controlled Product Price
- **Vulnerable:** `POST /api/v1/orders/price/vulnerable`
- **Secure:** `POST /api/v1/orders/price/secure`
- **Description:** The vulnerable checkout calculates totals from the submitted unit price. The secure endpoint reads the price from the server-side catalog.

### 90. Referral Self-Claim / Bonus Farming
- **Vulnerable:** `POST /api/v1/referrals/claim/vulnerable`
- **Secure:** `POST /api/v1/referrals/claim/secure`
- **Description:** The vulnerable endpoint allows self-referrals and repeated bonus claims. The secure endpoint blocks both cases.

### 91. Password Reset Token Not Bound to Account
- **Vulnerable:** `POST /api/v1/auth/reset/for-user/vulnerable`
- **Secure:** `POST /api/v1/auth/reset/for-user/secure`
- **Description:** The vulnerable endpoint lets a valid reset token target another user ID. The secure endpoint checks that the token's email matches the target account and consumes the token.

### 92. OAuth Refresh Token Client Binding Missing
- **Vulnerable:** `POST /api/v1/oauth/refresh/vulnerable`
- **Secure:** `POST /api/v1/oauth/refresh/secure`
- **Description:** The vulnerable endpoint accepts a refresh token with any client ID. The secure endpoint verifies the token is bound to that client. Demo token: `refresh-demo-user-2`, bound to `keensafe-web`.

### 93. JWT Untrusted `jku` Key Source
- **Vulnerable:** `POST /api/v1/jwt/jku/verify/vulnerable`
- **Secure:** `POST /api/v1/jwt/jku/verify/secure`
- **Description:** The vulnerable verifier trusts an untrusted `jku` header URL mapped to an in-memory demo key. The secure verifier rejects external key URLs; it performs no network requests.

### 94. SAML Destination Validation Missing
- **Vulnerable:** `POST /api/v1/saml/destination/vulnerable`
- **Secure:** `POST /api/v1/saml/destination/secure`
- **Description:** The vulnerable endpoint accepts signed assertions for another destination. The secure endpoint requires `https://keensafe.local/saml/acs`.

### 95. Duplicate JSON Key Parser Differential
- **Vulnerable:** `POST /api/v1/json/duplicate-keys/vulnerable`
- **Secure:** `POST /api/v1/json/duplicate-keys/secure`
- **Description:** The vulnerable endpoint silently accepts duplicate object keys, whose meaning can differ between parsers. The secure endpoint rejects duplicate keys.

### 96. Zip Slip Archive Path Traversal
- **Vulnerable:** `POST /api/v1/archive/extract/vulnerable`
- **Secure:** `POST /api/v1/archive/extract/secure`
- **Description:** The vulnerable simulator resolves archive entry paths without checking the extraction root. The secure endpoint rejects traversal and absolute paths; neither route writes files to disk.

### 97. Webhook Event Type Authorization Missing
- **Vulnerable:** `POST /api/v1/webhooks/action/vulnerable`
- **Secure:** `POST /api/v1/webhooks/action/secure`
- **Description:** Both endpoints verify an HMAC, but the vulnerable endpoint accepts any signed event type. The secure endpoint allows only `invoice.paid` and `order.shipped`.

### 98. Public Object ACL Accepted
- **Vulnerable:** `POST /api/v1/storage/object/vulnerable`
- **Secure:** `POST /api/v1/storage/object/secure`
- **Description:** The vulnerable endpoint applies a client-requested `public-read` ACL. The secure endpoint keeps objects private and rejects public ACL values.

### 99. Unicode Username Homograph Registration
- **Vulnerable:** `POST /api/v1/auth/register/username/vulnerable`
- **Secure:** `POST /api/v1/auth/register/username/secure`
- **Description:** The vulnerable endpoint accepts visually confusable Unicode usernames such as a Cyrillic `а` in `аdmin`. The secure endpoint restricts names to an ASCII allowlist.

### 100. Gzip Decompression Bomb
- **Vulnerable:** `POST /api/v1/requests/gzip/vulnerable`
- **Secure:** `POST /api/v1/requests/gzip/secure`
- **Description:** The vulnerable endpoint decompresses gzip bodies without an output limit. The secure endpoint caps expanded data at 64 KiB.

### 101. JWT Critical Header Ignored
- **Vulnerable:** `POST /api/v1/jwt/critical/vulnerable`
- **Secure:** `POST /api/v1/jwt/critical/secure`
- **Description:** The vulnerable verifier ignores a JWT `crit` extension. The secure verifier rejects critical headers it does not explicitly process.

### 102. Cookie Domain Scope Too Broad
- **Vulnerable:** `GET /api/v1/session/cookie-domain/vulnerable`
- **Secure:** `GET /api/v1/session/cookie-domain/secure`
- **Description:** The vulnerable session cookie is scoped to `.keensafe.local`, including subdomains. The secure cookie is host-only.

### 103. GraphQL Fragment Depth Limit Bypass
- **Vulnerable:** `POST /api/v1/graphql/fragments/vulnerable`
- **Secure:** `POST /api/v1/graphql/fragments/secure`
- **Description:** The vulnerable depth check measures only the operation and misses nested fragment selections. The secure demonstration includes fragment definitions in its depth budget.

### 104. WebSocket Event Rate Limit Missing
- **Vulnerable:** `POST /api/v1/ws/rate/vulnerable`
- **Secure:** `POST /api/v1/ws/rate/secure`
- **Description:** The vulnerable simulated event ingress accepts unlimited messages per user. The secure route enforces a small per-user event limit.

### 105. Webhook Tenant Binding Missing
- **Vulnerable:** `POST /api/v1/webhooks/tenant/vulnerable`
- **Secure:** `POST /api/v1/webhooks/tenant/secure`
- **Description:** Both routes verify an HMAC using the tenant named in the header. The vulnerable route does not compare that tenant to the signed JSON body; the secure route does.

### 106. OAuth Device Polling Interval Missing
- **Vulnerable:** `POST /api/v1/oauth/device/poll/vulnerable`
- **Secure:** `POST /api/v1/oauth/device/poll/secure`
- **Description:** The vulnerable device authorization endpoint allows repeated immediate polls. The secure endpoint enforces a five-second interval.

### 107. SAML Response Not Bound to AuthnRequest
- **Vulnerable:** `POST /api/v1/saml/response-binding/vulnerable`
- **Secure:** `POST /api/v1/saml/response-binding/secure`
- **Description:** The vulnerable endpoint accepts a signed response without checking its `InResponseTo` value. The secure endpoint requires a known, unused request ID and consumes it once.

### 108. Magic Link Purpose Confusion
- **Vulnerable:** `POST /api/v1/auth/magic-link/vulnerable`
- **Secure:** `POST /api/v1/auth/magic-link/secure`
- **Description:** The vulnerable endpoint accepts a login link for any requested action. The secure endpoint matches the token purpose to the action and rejects replay.

### 109. API Key Environment Binding Missing
- **Vulnerable:** `POST /api/v1/api-keys/environment/vulnerable`
- **Secure:** `POST /api/v1/api-keys/environment/secure`
- **Description:** The vulnerable route accepts a valid key in any environment. The secure route checks its configured environment. Demo keys: `prod-only-demo-key` and `staging-demo-key`.

### 110. Password History Not Enforced
- **Vulnerable:** `PUT /api/v1/users/{target_id}/password-history/vulnerable`
- **Secure:** `PUT /api/v1/users/{target_id}/password-history/secure`
- **Description:** The vulnerable route allows reuse of a recent password. The secure route blocks passwords in its five-entry history. Demo user: `2` with `X-Authorization: Bearer 2`.

### 111. CSRF Token Not Bound to Session
- **Vulnerable:** `PUT /api/v1/users/{target_id}/email/csrf/vulnerable`
- **Secure:** `PUT /api/v1/users/{target_id}/email/csrf/secure`
- **Description:** The vulnerable endpoint accepts a static CSRF token across sessions. The secure endpoint derives and checks a token bound to the session cookie.

### 112. TOTP Code Replay
- **Vulnerable:** `POST /api/v1/auth/totp/vulnerable`
- **Secure:** `POST /api/v1/auth/totp/secure`
- **Description:** The vulnerable route accepts the same configured TOTP code more than once. The secure route rejects a code already used by that account. Demo code for user `2`: `654321`.

### 113. Private API Response Cacheable
- **Vulnerable:** `GET /api/v1/reports/private/cache/vulnerable`
- **Secure:** `GET /api/v1/reports/private/cache/secure`
- **Description:** The vulnerable endpoint marks authenticated account data as publicly cacheable. The secure endpoint sends `Cache-Control: private, no-store`.

### 114. Reflected XSS in HTML Report
- **Vulnerable:** `GET /api/v1/reports/export/html/vulnerable`
- **Secure:** `GET /api/v1/reports/export/html/secure`
- **Description:** The vulnerable HTML export inserts a display name without escaping. The secure endpoint HTML-escapes the value before rendering it.

### 115. OAuth Refresh Token Rotation Missing
- **Vulnerable:** `POST /api/v1/oauth/refresh-rotation/vulnerable`
- **Secure:** `POST /api/v1/oauth/refresh-rotation/secure`
- **Description:** The vulnerable endpoint leaves a successfully used refresh token active. The secure endpoint consumes it and issues a replacement, rejecting replay. Demo token: `refresh-rotation-demo`.

### 116. OAuth Authorization Code Client Binding Missing
- **Vulnerable:** `POST /api/v1/oauth/code/client/vulnerable`
- **Secure:** `POST /api/v1/oauth/code/client/secure`
- **Description:** The vulnerable endpoint exchanges a code for any submitted client ID. The secure endpoint checks the client to which the code was issued. Demo code is bound to `keensafe-mobile`.

### 117. CRLF Injection in Download Header
- **Vulnerable:** `GET /api/v1/reports/download/header/vulnerable`
- **Secure:** `GET /api/v1/reports/download/header/secure`
- **Description:** The vulnerable endpoint places a filename directly into `Content-Disposition`. The secure endpoint strips CR, LF, NUL, quotes, and backslashes before building the header.

### 118. Session Expiration Not Enforced
- **Vulnerable:** `POST /api/v1/sessions/validate/vulnerable`
- **Secure:** `POST /api/v1/sessions/validate/secure`
- **Description:** The vulnerable route accepts a known session after its expiry. The secure route checks the expiration timestamp. Demo tokens: `expired-session-demo` and `active-session-demo`.

### 119. Password Reset Token Leaked via Referer
- **Vulnerable:** `GET /api/v1/auth/reset/landing/vulnerable`
- **Secure:** `GET /api/v1/auth/reset/landing/secure`
- **Description:** The vulnerable reset page loads a third-party resource while allowing the full URL to be sent as a referrer. The secure page uses `Referrer-Policy: no-referrer` and loads no third-party resource.

### 120. OIDC `azp` Claim Not Validated
- **Vulnerable:** `POST /api/v1/oidc/authorized-party/vulnerable`
- **Secure:** `POST /api/v1/oidc/authorized-party/secure`
- **Description:** The vulnerable demonstration accepts a multi-audience ID token without matching its authorized-party claim to the client. The secure route validates `azp` for multiple audiences.

### 121. Password Reset OTP Brute Force
- **Vulnerable:** `POST /api/v1/auth/reset/otp/vulnerable`
- **Secure:** `POST /api/v1/auth/reset/otp/secure`
- **Description:** The vulnerable endpoint permits unlimited verification code guesses. The secure endpoint locks the demo challenge after three failed attempts. Demo code for `burak@keensafe.local`: `482910`.

### 122. GraphQL Persisted Query Hash Mismatch
- **Vulnerable:** `POST /api/v1/graphql/persisted-query/vulnerable`
- **Secure:** `POST /api/v1/graphql/persisted-query/secure`
- **Description:** The vulnerable endpoint trusts an allowlisted query hash but executes the separately supplied query text. The secure endpoint hashes the supplied text and requires an exact allowlist match.

### 123. OAuth PKCE `plain` Method Accepted
- **Vulnerable:** `POST /api/v1/oauth/pkce-method/vulnerable`
- **Secure:** `POST /api/v1/oauth/pkce-method/secure`
- **Description:** The vulnerable endpoint accepts a verifier sent in clear as a `plain` challenge. The secure endpoint requires the `S256` challenge method. Demo codes: `pkce-plain-demo` and `pkce-s256-demo`.

### 124. SAML Assertion Time Conditions Ignored
- **Vulnerable:** `POST /api/v1/saml/conditions/vulnerable`
- **Secure:** `POST /api/v1/saml/conditions/secure`
- **Description:** The vulnerable route checks only the signature flag and accepts expired or not-yet-valid assertions. The secure route validates `NotBefore` and `NotOnOrAfter` against the current time.

### 125. WebAuthn Origin Validation Missing
- **Vulnerable:** `POST /api/v1/auth/webauthn/origin/vulnerable`
- **Secure:** `POST /api/v1/auth/webauthn/origin/secure`
- **Description:** The vulnerable route accepts a valid-signature assertion without checking its origin or challenge. The secure route requires the registered origin and challenge.

### 126. Payment Refund State Transition Not Enforced
- **Vulnerable:** `POST /api/v1/payments/refund/vulnerable`
- **Secure:** `POST /api/v1/payments/refund/secure`
- **Description:** The vulnerable endpoint permits repeated refunds because it does not update or check payment state. The secure endpoint allows a refund only while the payment is captured. Demo payment: `payment-refund-demo` for user `2`.

### 127. OAuth Refresh Token Sender Binding Missing
- **Vulnerable:** `POST /api/v1/oauth/refresh-sender/vulnerable`
- **Secure:** `POST /api/v1/oauth/refresh-sender/secure`
- **Description:** The vulnerable endpoint accepts a stolen refresh token without proof from its bound client key. The secure endpoint checks the key thumbprint. Demo token: `refresh-sender-demo`; thumbprint: `device-key-thumbprint-demo`.

### 128. Uploaded File MIME and Content Mismatch
- **Vulnerable:** `POST /api/v1/uploads/content-type/vulnerable`
- **Secure:** `POST /api/v1/uploads/content-type/secure`
- **Description:** The vulnerable route trusts the declared MIME type. The secure route checks the filename extension and the uploaded file signature against the declared type.

### 129. Sensitive Image Metadata Not Removed
- **Vulnerable:** `POST /api/v1/images/metadata/vulnerable`
- **Secure:** `POST /api/v1/images/metadata/secure`
- **Description:** The vulnerable route retains GPS and camera serial metadata. The secure route removes these sensitive fields while preserving basic image dimensions.

### 130. Fast Unsalted Password Hash
- **Vulnerable:** `POST /api/v1/auth/password-hash/vulnerable`
- **Secure:** `POST /api/v1/auth/password-hash/secure`
- **Description:** The vulnerable route stores a fast, unsalted SHA-256 digest. The secure route uses PBKDF2-HMAC-SHA256 with a per-password random salt.

### 131. OAuth Device Approval Not Bound to User
- **Vulnerable:** `POST /api/v1/oauth/device/approve/vulnerable`
- **Secure:** `POST /api/v1/oauth/device/approve/secure`
- **Description:** The vulnerable route lets any authenticated user approve a device code. The secure route checks that the approving account matches the account bound to that code. Demo code: `device-approval-demo`, owned by user `2`.

### 132. DPoP Proof Not Bound to Request
- **Vulnerable:** `POST /api/v1/oauth/dpop/request/vulnerable`
- **Secure:** `POST /api/v1/oauth/dpop/request/secure`
- **Description:** The vulnerable route verifies only a simulated proof signature. The secure route also checks the DPoP `htm` method and `htu` URL against the protected request.

### 133. WebAuthn Signature Counter Rollback
- **Vulnerable:** `POST /api/v1/auth/webauthn/counter/vulnerable`
- **Secure:** `POST /api/v1/auth/webauthn/counter/secure`
- **Description:** The vulnerable route accepts a counter value that moved backwards. The secure route requires a strictly increasing counter. Demo credential: `credential-demo-user-2`, current counter `5`.

### 134. SAML NameID Format Not Enforced
- **Vulnerable:** `POST /api/v1/saml/nameid/vulnerable`
- **Secure:** `POST /api/v1/saml/nameid/secure`
- **Description:** The vulnerable route maps a signed subject without checking its NameID format. The secure route requires the configured email address format.

### 135. Unverified Reverse Proxy Identity Header
- **Vulnerable:** `GET /api/v1/proxy/identity/vulnerable`
- **Secure:** `GET /api/v1/proxy/identity/secure`
- **Description:** The vulnerable route trusts `X-Authenticated-User` without proof that a trusted proxy set it. The secure route verifies an HMAC signature over the identity header.

### 136. OAuth Authorization Response Issuer Mix-Up
- **Vulnerable:** `POST /api/v1/oauth/response-issuer/vulnerable`
- **Secure:** `POST /api/v1/oauth/response-issuer/secure`
- **Description:** The vulnerable route accepts a known code while ignoring the authorization response `iss`. The secure route binds the response to the expected issuer. Demo code: `oauth-issuer-code-demo`.

### 137. Floating-Point Monetary Rounding
- **Vulnerable:** `POST /api/v1/orders/monetary-rounding/vulnerable`
- **Secure:** `POST /api/v1/orders/monetary-rounding/secure`
- **Description:** The vulnerable route uses binary floating-point arithmetic for money. The secure route uses decimal arithmetic and rounds to cents.

### 138. GraphQL Mutation Accepted over GET
- **Vulnerable:** `GET /api/v1/graphql/get/vulnerable`
- **Secure:** `GET /api/v1/graphql/get/secure`
- **Description:** The vulnerable route executes state-changing GraphQL operations over GET, where browsers and caches may trigger them. The secure route rejects mutations over GET.

### 139. Reused CSP Nonce
- **Vulnerable:** `GET /api/v1/security/csp-nonce/vulnerable`
- **Secure:** `GET /api/v1/security/csp-nonce/secure`
- **Description:** The vulnerable HTML response reuses a static CSP nonce. The secure route creates a fresh unpredictable nonce and matches it in both the policy and script element.

### 140. Authorization Policy Fail-Open
- **Vulnerable:** `POST /api/v1/authorization/policy/vulnerable`
- **Secure:** `POST /api/v1/authorization/policy/secure`
- **Description:** The vulnerable route authorizes requests when its policy service is unavailable. The secure route fails closed and returns an error instead of granting access.

### 141. Stored XSS in Support Messages
- **Vulnerable:** `POST, GET /api/v1/support/messages/vulnerable`
- **Secure:** `POST, GET /api/v1/support/messages/secure`
- **Description:** The vulnerable support-message view renders stored text as HTML. The secure view HTML-escapes the stored content before rendering.

### 142. Clickjacking on Transfer Page
- **Vulnerable:** `GET /api/v1/account/transfer-page/vulnerable`
- **Secure:** `GET /api/v1/account/transfer-page/secure`
- **Description:** The vulnerable page can be embedded in a hostile frame. The secure page sets `X-Frame-Options: DENY` and CSP `frame-ancestors 'none'`.

### 143. MFA Push Number Matching Missing
- **Vulnerable:** `POST /api/v1/auth/mfa/push/vulnerable`
- **Secure:** `POST /api/v1/auth/mfa/push/secure`
- **Description:** The vulnerable route accepts an approval without matching the number shown on the login request. The secure route checks the displayed and entered numbers and consumes the challenge once. Demo challenge: `mfa-push-demo`, number `42`.

### 144. WebAuthn User Verification Flag Ignored
- **Vulnerable:** `POST /api/v1/auth/webauthn/user-verification/vulnerable`
- **Secure:** `POST /api/v1/auth/webauthn/user-verification/secure`
- **Description:** The vulnerable route accepts a valid signature even when the authenticator did not verify the user. The secure route requires the `user_verified` flag.

### 145. GraphQL Fragment Cycle Not Detected
- **Vulnerable:** `POST /api/v1/graphql/fragments/cycle/vulnerable`
- **Secure:** `POST /api/v1/graphql/fragments/cycle/secure`
- **Description:** The vulnerable route accepts cyclic fragment references that can cause recursive expansion. The secure route rejects cycles and undefined fragment references.

### 146. HSTS Disabled by Zero Max-Age
- **Vulnerable:** `GET /api/v1/security/hsts/vulnerable`
- **Secure:** `GET /api/v1/security/hsts/secure`
- **Description:** The vulnerable response sends `Strict-Transport-Security: max-age=0`, disabling HSTS. The secure response uses a one-year max age with subdomains.

### 147. Disabled Account Still Authenticates
- **Vulnerable:** `POST /api/v1/auth/account-status/vulnerable`
- **Secure:** `POST /api/v1/auth/account-status/secure`
- **Description:** The vulnerable route accepts an existing account without checking whether it is enabled. The secure route rejects disabled accounts. Demo account `1` is disabled; account `2` is enabled.

### 148. OAuth Resource Owner Password Grant Enabled
- **Vulnerable:** `POST /api/v1/oauth/ropc/vulnerable`
- **Secure:** `POST /api/v1/oauth/ropc/secure`
- **Description:** The vulnerable token endpoint issues credentials through the legacy Resource Owner Password Credentials grant. The secure endpoint rejects this grant. Demo credentials: `burak` / `legacy-password-demo`.

### 149. CAPTCHA Verification Missing or Replayable
- **Vulnerable:** `POST /api/v1/auth/captcha/vulnerable`
- **Secure:** `POST /api/v1/auth/captcha/secure`
- **Description:** The vulnerable route ignores the CAPTCHA token. The secure route requires a valid, unused token and consumes it after successful verification. Demo token: `captcha-demo-valid`.

### 150. DPoP Access Token Hash (`ath`) Not Checked
- **Vulnerable:** `POST /api/v1/oauth/dpop/ath/vulnerable`
- **Secure:** `POST /api/v1/oauth/dpop/ath/secure`
- **Description:** The vulnerable route does not bind the proof to the presented access token. The secure route verifies the `ath` claim against the token hash. Demo token: `dpop-access-token-demo`.

---

## How to Run

1. Clone the repository and switch to your working branch:
   ```bash
   git checkout <YOUR_BRANCH>
   ```
2. Start the API and database:
   ```bash
   docker compose up --build
   ```
3. Open the interactive API documentation at `http://localhost:8000/docs`.
