# KeenSafe API Security Lab

**Group 4 - API Security Ecosystem**

This repository contains an intentionally vulnerable API ecosystem developed from scratch for the KeenSafe Cyber Range project, designed to demonstrate OWASP API Top 10 vulnerabilities with vulnerable and secure implementation pairs.

## Tech Stack
- Backend: FastAPI (Python)
- Database: PostgreSQL
- Containerization: Docker & Docker Compose
- Auth: OAuth 2.0 / JWT

## Vulnerability Scope & Endpoints

1. **BOLA & Excessive Data Exposure (API1)**
   - Vulnerable: `GET /api/v1/users/{target_id}/vulnerable`
   - Secure: `GET /api/v1/users/{target_id}/secure`
   - Description: Accessing sensitive data and testing object-level authorization flaws without proper checks.

2. **BFLA - Broken Function Level Authorization (API5)**
   - Vulnerable: `GET /api/v1/admin/users/{target_id}/vulnerable`
   - Secure: `GET /api/v1/admin/users/{target_id}/secure`
   - Description: Restricting standard users from accessing administrative functions.

3. **Mass Assignment (API3)**
   - Vulnerable: `PUT /api/v1/users/{target_id}/vulnerable`
   - Secure: `PUT /api/v1/users/{target_id}/secure`
   - Description: Using Pydantic DTO whitelisting to prevent unauthorized parameter binding (e.g., privilege escalation via role modification).

4. **Unrestricted Resource Consumption / Rate Limiting (API4)**
   - Vulnerable: `POST /api/v1/auth/otp/vulnerable`
   - Secure: `POST /api/v1/auth/otp/secure`
   - Description: IP-based request tracking to protect against brute-force attacks with rate limiting responses.

5. **Server-Side Request Forgery - SSRF (API10)**
   - Vulnerable: `POST /api/v1/users/{target_id}/picture/vulnerable`
   - Secure: `POST /api/v1/users/{target_id}/picture/secure`
   - Description: URL scheme validation and internal IP blacklisting (localhost, 169.254.x.x) to prevent internal requests.

6. **Improper Inventory Management / Zombie API (API9)**
   - Vulnerable: `GET /api/v0/export/users`
   - Secure: `GET /api/v1/export/users/secure`
   - Description: Deprecated version management and role-based authorization enforcement on data exports.

7. **Security Misconfiguration / Verbose Errors (API8)**
   - Vulnerable: `GET /api/v1/calc/vulnerable`
   - Secure: `GET /api/v1/calc/secure`
   - Description: Suppressing stack traces and internal system details in error handling.

8. **Broken Authentication / JWT Signature Bypass (API2)**
   - Vulnerable: `GET /api/v1/auth/profile/vulnerable`
   - Secure: `GET /api/v1/auth/profile/secure`
   - Description: Exploiting missing signature verification in JWT tokens to escalate privileges, mitigated by strict cryptographic validation.

9. **Path Traversal / Local File Inclusion (LFI)**
   - Vulnerable: `GET /api/v1/files/download/vulnerable`
   - Secure: `GET /api/v1/files/download/secure`
   - Description: Reading sensitive internal files (e.g., /etc/passwd) by manipulating file paths, prevented by basename extraction and directory validation.

10. **Command Injection**
    - Vulnerable: `GET /api/v1/network/ping/vulnerable`
    - Secure: `GET /api/v1/network/ping/secure`
    - Description: Executing arbitrary OS commands via unsanitized inputs, mitigated by strict format validation and safe subprocess execution.

11. **SQL Injection (SQLi)**
    - Vulnerable: `GET /api/v1/search/users/vulnerable`
    - Secure: `GET /api/v1/search/users/secure`
    - Description: Exploiting unparameterized database queries to manipulate SQL execution, mitigated by using parameterized queries.

12. **Insecure Deserialization**
    - Vulnerable: `POST /api/v1/data/import/vulnerable`
    - Secure: `POST /api/v1/data/import/secure`
    - Description: Processing untrusted serialized objects (pickle/base64) leading to arbitrary execution, prevented by using safe data formats like JSON (Pydantic/Dict). *(Includes a helper endpoint at `/api/v1/data/helper/generate_payload` for robust payload generation).*

13. **Business Logic Flaw**
    - Vulnerable: `POST /api/v1/wallet/transfer/vulnerable`
    - Secure: `POST /api/v1/wallet/transfer/secure`
    - Description: Manipulating application logic by sending negative values to increase wallet balance, mitigated by strict business rule validation.

14. **Open Redirect**
    - Vulnerable: `GET /api/v1/auth/redirect/vulnerable`
    - Secure: `GET /api/v1/auth/redirect/secure`
    - Description: Redirecting users to arbitrary external domains, secured by enforcing a strict whitelist of allowed domains.

15. **Regex Denial of Service (ReDoS)**
    - Vulnerable: `POST /api/v1/regex/validate/vulnerable`
    - Secure: `POST /api/v1/regex/validate/secure`
    - Description: Locking server resources via complex, backtracking regular expressions, prevented by input length limits and optimized regex patterns.

## How to Run

Start the lab:
```bash
docker compose up --build