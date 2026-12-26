# SafeVault

SafeVault is a secure ASP.NET Core 8 web application for managing user accounts and sensitive data. It was built and hardened with the help of Microsoft Copilot as part of the Coursera course *Security and Authentication*.

## Security features

| Area | Implementation |
|---|---|
| Input validation | `InputValidator` whitelists usernames (`^[A-Za-z0-9_]{3,30}$`), validates email format, rejects markup and enforces strong passwords |
| SQL injection prevention | Every query in `UserRepository` uses parameterized commands. `LIKE` wildcards are escaped, and no SQL is built from user input |
| XSS prevention | Output is HTML-encoded with `HtmlEncoder`, input containing markup is rejected, and a strict Content Security Policy is sent |
| Password storage | PBKDF2-SHA256 with 100,000 iterations and a unique random salt per user, compared in constant time |
| Authentication | Cookie authentication with `HttpOnly`, `SameSite=Strict` and a 30-minute sliding expiration. Generic error messages avoid revealing whether a username exists |
| Authorization (RBAC) | `user` and `admin` roles. The `AdminOnly` policy protects `/api/admin/users`, and new accounts are always created as `user` |
| Brute-force protection | Login is rate-limited to 5 attempts per minute per IP (`429 Too Many Requests`) |
| Security headers | `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options` and `Referrer-Policy` |
| Error handling | A global exception handler returns a generic message, so stack traces are never exposed |

## Vulnerabilities identified and fixes applied

| # | Vulnerability | Where it was found | Fix applied | How Copilot helped |
|---|---|---|---|---|
| 1 | SQL injection | Login and search queries built with string concatenation (`"... WHERE Username = '" + username + "'"`) | Rewrote every query with parameters (`@username`, `@pattern`) and escaped `LIKE` wildcards | Copilot flagged the concatenated queries, explained how `' OR '1'='1` bypasses login, and generated the parameterized versions |
| 2 | Cross-site scripting (XSS) | The form response echoed the username and email directly into HTML | Added whitelist validation, HTML-encoded all output and added a strict CSP header | Copilot pointed out that `<script>` input would run in the browser and suggested `HtmlEncoder` plus a CSP |
| 3 | Weak password storage | Passwords were stored with an unsalted hash | PBKDF2-SHA256 with a random salt, 100,000 iterations and constant-time comparison | Copilot recommended PBKDF2 over plain SHA-256 and `CryptographicOperations.FixedTimeEquals` to prevent timing attacks |
| 4 | Privilege escalation | The register endpoint accepted a `role` field from the client | Removed the field, so new users are always `user` and admins are seeded only from a secure environment variable | Copilot noticed that any user could register as `admin` |
| 5 | Missing authorization | Admin endpoints were reachable by any logged-in user | Added the `AdminOnly` policy with `RequireRole("admin")` | Copilot generated the policy and the RBAC tests |
| 6 | Brute-force attacks | Unlimited login attempts | Added a fixed-window rate limiter on `/api/auth/login` | Copilot suggested ASP.NET Core's built-in rate limiting middleware |
| 7 | Information leakage | Unhandled exceptions returned stack traces, and login errors revealed whether a username existed | Global exception handler with a generic message and the same `401` response for every failed login | Copilot identified the detailed error responses as a reconnaissance risk |

## Project structure

```
SafeVault/
├── src/SafeVault/
│   ├── Security/        InputValidator, PasswordHasher, AuthorizationSetup
│   ├── Data/            UserRepository (parameterized SQL)
│   ├── Endpoints/       Auth and user endpoints
│   ├── Models/          User, Roles, request records
│   ├── wwwroot/         index.html web form and styles
│   ├── database.sql     Users table schema
│   └── Program.cs       Authentication, RBAC, rate limiting, security headers
└── tests/SafeVault.Tests/
    ├── TestInputValidation.cs   SQL injection and XSS inputs
    ├── TestPasswordHasher.cs    Hashing, salting and verification
    ├── TestUserRepository.cs    SQL injection against a real SQLite database
    └── TestAuthorization.cs     RBAC policy checks
```

## API

| Method | Route | Access |
|---|---|---|
| POST | `/api/auth/register` | Public |
| POST | `/api/auth/login` | Public, rate-limited |
| POST | `/api/auth/logout` | Public |
| GET | `/api/users/me` | Logged-in users |
| GET | `/api/users/search?term=` | Logged-in users |
| GET | `/api/admin/users` | Admin only |
| POST | `/submit` | Web form at `/` |

## Run the app

Requires the [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0).

```bash
cd src/SafeVault
# Optional: create an admin account (PowerShell: $env:SAFEVAULT_ADMIN_PASSWORD="Adm1n!Secure")
export SAFEVAULT_ADMIN_PASSWORD='Adm1n!Secure'
dotnet run
```

Open `http://localhost:5100`. The admin password is read from an environment variable so no credentials are stored in the code.

## Run the tests

```bash
dotnet test
```

The 35 NUnit tests check SQL injection payloads (`' OR '1'='1`, `'; DROP TABLE Users;--`), XSS payloads (`<script>`, `onerror`), password hashing, and role-based access control.
