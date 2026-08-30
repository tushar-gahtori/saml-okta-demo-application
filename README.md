# 🔐 SAML 2.0 Service Provider — Okta SSO Demo

![Java](https://img.shields.io/badge/Java-17-blue.svg)
![Spring Boot](https://img.shields.io/badge/Spring%20Boot-2.7.18-brightgreen.svg)
![Spring Security](https://img.shields.io/badge/Spring%20Security-SAML2-6DB33F.svg)
![OpenSAML](https://img.shields.io/badge/OpenSAML-4.0.1-orange.svg)
![Okta](https://img.shields.io/badge/IdP-Okta-007DC1.svg)
![H2](https://img.shields.io/badge/Database-H2-lightgrey.svg)
![License](https://img.shields.io/badge/License-MIT-yellow.svg)

A **fully working SAML 2.0 Service Provider (SP)** built with Spring Boot and Spring Security, federated against **Okta** as the Identity Provider (IdP). It implements the complete SP-initiated SSO flow, IdP-initiated Single Logout, Okta-group-to-Spring-role mapping, and role-based access control — the same pattern used by enterprise apps that hand off authentication to a corporate IdP.

---

## 📖 What Is This Project?

Most business applications don't own their own login form. In an enterprise, a user's identity lives in a central IdP — Okta, Azure AD, PingFederate — and every downstream application is expected to trust that IdP rather than manage its own username/password store. This is exactly the problem **SAML 2.0** solves: a standardized, XML-based protocol for one system (the IdP) to vouch for a user's identity to another system (the Service Provider), signed and verifiable, with no shared secret ever touching the browser.

This project **is** that Service Provider. It is not a toy — it implements the real mechanics that make SAML federation trustworthy in production:

- The SP **signs its own AuthnRequest** using an RSA key pair held in a PKCS12 keystore.
- It **verifies Okta's response signature** using the certificate published in Okta's metadata XML.
- It enforces the **NotBefore / NotOnOrAfter** assertion window and Audience restriction so a captured assertion can't be replayed later or against a different SP.
- It **maps Okta group membership** (`Admin`, `Manager`, everyone else) to Spring Security roles (`ROLE_ADMIN`, `ROLE_MANAGER`, `ROLE_USER`) so authorization decisions are driven entirely by the IdP.
- It supports **both SP-initiated and IdP-initiated Single Logout (SLO)**, so signing out actually terminates the session on both sides — not just locally.

The application flow:
- A user hits a protected page and is redirected to **Okta** to authenticate (SP-initiated login).
- Okta returns a signed **SAMLResponse**, which the SP validates before establishing a session.
- On first login, a local user record is created in H2 from the assertion's attributes; on every later login, roles are refreshed in case Okta group membership changed.
- Protected routes (`/admin/**`) are enforced both at the URL level and with method-level `@PreAuthorize`, and Thymeleaf templates conditionally render admin-only sections using `sec:authorize`.

---

## 🧩 Component Breakdown

**1. `SecurityConfig` — the filter chain**
Wires up `saml2Login()` and `saml2Logout()`, defines which URLs require which roles, and registers the `RelyingPartyRegistration` (the SP's identity — entity ID, signing/decryption credentials, and where to find the IdP's metadata). This is the single place that decides *who can reach what*.

**2. `SamlConfig` — credentials and role mapping**
Loads the SP's RSA private key and certificate out of `saml-keystore.p12` and exposes them as a `Saml2X509Credential` used for both **signing** outgoing AuthnRequests and **decrypting** encrypted assertions. Also defines the `GrantedAuthoritiesMapper`, which turns raw Okta group names into Spring's `ROLE_*` authorities.

**3. `SamlAuthSuccessHandler`**
Fires the moment Okta's assertion is validated. Logs the NameID, attributes, and granted authorities (useful for debugging attribute-statement mismatches), then hands off to `SamlUserService` to persist the user and populates the session before redirecting to `/dashboard`.

**4. `SamlUserService`**
Resolves an `AppUser` from the SAML principal — creating a new row on first login or refreshing roles and `lastLoginAt` on every subsequent one. Okta group values (`Admin`, `Manager`, anything else) are mapped to comma-separated `ROLE_*` strings and persisted to H2 via `UserRepository`.

**5. `SamlExceptionHandler`**
A `@ControllerAdvice` that catches `Saml2AuthenticationException` and translates Spring Security's SAML error codes (`invalid_signature`, `invalid_assertion`, `invalid_destination`, `subject_not_found`) into a human-readable message and an actionable suggestion, rendered on a dedicated error page instead of a raw stack trace.

**6. `AdminController`**
Two endpoints gated with `@PreAuthorize`: `/admin/dashboard` requires `ROLE_ADMIN`, `/admin/reports` accepts `ROLE_ADMIN` or `ROLE_MANAGER`. Backed by `AdminControllerTest`, which asserts unauthenticated users are redirected to `/login`, admins get 200, and regular users get 403.

**7. H2 in-memory database**
Stores the local `AppUser` shadow record (email, name, roles, first/last login timestamps). Recreated on every restart (`ddl-auto: create-drop`) — this is a demo, not a durable user store. The H2 console is exposed at `/h2-console` for inspecting persisted users during development.

---

## 🔄 End-to-End Workflow

### 🔑 Workflow 1: SP-Initiated Login

```
Browser
  │
  ▼
GET /dashboard  (protected route, no session yet)
  │
  ▼
Spring Security → redirects to /login
  │
  ▼
User clicks "Login with Okta"  →  GET /saml2/authenticate/okta
  │
  ▼
Saml2WebSsoAuthenticationRequestFilter
  │  Builds a SAML AuthnRequest
  │  Signs it with the SP's private key (saml-keystore.p12)
  │  Base64-encodes and redirects browser to Okta's SSO URL
  ▼
Okta
  │  User authenticates (credentials / MFA)
  │  Builds a signed SAMLResponse containing the assertion
  ▼
POST /login/saml2/sso/okta
  │
  ▼
Saml2WebSsoAuthenticationFilter
  │  Verifies Okta's signature using cert from okta-metadata.xml
  │  Checks NotBefore / NotOnOrAfter (assertion validity window)
  │  Checks Audience matches this SP's entity ID
  │  Extracts attributes: email, firstName, lastName, groups
  ▼
GrantedAuthoritiesMapper
  │  Maps Okta group names → ROLE_ADMIN / ROLE_MANAGER / ROLE_USER
  ▼
SamlAuthSuccessHandler
  │  Logs NameID, attributes, authorities
  │  SamlUserService.resolveUser() → creates or updates AppUser in H2
  │  Stores currentUser / userEmail / userRoles in HttpSession
  ▼
Redirect → /dashboard  (session established)
```

---

### 🚪 Workflow 2: Single Logout (SLO)

```
SP-initiated                              IdP-initiated
─────────────                              ─────────────
Browser: POST /logout                      Okta: sends LogoutRequest
  │  (CSRF token required)                   │  to /logout/saml2/slo
  ▼                                          ▼
Spring builds a signed                    Spring validates the request,
SAML LogoutRequest                        invalidates the local session
  │                                          │
  ▼                                          ▼
Redirect to Okta's SLO endpoint           Spring sends a signed
  │                                        LogoutResponse back to Okta
  ▼                                          │
Okta invalidates its own session            ▼
  │                                        Okta completes logout on its side
  ▼
Okta sends LogoutResponse back to
/logout/saml2/slo
  │
  ▼
Local session invalidated →
redirect to /login?logout
```

**Why both directions matter:** signing out of just the SP would leave the user still logged into Okta — clicking "Login with Okta" again would silently re-authenticate them without a credential prompt. True SLO tears down the session on both ends.

---

### 🛡️ Workflow 3: Role-Based Access Control

```
Request → /admin/dashboard
  │
  ▼
URL-level check (SecurityConfig)
  │  .antMatchers("/admin/**").hasRole("ADMIN")
  │  No ROLE_ADMIN → 403 before the controller is even reached
  ▼
Method-level check (AdminController)
  │  @PreAuthorize("hasRole('ADMIN')")
  │  Belt-and-braces — protects the method even if it's called
  │  from somewhere the URL matcher doesn't cover
  ▼
View-level check (dashboard.html)
  │  sec:authorize="hasRole('ADMIN')"
  │  Admin-only card is absent from the rendered HTML entirely
  │  for non-admins — not just hidden with CSS
  ▼
200 OK → admin.html rendered
```

Three independent layers, each enforced from the same source of truth: the roles derived from the Okta assertion.

---

## 🔍 Why This Architecture Matters

| Concern | How It's Addressed |
| :--- | :--- |
| A forged or tampered SAML response | Okta's signature is verified against the certificate in `okta-metadata.xml` before any attribute is trusted |
| A captured assertion replayed later | `NotBefore` / `NotOnOrAfter` timestamps reject stale assertions |
| An assertion intended for a different SP | Audience restriction check rejects mismatched entity IDs |
| Okta group membership changes | Roles are re-derived from the assertion and updated in H2 on every login, not just the first |
| User signs out but stays logged into Okta | `saml2Logout()` performs a real SP-initiated SLO round trip, not just a local session wipe |
| Non-admin reaching an admin page | Enforced at three independent layers: URL matcher, `@PreAuthorize`, and Thymeleaf `sec:authorize` |
| Debugging a failed handshake | `SamlExceptionHandler` maps each `Saml2Error` code to a specific, actionable suggestion instead of a stack trace |

---

## 🏗️ Architecture Diagram

```
Browser
   │
   ▼
Spring Boot SP (8443, TLS)
   │
   ├── SecurityConfig ──► RelyingPartyRegistration (entity ID, keys, IdP metadata)
   ├── SamlConfig ──────► Signing/decryption credential (saml-keystore.p12)
   ├── SamlAuthSuccessHandler ──► SamlUserService ──► UserRepository ──► H2 (in-memory)
   └── SamlExceptionHandler ──► error/saml-error.html
   │
   ▼
Okta (IdP) — SSO + SLO endpoints, signed assertions
```

---

## 🛠️ Tech Stack

| Layer | Technology |
| :--- | :--- |
| **Language** | Java 17 |
| **Framework** | Spring Boot 2.7.18 |
| **Security / SSO** | Spring Security SAML2 Service Provider + OpenSAML 4.0.1 |
| **Identity Provider** | Okta |
| **View layer** | Thymeleaf + thymeleaf-extras-springsecurity5 |
| **Persistence** | Spring Data JPA + H2 (in-memory) |
| **Credentials** | PKCS12 keystore (RSA signing/decryption key pair) |
| **Boilerplate** | Lombok |
| **Testing** | JUnit 5, Mockito, Spring Security Test |

> **Why Spring Boot 2.7 and not 3.x?** Spring Boot 3.x pulls in OpenSAML 4.1.1+, which isn't published on Maven Central and requires the unreliable Shibboleth repository. Spring Boot 2.7.18 resolves to OpenSAML 4.0.1, which *is* on Maven Central — so the project builds cleanly for anyone cloning it, with no extra repository configuration.

---

## 📦 What's In This Repository

| File / Folder | Purpose |
| :--- | :--- |
| `saml-okta-demo/src/main/java/.../config/` | `SecurityConfig` (filter chain, RP registration) and `SamlConfig` (credentials, role mapping) |
| `saml-okta-demo/src/main/java/.../controller/` | `HomeController` (login/dashboard) and `AdminController` (role-gated endpoints) |
| `saml-okta-demo/src/main/java/.../handler/` | `SamlAuthSuccessHandler` and `SamlExceptionHandler` |
| `saml-okta-demo/src/main/java/.../service/` | `SamlUserService` — resolves and persists users from the SAML principal |
| `saml-okta-demo/src/main/resources/templates/` | Thymeleaf views: `login.html`, `dashboard.html`, `admin.html`, `error/saml-error.html` |
| `saml-okta-demo/src/main/resources/application.yml` | Server/TLS, H2, and SAML relying-party configuration |
| `saml-okta-demo/src/main/resources/okta-metadata.xml` | Okta's IdP metadata (SSO/SLO endpoints, signing certificate) |
| `saml-okta-demo/src/main/resources/saml-keystore.p12` | SP's signing/decryption key pair |
| `java/.../controller/AdminControllerTest.java`, `java/.../service/SamlUserServiceTest.java` | Unit and MVC tests for access control and role resolution |

---

## ⚙️ Prerequisites

- **Java 17 (JDK)** — [Download Temurin JDK 17](https://adoptium.net/)
- **Maven 3.6+** — [Download here](https://maven.apache.org/download.cgi)
- **An Okta developer org** (free tier works) with a SAML 2.0 app integration configured
- A generated **PKCS12 keystore** for the SP's signing/decryption key pair (a self-signed one is sufficient for local testing)

> 💡 This is a demo SP wired against a specific Okta org's metadata. To run it against your own Okta tenant, you'll need to swap `okta-metadata.xml` for your org's metadata and update the Attribute Statements in Okta to emit `email`, `firstName`, `lastName`, and `groups`.

---

## 🚀 Running the Project

1. Clone this repository.
2. In your Okta admin console, create a **SAML 2.0** app integration with:
   - Single sign-on URL: `https://localhost:8443/login/saml2/sso/okta`
   - Audience URI (SP Entity ID): `https://localhost:8443/saml2/service-provider-metadata/okta`
   - Attribute Statements: `email`, `firstName`, `lastName`
   - Group Attribute Statements: `groups` (filter to the groups you want mapped, e.g. `Admin`, `Manager`)
3. Download your Okta app's metadata XML and replace `saml-okta-demo/src/main/resources/okta-metadata.xml` with it.
4. From the `saml-okta-demo/` directory, run:

```bash
mvn spring-boot:run
```

5. Visit `https://localhost:8443/login` and click **Login with Okta**. Your browser will likely warn about the self-signed TLS certificate — this is expected for local development.

---

## 🌐 Endpoints

| Endpoint | Access | Description |
| :--- | :--- | :--- |
| `/login` | Public | Login page with the "Login with Okta" link |
| `/saml2/authenticate/okta` | Public | Triggers the SP-initiated SAML AuthnRequest |
| `/login/saml2/sso/okta` | Public (IdP callback) | Receives and validates Okta's SAMLResponse |
| `/dashboard` | Authenticated | Shows the resolved SAML identity, roles, and session info |
| `/admin/dashboard` | `ROLE_ADMIN` | Admin-only page |
| `/admin/reports` | `ROLE_ADMIN` or `ROLE_MANAGER` | Reports page |
| `/logout` | Authenticated | Initiates SP-initiated Single Logout |
| `/logout/saml2/slo` | — | SLO request/response endpoint (SP- and IdP-initiated) |
| `/h2-console` | Public (dev only) | Inspect the in-memory `app_users` table |

---

## 🔧 Troubleshooting

**`invalid_signature` on login?**
Okta's signing certificate in `okta-metadata.xml` doesn't match what Okta is currently using. Re-download the metadata from your Okta app integration and replace the file.

**`invalid_assertion` (assertion expired)?**
Check for clock skew between your machine and Okta — the assertion's `NotOnOrAfter` window is tight (typically a few minutes).

**`invalid_destination`?**
The ACS URL registered in Okta must exactly match `https://localhost:8443/login/saml2/sso/okta`, including the scheme and port.

**`subject_not_found`?**
Set the Name ID format in your Okta app integration to **EmailAddress**.

**Groups aren't mapping to roles?**
Confirm the Okta app integration has a **Group Attribute Statement** named `groups` and that it isn't filtering out the groups you expect (`Admin`, `Manager`).

**Browser TLS warning on `https://localhost:8443`?**
Expected — the bundled keystore is self-signed. Accept the risk to proceed for local development, or replace it with a certificate trusted by your machine.

---

## 📜 License

This project is licensed under the **MIT License**.

```
MIT License

Copyright (c) 2026 tushar-gahtori

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

**Author**: Tushar Gahtori
