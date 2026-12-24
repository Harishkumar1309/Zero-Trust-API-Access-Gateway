# Threat Model

| Threat | Mitigation in ZeroGate |
|---|---|
| **Broken Access Control / IDOR** | Server-side tenant ownership checks in `SecurityContextHelper` and gateway tenant isolation filter; default DENY policy engine. |
| **JWT Forgery / Algorithm Confusion** | RS256 asymmetric signing with strict `JWSAlgorithm.RS256` allowlist and `iss`/`aud`/`exp` enforcement. |
| **Stolen / Replayed Refresh Token** | One-time rotation; replay of a revoked token invalidates all sessions for the user and emits `THREAT_REFRESH_REPLAY`. |
| **API Key Leakage** | SHA-256 hash-only storage, one-time reveal, prefix identification, instant Redis snapshot revocation. |
| **SSRF via Route Config** | `SsrfValidator` runs on both route write (management) and request forward (gateway), blocking metadata IPs, private/loopback targets (in prod), and unallowlisted hosts. |
| **Header Spoofing** | `ZeroTrustGatewayFilter.stripUntrustedHeaders()` removes all client-supplied identity, role, and decision headers on ingress. |
| **DoS / Brute Force** | Atomic Redis Lua token-bucket rate limiter (fail-closed) + sliding-window threat detector issuing alerts and temporary IP blocks. |
| **CSV Formula Injection** | Audit export prefixes cells starting with `=`, `+`, `-`, `@` with a single quote. |
| **Blocking Exhaustion on Gateway** | Reactive gateway has zero JPA/JDBC dependencies and writes audit events asynchronously via Redis Streams. |
| **Path Traversal / Prefix Escape** | Raw URI checked for `..`, `%2e`, `%2f`, `%5c`, `\`, and null bytes before routing (`400`). |
| **Obfuscated SSRF / DNS Rebinding** | `SsrfValidator` rejects decimal/hex/octal/short IPs, trailing dots, backslashes, base URI queries, and resolves DNS to block metadata/link-local/unspecified ranges. |
| **Cross-Route Rate-Limit Bypass** | Redis bucket key matches exact rule granularity (`TENANT`, `CLIENT`, `ROUTE`, `CLIENT_ROUTE`, `DEFAULT`). |
| **Cross-Tenant Role Confusion** | `SecurityContextHelper.requireTenantRole()` enforces per-tenant `tenant_roles` JWT claims (never flattened `roles`), failing closed on missing/malformed claims. |
| **Global Alert Tampering** | `SecurityController.updateThreatStatus()` requires `PLATFORM_ADMIN` for global (`tenantId == null`) alerts, matching `blockIp()`/`unblockIp()`. |
| **Proxy IP Collapse & Spoofed `X-Forwarded-For`** | `ClientIpResolver` walks `X-Forwarded-For` right-to-left only from `TRUSTED_PROXY_CIDRS`; edge Nginx overwrites `X-Forwarded-For` with `$remote_addr`; login throttling enforces both per-IP and SHA-256 hashed per-account limits. |
| **Supply-Chain & Framework CVEs** | Spring Boot `4.2.1` + Spring Cloud `2026.0.1` + Jackson `3.1.10` + `nginx:1.30-alpine` (Alpine `3.24.4`). `aquasec/trivy:0.77.0` reports `0` findings (`C/H/M/L`, vuln + misconfig) and zero EOSL warnings across all 5 images. CI generates CycloneDX SBOMs and enforces `CRITICAL,HIGH` gates (no `--ignore-unfixed`). |
| **Actuator / Matcher Exploitation (`CVE-2026-59414`, `CVE-2026-59284`)** | Explicit path matchers (no `EndpointRequest`/`PathRequest`), `/actuator/env` not exposed, `/actuator/` & `/internal/` blocked at production Nginx edge (`403`), Prometheus requires `METRICS_SCRAPE_TOKEN`, and framework upgraded to patched versions. |
