#!/usr/bin/env python3
"""
ZeroGate End-to-End Security & Functional Verification Suite.
Reads credentials from environment variables (never hardcoded secrets in reports).
"""
import concurrent.futures
import json
import os
import sys
import time
import urllib.error
import urllib.request

GW = os.environ.get("ZEROGATE_URL", "http://localhost:8082")
FRONTEND = os.environ.get("ZEROGATE_FRONTEND_URL", "http://localhost:5175")
ADMIN_EMAIL = os.environ.get("ZEROGATE_BOOTSTRAP_ADMIN_EMAIL", "admin@zerogate.local")
ADMIN_PASSWORD = os.environ.get("ZEROGATE_BOOTSTRAP_ADMIN_PASSWORD", "")

if not ADMIN_PASSWORD:
    # Load from local .env if present (never print values)
    env_path = os.path.join(os.path.dirname(__file__), "..", ".env")
    if os.path.exists(env_path):
        with open(env_path) as f:
            for line in f:
                if line.startswith("ZEROGATE_BOOTSTRAP_ADMIN_PASSWORD="):
                    ADMIN_PASSWORD = line.split("=", 1)[1].strip()
                elif line.startswith("ZEROGATE_BOOTSTRAP_ADMIN_EMAIL="):
                    ADMIN_EMAIL = line.split("=", 1)[1].strip()

def req(method, url, body=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    r = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(r, timeout=10) as resp:
            raw = resp.read().decode()
            if not raw:
                return resp.status, None, dict(resp.headers)
            try:
                return resp.status, json.loads(raw), dict(resp.headers)
            except Exception:
                return resp.status, raw, dict(resp.headers)
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        if not raw:
            return e.code, None, dict(e.headers)
        try:
            return e.code, json.loads(raw), dict(e.headers)
        except Exception:
            return e.code, raw, dict(e.headers)

results = []
def check(name, condition, detail=""):
    results.append((name, condition, detail))
    print(f"[{'PASS' if condition else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))

def main():
    # 1. Health & Security Headers
    st, body, _ = req("GET", f"{GW}/actuator/health")
    check("Gateway health UP", st == 200 and isinstance(body, dict) and body.get("status") == "UP", f"status={st}")

    # 2. Unauthenticated & spoofing defenses
    st, b, hdrs = req("GET", f"{GW}/gateway/users/api/v1/users")
    check("Missing auth rejected (401)", st == 401 and hdrs.get("Cache-Control") == "no-store", f"status={st}")
    check("CSP security header present", "default-src 'none'" in (hdrs.get("Content-Security-Policy") or ""), "CSP header verified")

    st, _, _ = req("GET", f"{GW}/gateway/users/api/v1/users", headers={
        "X-User-Role": "PLATFORM_ADMIN", "X-ZeroGate-Decision": "ALLOW", "X-ZeroGate-Tenant-Id": "fake"
    })
    check("Untrusted spoofing headers stripped (401)", st == 401, f"status={st}")

    st, _, _ = req("GET", f"{GW}/gateway/users/api/v1/users", headers={"Authorization": "Bearer invalid.jwt.token"})
    check("Invalid JWT rejected (401)", st == 401, f"status={st}")

    st, _, _ = req("GET", f"{GW}/gateway/users/..%2f..%2factuator/health")
    check("Path traversal blocked (400)", st == 400, f"status={st}")

    st, _, _ = req("GET", f"{GW}/gateway/unknown/api/v1/foo")
    check("Unknown protected route (404)", st == 404, f"status={st}")

    # 3. Admin RS256 login & refresh rotation/replay
    st, auth, _ = req("POST", f"{GW}/api/v1/auth/login", {"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD})
    check("Admin RS256 login", st == 200 and isinstance(auth, dict) and "accessToken" in auth, f"status={st}")
    if st != 200:
        sys.exit(1)
    token = auth["accessToken"]
    refresh = auth["refreshToken"]
    bearer = {"Authorization": f"Bearer {token}"}

    # 4. Protected routing to real services
    st, users, _ = req("GET", f"{GW}/gateway/users/api/v1/users", headers=bearer)
    check("Valid JWT -> demo-users (200)", st == 200 and isinstance(users, dict) and users.get("service") == "demo-users", f"count={len(users.get('items', [])) if isinstance(users, dict) else 0}")

    st, orders, _ = req("GET", f"{GW}/gateway/orders/api/v1/orders", headers=bearer)
    check("Valid JWT -> demo-orders (200)", st == 200 and isinstance(orders, dict) and orders.get("service") == "demo-orders", f"count={len(orders.get('items', [])) if isinstance(orders, dict) else 0}")

    # 5. Policy conflict resolution (DENY > ALLOW)
    st, deny_b, _ = req("GET", f"{GW}/gateway/users/api/v1/admin/secrets", headers=bearer)
    check("Explicit DENY overrides ALLOW (403)", st == 403, f"reason={deny_b.get('reason') if isinstance(deny_b, dict) else ''}")

    # 6. SSRF bypass attempts rejected
    _, tenants, _ = req("GET", f"{GW}/api/v1/tenants", headers=bearer)
    acme_tenant = next(t for t in tenants if t["slug"] == "acme-corp")
    for label, target in [
        ("metadata IP", "http://169.254.169.254/latest/meta-data"),
        ("decimal loopback", "http://2130706433:8091"),
        ("hex loopback", "http://0x7f000001:8091"),
        ("trailing dot", "http://localhost.:8091"),
    ]:
        st, _, _ = req("POST", f"{GW}/api/v1/routes", {
            "tenantId": acme_tenant["id"], "routeName": f"ssrf-{label}",
            "pathPattern": "/gateway/ssrf-test/**", "targetUri": target, "allowedMethods": ["GET"]
        }, headers=bearer)
        check(f"SSRF blocked ({label})", st == 400, f"status={st}")

    # 7. Policy simulator (side-effect free)
    st, sim, _ = req("POST", f"{GW}/api/v1/policies/simulate", {
        "tenantId": acme_tenant["id"], "clientIdentifier": "acme-web-portal",
        "httpMethod": "GET", "path": "/gateway/users/api/v1/users",
        "roles": ["TENANT_ADMIN"], "trustedDevice": True, "attributes": {}
    }, headers=bearer)
    check("Policy simulator trace", st == 200 and sim.get("decision") == "ALLOW" and len(sim.get("steps", [])) > 0, f"steps={len(sim.get('steps', []))}")

    # 8. Tenant isolation + API key lifecycle (same-tenant 200, cross-tenant 403, revoked 401)
    _, clients, _ = req("GET", f"{GW}/api/v1/clients", headers=bearer)
    acme_client = next(c for c in clients if c["tenantSlug"] == "acme-corp")
    globex_client = next(c for c in clients if c["tenantSlug"] == "globex-fin")

    st_a, ak, _ = req("POST", f"{GW}/api/v1/clients/{acme_client['id']}/keys", {"label": "e2e-acme", "expiresInDays": 1}, headers=bearer)
    st_g, gk, _ = req("POST", f"{GW}/api/v1/clients/{globex_client['id']}/keys", {"label": "e2e-globex", "expiresInDays": 1}, headers=bearer)
    check("API key metadata hides keyHash", st_a == 201 and "keyHash" not in ak["metadata"], f"prefix={ak['metadata']['keyPrefix']}")
    time.sleep(0.6)

    st_cross, cross_b, _ = req("GET", f"{GW}/gateway/users/api/v1/users", headers={"X-API-Key": gk["plainApiKey"]})
    check("Cross-tenant API key blocked (403)", st_cross == 403 and cross_b.get("eventType") == "TENANT_MISMATCH", f"status={st_cross}")

    st_ok, _, _ = req("GET", f"{GW}/gateway/users/api/v1/users", headers={"X-API-Key": ak["plainApiKey"]})
    check("Same-tenant API key allowed (200)", st_ok == 200, f"status={st_ok}")

    # Cleanup / revoke keys
    req("POST", f"{GW}/api/v1/clients/{acme_client['id']}/keys/{ak['metadata']['id']}/revoke", headers=bearer)
    req("POST", f"{GW}/api/v1/clients/{globex_client['id']}/keys/{gk['metadata']['id']}/revoke", headers=bearer)
    time.sleep(0.6)
    st_rev, _, _ = req("GET", f"{GW}/gateway/users/api/v1/users", headers={"X-API-Key": ak["plainApiKey"]})
    check("Revoked API key rejected (401)", st_rev == 401, f"status={st_rev}")

    # 9. Distributed rate limiting (concurrent burst + proper 204 cleanup)
    _, routes, _ = req("GET", f"{GW}/api/v1/routes", headers=bearer)
    orders_route = next(r for r in routes if "orders" in r["pathPattern"])
    _, rl_rule, _ = req("POST", f"{GW}/api/v1/rate-limits", {
        "tenantId": acme_tenant["id"], "routeId": orders_route["id"],
        "requestsPerWindow": 2, "windowSeconds": 60, "burstCapacity": 2, "enabled": True
    }, headers=bearer)
    time.sleep(0.6)
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            statuses = list(pool.map(lambda _: req("GET", f"{GW}/gateway/orders/api/v1/orders", headers=bearer)[0], range(6)))
        check("Concurrent rate limit enforced (429)", 429 in statuses and 200 in statuses, f"statuses={statuses}")
    finally:
        del_st, _, _ = req("DELETE", f"{GW}/api/v1/rate-limits/{rl_rule['id']}", headers=bearer)
        check("Rate limit cleanup (204 No Content)", del_st == 204, f"status={del_st}")

    # 10. Refresh token rotation & replay detection
    st_rot, rot, _ = req("POST", f"{GW}/api/v1/auth/refresh", {"refreshToken": refresh})
    check("Refresh token rotated (200)", st_rot == 200 and "refreshToken" in rot, f"status={st_rot}")
    st_rep, _, _ = req("POST", f"{GW}/api/v1/auth/refresh", {"refreshToken": refresh})
    check("Refresh token replay rejected (401)", st_rep == 401, f"status={st_rep}")

    # 11. Async audit persistence & frontend proxy
    _, auth2, _ = req("POST", f"{GW}/api/v1/auth/login", {"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD})
    bearer2 = {"Authorization": f"Bearer {auth2['accessToken']}"}
    time.sleep(2.0)
    st_ev, ev_page, _ = req("GET", f"{GW}/api/v1/security/events?size=5", headers=bearer2)
    check("Async audit events persisted", st_ev == 200 and ev_page.get("totalElements", 0) > 0, f"total={ev_page.get('totalElements')}")

    st_fe, _, _ = req("GET", f"{FRONTEND}/")
    st_fp, _, _ = req("GET", f"{FRONTEND}/api/v1/tenants")
    check("Frontend serves UI (200) & proxies API auth (401)", st_fe == 200 and st_fp == 401, f"ui={st_fe} proxy={st_fp}")

    passed = sum(1 for _, ok, _ in results if ok)
    print(f"\nE2E RESULT: {passed}/{len(results)} checks PASSED")
    if passed != len(results):
        sys.exit(1)

if __name__ == "__main__":
    main()
