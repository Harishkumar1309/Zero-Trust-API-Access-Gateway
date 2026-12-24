# Dynamic Policy Engine

ZeroGate evaluates access policies deterministically using `PolicyEvaluator` in `zerogate-common`.

## Evaluation Semantics
1. Filter enabled policies matching the request's `tenantId`.
2. Sort by `priority DESC`.
3. On equal priority, `DENY` precedes `ALLOW`.
4. Tie-break deterministically by policy `name ASC`.
5. First matching policy decides immediately (`ALLOW` or `DENY`).
6. If no policy matches, result is **Default DENY**.

## Supported Conditions
- `resource`: Ant path pattern (e.g. `/gateway/users/**`)
- `methods`: HTTP method list (`GET`, `POST`, ..., or `*`)
- `roles`: Required RBAC roles
- `clientIdentifiers`: Allowed API client IDs
- `requireTrustedDevice`: Boolean ABAC check (never trusted from raw client headers)
- `timeWindow`: UTC `startUtc`–`endUtc` (`HH:mm`, supports overnight windows)
- `attributes`: Key/value equality matching

## Zero-Restart Propagation
Every create, update, activate, delete, or rollback persists an immutable row in `policy_versions`, publishes a new `GatewaySnapshot` to Redis (`zerogate:gateway:snapshot`), and broadcasts the version over Redis Pub/Sub (`zerogate:gateway:updates`).
