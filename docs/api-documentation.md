# REST API Documentation

All management endpoints are versioned under `/api/v1` and documented interactively via OpenAPI/Swagger UI at:
- `http://localhost:8082/swagger-ui.html`
- `http://localhost:8082/v3/api-docs`

## Endpoint Groups
- **Authentication**: `POST /auth/register`, `POST /auth/login`, `POST /auth/refresh`, `POST /auth/logout`, `GET /auth/me`, `POST /auth/change-password`
- **Tenants**: `GET/POST /tenants`, `GET/PUT /tenants/{id}`, `GET/POST /tenants/{id}/members`
- **API Clients & Keys**: `GET/POST /clients`, `GET/PUT /clients/{id}`, `POST /clients/{id}/keys`, `GET /clients/{id}/keys`, `POST /clients/{id}/keys/{keyId}/revoke`
- **Policies & Simulator**: `GET/POST /policies`, `GET/PUT/DELETE /policies/{id}`, `GET /policies/{id}/versions`, `POST /policies/{id}/activate`, `POST /policies/{id}/rollback`, `POST /policies/{id}/simulate`, `POST /policies/simulate`
- **Gateway Routes**: `GET/POST /routes`, `GET /routes/allowed-hosts`, `GET/PUT/DELETE /routes/{id}`
- **Rate Limits**: `GET/POST /rate-limits`, `PUT/DELETE /rate-limits/{id}`
- **Security**: `GET /security/events`, `GET /security/events/export`, `GET /security/threats`, `PATCH /security/threats/{id}`, `GET/POST /security/blocked-ips`, `DELETE /security/blocked-ips/{id}`
- **Dashboard Analytics**: `GET /dashboard/overview`, `/dashboard/traffic`, `/dashboard/access-decisions`, `/dashboard/threat-summary`, `/dashboard/top-clients`
- **System**: `GET /system/health`, `POST /system/sync-snapshot`

## Protected Gateway Routes
- `GET/POST /gateway/users/api/v1/users` → `demo-users`
- `GET /gateway/users/api/v1/users/{id}` → `demo-users`
- `GET/POST /gateway/orders/api/v1/orders` → `demo-orders`
- `GET /gateway/orders/api/v1/orders/{id}` → `demo-orders`
