# Local Development

## Prerequisites
- Java 21 (`JAVA_HOME` pointing to OpenJDK 21)
- Maven 3.9+
- Node.js 20+ and npm
- Docker Desktop

## Quick Start (Full Stack via Docker)
```bash
cp .env.example .env
# Edit .env with local passwords (if port 3001 is busy, set GRAFANA_PORT=3002)
docker compose up --build -d
docker compose ps
```

## Access URLs
- Dashboard: `http://localhost:5175`
- Gateway & API: `http://localhost:8082`
- Swagger UI: `http://localhost:8082/swagger-ui.html`
- Health: `http://localhost:8082/actuator/health`
- Prometheus: `http://localhost:9091`
- Grafana: `http://localhost:3001` (or configured `GRAFANA_PORT`)

Default dev login comes from `ZEROGATE_BOOTSTRAP_ADMIN_EMAIL` / `ZEROGATE_BOOTSTRAP_ADMIN_PASSWORD` in `.env` (fallback `admin@zerogate.local` / `Admin@ZeroGate2025!`).

## Running Unit Tests
```bash
mvn -f backend/pom.xml test
npm --prefix frontend test
npm --prefix frontend run build
```
