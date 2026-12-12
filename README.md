# GoAuth

An authentication and RBAC foundation for Go monolithic web APIs built with Gin, PostgreSQL, and Redis. Includes rotating refresh-token sessions with reuse detection, role-based access control (`USER`, `ADMIN`), sliding-window rate limiting, and email verification.

## Run Locally

```bash
go run cmd/server/main.go
```

## Run with Docker

```bash
docker compose up -d --build
```

## API Documentation

Once the server is running (default `http://localhost:8080`), access the interactive docs and OpenAPI 3.1 specs at:

- **Swagger UI:** `/swagger` (redirects to `/swagger/index.html`)
- **OpenAPI 3.1 (JSON):** `/openapi.json`
- **OpenAPI 3.1 (YAML):** `/openapi.yaml`

