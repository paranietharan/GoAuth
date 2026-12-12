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
