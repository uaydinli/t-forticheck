# Production deployment baseline

## Security gates

The API is read-only and requires `T_FORTICHECK_API_KEY` for capabilities,
analysis, and RAG endpoints. If the key is absent, protected endpoints fail
closed with HTTP 503; invalid or missing request keys return HTTP 401.
`/health` is intentionally unauthenticated for container health checks.

Generate a unique secret outside source control and place it in the local
`.env` file:

```bash
umask 077
printf 'T_FORTICHECK_API_KEY=%s\n' "$(python -c 'import secrets; print(secrets.token_urlsafe(48))')" > .env
docker compose up -d --build
docker compose ps
docker compose logs --tail=100 t-forticheck
```

Do not commit `.env`. The Compose service binds only to loopback
(`127.0.0.1:8000`). Publish it externally only behind a TLS-terminating
reverse proxy with access controls, rate limiting, and appropriate request
logging. Do not expose port 8000 directly to the Internet.

The container runs as a non-root user, has a read-only root filesystem,
drops Linux capabilities, and enables `no-new-privileges`. The RAG FTS5
database is built into the image from repository documentation.

## Current production blockers

- Authentication is a single shared API key, not per-user identity or RBAC.
- Tenant isolation is not enforced by an identity-aware authorization layer.
- No durable database, audit trail, backup/restore, secrets manager, or
  monitoring integration is implemented.
- No device collection, configuration write, approval workflow, or change
  rollback is implemented.

This baseline is suitable for a controlled internal pilot behind a secured
reverse proxy. It is not approval for unrestricted multi-tenant production
service. Complete security review, operational acceptance, and target-specific
deployment validation before serving customer traffic.
