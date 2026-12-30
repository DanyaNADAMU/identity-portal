# identity-portal

Lightweight Go service replacing Authentik's enrollment flow and scoped
App-Password UI alongside Authelia + LLDAP (`ADR-0022`).

## Commands

- `identity-portal serve` — HTTP server (`:8021`) + Prometheus metrics (`:9311`).
- `identity-portal invite --tier community|members --ttl 168h` — mint invite code.
- `identity-portal export-dovecot` — regenerate Dovecot Lua `app-passwords` file.

## Endpoints

- `GET/POST /enroll` — bilingual (`ru`/`en`) single-POST registration.
- `GET /verify?token=...` — single-use email confirmation, creates LLDAP user & fires `mailmap-hook`.
- `GET/POST /app-passwords`, `POST /app-passwords/revoke` — behind Authelia `two_factor` forward-auth (`Remote-User`).
- `GET /healthz`, `GET /metrics` (loopback).

## License

**GNU Affero General Public License v3.0** — see [`LICENSE`](LICENSE). The
portal is a network service, so a modified instance exposed to users must offer
them its modified source.
