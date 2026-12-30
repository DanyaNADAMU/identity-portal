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
- `GET /static/app.css` — the park stylesheet, embedded in the binary.

## Styling

The pages carry no CSS of their own. Colours, radii and fonts come from
`internal/app/static/app.css`, which is `dist/app.css` built by the
[DanyaNADAMU/Design](https://github.com/DanyaNADAMU/Design) repository and pinned
in `DESIGN_PIN`:

```sh
cp <design>/dist/app.css internal/app/static/app.css
sha256sum internal/app/static/app.css   # update DESIGN_PIN in the same commit
node scripts/check-style-drift.mjs      # fails on a stale copy or a hard-coded colour
```

It is copied rather than linked on purpose: this is the first page a new user
opens, often on a phone and sometimes before their mail works, so a third-party
request or a CDN hiccup must not stand in front of the form. `go:embed` puts the
stylesheet inside the binary, and one URL serves both themes (the `.dark` class on
`<html>` selects one, set before first paint by an inline script).
