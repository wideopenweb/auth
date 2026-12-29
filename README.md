# WOWA — Wide Open Web Auth

**Wide Open Web Auth (WOWA)** is a stateless, zero-database, zero-dependency OAuth attestation broker.

Unlike centralized auth SaaS (Okta, Auth0) that owns your user directory, WOWA treats major OAuth providers (**GitHub, Google, Microsoft, Facebook**) purely as **verifiable identity proofs**. WOWA verifies the login, mints a short-lived ES256-signed attestation JWT (`typ: "wowa+jwt"`), and forgets the user immediately. Any WOW site, comment relay, or client can verify attestations offline using `/.well-known/jwks.json`.

## Features

- **Zero runtime dependencies** — Built purely on Web Standards (`fetch`, `Request`, `Response`, `crypto.subtle`).
- **Portable runtime** — Runs identically on **Node.js (>=20)** anywhere *and* **Cloudflare Workers** (`src/worker.mjs`).
- **Four built-in providers** — `github`, `google`, `microsoft`, `facebook`. Enable any subset simply by setting their client ID & secret.
- **Hardened by default** — PKCE (`S256`), signed short-lived `state` JWT, `HttpOnly` CSRF nonce cookie, fragment-based token return (`#wowa_token=...`), and strict `WOWA_ALLOWED_ORIGINS` allowlist.
- **Offline verification** — Standard ECDSA P-256 JWKS at `/.well-known/jwks.json` plus a standalone verifier in `src/verify.mjs`.

## Quick Start (Local Node.js)

```bash
cp .env.example .env
npm run keygen   # paste WOWA_PRIVATE_JWK into .env
# Add at least one provider's CLIENT_ID / CLIENT_SECRET to .env
npm run dev      # starts on http://localhost:8787
```

Open `http://localhost:8787` to use the built-in sign-in demo and live attestation inspector.

## OAuth Callback URLs

Register the following callback URLs with whichever providers you enable (replace `https://auth.wideopenweb.com` with `http://localhost:8787` for local dev):

| Provider | Callback URL | Env Vars |
| :--- | :--- | :--- |
| GitHub | `https://auth.wideopenweb.com/callback/github` | `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET` |
| Google | `https://auth.wideopenweb.com/callback/google` | `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` |
| Microsoft | `https://auth.wideopenweb.com/callback/microsoft` | `MICROSOFT_CLIENT_ID`, `MICROSOFT_CLIENT_SECRET` |
| Facebook | `https://auth.wideopenweb.com/callback/facebook` | `FACEBOOK_CLIENT_ID`, `FACEBOOK_CLIENT_SECRET` |

## HTTP Endpoints

- `GET /` — Interactive demo & attestation verifier UI
- `GET /providers` — JSON list of enabled providers
- `GET /.well-known/jwks.json` — Public ES256 key for offline JWT verification
- `GET /.well-known/openid-configuration` — Broker discovery metadata
- `GET /auth/:provider?redirect_uri=<url>` — Starts OAuth2 flow for `github`, `google`, `microsoft`, or `facebook`
- `GET /callback/:provider` — Exchanges code, mints `wowa+jwt`, redirects to `<redirect_uri>#wowa_token=<jwt>`
- `POST /verify` — Online verification helper (`{ "token": "<jwt>" }`)

## Deploying to Cloudflare Workers

```bash
npx wrangler secret put WOWA_PRIVATE_JWK
npx wrangler secret put GITHUB_CLIENT_ID
npx wrangler secret put GITHUB_CLIENT_SECRET
# (repeat for GOOGLE / MICROSOFT / FACEBOOK as desired)
npx wrangler deploy
```

## Running Tests

```bash
npm test
```
