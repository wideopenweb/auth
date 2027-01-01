# WOWA — Wide Open Web Auth

**Wide Open Web Auth (WOWA)** is a stateless, zero-database, zero-dependency OAuth attestation broker.

Unlike centralized auth SaaS (Okta, Auth0) that owns your user directory, WOWA treats major OAuth providers (**GitHub, Google, Microsoft, X, Facebook**) purely as **verifiable identity proofs**. WOWA verifies the login, mints a short-lived ES256-signed attestation JWT (`typ: "wowa+jwt"`), and forgets the user immediately. Any WOW site, comment relay, or client can verify attestations offline using `/.well-known/jwks.json`.

## Features

- **Zero runtime dependencies** — Built purely on Web Standards (`fetch`, `Request`, `Response`, `crypto.subtle`).
- **Portable runtime** — Runs identically on **Node.js (>=20)** anywhere *and* **Cloudflare Workers** (`src/worker.mjs`).
- **Five built-in providers** — `github`, `google`, `microsoft`, `x`, `facebook`. Enable any subset simply by setting their client ID & secret.
- **Hardened by default** — PKCE (`S256`) with `code_verifier` kept strictly in an `HttpOnly` cookie, signed short-lived `state` JWT, `aud`-scoped attestations, immutable `sub` (`<provider>:<provider_sub>`), fragment-based token return (`#wowa_token=...`), and strict `WOWA_ALLOWED_ORIGINS` allowlist.
- **Offline verification** — Standard ECDSA P-256 JWKS at `/.well-known/jwks.json` plus a standalone verifier in `src/verify.mjs` that requires an explicit `issuer` or `allowedIssuers`.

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
| X | `https://auth.wideopenweb.com/callback/x` | `X_CLIENT_ID`, `X_CLIENT_SECRET` |
| Facebook | `https://auth.wideopenweb.com/callback/facebook` | `FACEBOOK_CLIENT_ID`, `FACEBOOK_CLIENT_SECRET` |

## HTTP Endpoints

- `GET /` — Interactive demo & attestation verifier UI
- `GET /login?redirect_uri=<url>` — Hosted WOW Auth provider chooser
- `GET /providers` — JSON list of enabled providers
- `GET /.well-known/jwks.json` — Public ES256 key for offline JWT verification
- `GET /.well-known/openid-configuration` — Broker discovery metadata
- `GET /auth/:provider?redirect_uri=<url>` — Starts OAuth2 flow for `github`, `google`, `microsoft`, `x`, or `facebook`
- `GET /callback/:provider` — Exchanges code, mints `wowa+jwt`, redirects to `<redirect_uri>#wowa_token=<jwt>` (or `#wowa_error=<err>` on cancel)
- `POST /verify` — Online verification helper (`{ "token": "<jwt>" }`)
- `GET /privacy` and `GET /terms` — Privacy Policy and Terms of Service pages for OAuth provider branding

## Attestation Claims (`wowa+jwt`)

Each signed attestation contains:
- `iss` — Broker issuer URL (e.g. `https://auth.wideopenweb.com`)
- `aud` — Requesting site origin (e.g. `https://benlackey.com`)
- `sub` — Immutable provider-scoped subject (`<provider>:<provider_sub>`, e.g. `github:42`)
- `handle` — Human-readable handle (e.g. `github:benofben`, `x:benlackey`, `google:alice@gmail.com`)
- `jti`, `iat`, `exp` — Unique token ID and 1-hour validity window
- `provider`, `provider_sub`, `name`, `email`, `email_verified`, `avatar`, `profile_url`

## Deploying to Cloudflare Workers

```bash
npx wrangler secret put WOWA_PRIVATE_JWK
npx wrangler secret put GITHUB_CLIENT_ID
npx wrangler secret put GITHUB_CLIENT_SECRET
# (repeat for GOOGLE / MICROSOFT / X / FACEBOOK as desired)
npx wrangler deploy
```

## Running Tests

```bash
npm test
```
