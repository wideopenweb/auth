# WOWA — Wide Open Web Auth

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/wideopenweb/auth)

**Wide Open Web Auth (WOWA)** is a stateless, zero-database, zero-dependency OAuth attestation broker.

Unlike centralized auth SaaS (Okta, Auth0, Clerk) that owns your user directory, WOWA treats major OAuth providers (**GitHub, Google, Microsoft, X, Facebook**) purely as **verifiable identity proofs**. WOWA verifies the login, mints a short-lived ES256-signed attestation JWT (`typ: "wowa+jwt"`), and forgets the user immediately. Any WOW site, comment relay, or client can verify attestations offline using `/.well-known/jwks.json`.

Live public broker: **https://auth.wideopenweb.com**

---

## Add WOW Auth to Any Site in 2 Lines

### 1. Opt your domain in (no PR or account required)

Publish a tiny static JSON file at `https://yoursite.com/.well-known/wowa.json`:

```json
{
  "issuer": "https://auth.wideopenweb.com"
}
```

*(Sites that already publish `/.well-known/wow-identity.json` with a matching `domain` are automatically opted in.)*

### 2. Drop in `<wowa-login>` or `initWowa()`

**Web Component (zero JS needed):**

```html
<script type="module" src="https://auth.wideopenweb.com/wowa.js"></script>
<wowa-login></wowa-login>
```

**Programmatic JS client:**

```html
<script type="module">
  import { initWowa } from 'https://auth.wideopenweb.com/wowa.js';

  const wowa = initWowa();
  if (wowa.isAuthenticated) {
    console.log('Signed in as', wowa.user.handle, wowa.user.sub);
    // Send wowa.token as Authorization: Bearer <token> to your backend
  } else {
    document.querySelector('#login').onclick = () => wowa.login();
  }
</script>
```

---

## Verify Attestations Offline (Backend Recipes)

Never trust an unverified JWT on your backend. Always verify the ES256 signature against the broker's `/.well-known/jwks.json`, pinning both `issuer` and `expectedAudience` (your site origin).

### Node.js / Cloudflare Workers / Deno (zero dependencies)

```js
import { verifyWowaAttestation } from 'wowa-auth';
// Or in Deno/browsers: import { verifyWowaAttestation } from 'https://auth.wideopenweb.com/verify.mjs';

const { payload } = await verifyWowaAttestation(token, {
  issuer: 'https://auth.wideopenweb.com',
  expectedAudience: 'https://yoursite.com',
});
// payload.sub    -> immutable ID (e.g. "github:42")
// payload.handle -> readable handle (e.g. "github:benofben")
```

### Python (`PyJWT` + `cryptography`)

```python
import jwt
from jwt import PyJWKClient

jwks = PyJWKClient("https://auth.wideopenweb.com/.well-known/jwks.json")
signing_key = jwks.get_signing_key_from_jwt(token)

payload = jwt.decode(
    token,
    signing_key.key,
    algorithms=["ES256"],
    issuer="https://auth.wideopenweb.com",
    audience="https://yoursite.com",
)
```

### Go (`github.com/MicahParks/keyfunc/v3` + `github.com/golang-jwt/jwt/v5`)

```go
jwks, _ := keyfunc.NewDefault([]string{"https://auth.wideopenweb.com/.well-known/jwks.json"})
parsed, err := jwt.Parse(tokenString, jwks.Keyfunc,
    jwt.WithValidMethods([]string{"ES256"}),
    jwt.WithIssuer("https://auth.wideopenweb.com"),
    jwt.WithAudience("https://yoursite.com"),
)
```

---

## Attestation Claims (`wowa+jwt`)

Each signed attestation contains:
- `iss` — Broker issuer URL (e.g. `https://auth.wideopenweb.com`)
- `aud` — Requesting site origin (e.g. `https://benlackey.com`)
- `sub` — Immutable provider-scoped subject (`<provider>:<provider_sub>`, e.g. `github:42`)
- `handle` — Human-readable handle (e.g. `github:benofben`, `x:benlackey`, `google:alice@gmail.com`)
- `jti`, `iat`, `exp` — Unique token ID and 1-hour validity window
- `provider`, `provider_sub`, `name`, `email`, `email_verified`, `avatar`, `profile_url`

---

## HTTP Endpoints

- `GET /` — Landing page, live sign-in demo, and attestation verifier
- `GET /login?redirect_uri=<url>` — Hosted WOW Auth provider chooser
- `GET /wowa.js` — Drop-in browser client (`initWowa`, `decodeWowaToken`, `<wowa-login>`)
- `GET /verify.mjs` — Standalone WebCrypto ES256 verifier
- `GET /providers` — JSON list of enabled providers
- `GET /.well-known/jwks.json` — Public ES256 key for offline JWT verification
- `GET /.well-known/openid-configuration` — Broker discovery metadata
- `GET /auth/:provider?redirect_uri=<url>` — Starts OAuth2 flow for `github`, `google`, `microsoft`, `x`, or `facebook`
- `GET /callback/:provider` — Exchanges code, mints `wowa+jwt`, redirects to `<redirect_uri>#wowa_token=<jwt>` (or `#wowa_error=<err>` on cancel)
- `POST /verify` — Online verification helper (`{ "token": "<jwt>" }`)
- `GET /privacy` and `GET /terms` — Privacy Policy and Terms of Service pages for OAuth provider branding

---

## Self-Hosting

### Quick Start (Local Node.js >=20)

```bash
npm run setup   # interactive: generates ES256 keypair, writes .env, prints callback URLs
npm run dev     # starts on http://localhost:8787
```

### OAuth Callback URLs

Register the following callback URLs with whichever providers you enable (replace `https://auth.wideopenweb.com` with your own issuer URL):

| Provider | Callback URL | Env Vars |
| :--- | :--- | :--- |
| GitHub | `https://auth.wideopenweb.com/callback/github` | `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET` |
| Google | `https://auth.wideopenweb.com/callback/google` | `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` |
| Microsoft | `https://auth.wideopenweb.com/callback/microsoft` | `MICROSOFT_CLIENT_ID`, `MICROSOFT_CLIENT_SECRET` |
| X | `https://auth.wideopenweb.com/callback/x` | `X_CLIENT_ID`, `X_CLIENT_SECRET` |
| Facebook | `https://auth.wideopenweb.com/callback/facebook` | `FACEBOOK_CLIENT_ID`, `FACEBOOK_CLIENT_SECRET` |

### Deploying to Cloudflare Workers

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
