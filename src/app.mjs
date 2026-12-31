import {
  loadKeyMaterial,
  randomToken,
  sha256Base64Url,
  signJwt,
  verifyJwt,
} from './crypto.mjs';
import {
  exchangeAuthorizationCode,
  getProviderConfig,
  listConfiguredProviders,
} from './providers.mjs';

const STATE_COOKIE = 'wowa_state_nonce';
const STATE_TTL_SECONDS = 600;
const ATTESTATION_TTL_SECONDS = 3600;

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      ...extraHeaders,
    },
  });
}

function html(body, status = 200, extraHeaders = {}) {
  return new Response(body, {
    status,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      ...extraHeaders,
    },
  });
}

function parseCookies(cookieHeader) {
  const out = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    out[k] = decodeURIComponent(v);
  }
  return out;
}

function resolveIssuer(request, env) {
  if (env.WOWA_ISSUER) return env.WOWA_ISSUER.replace(/\/+$/, '');
  const u = new URL(request.url);
  return `${u.protocol}//${u.host}`;
}

function isAllowedRedirect(targetUrl, issuer, env) {
  let parsed;
  try {
    parsed = new URL(targetUrl);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return false;

  const allowed = new Set([new URL(issuer).origin]);
  const extra = String(env.WOWA_ALLOWED_ORIGINS || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  for (const origin of extra) {
    try {
      allowed.add(new URL(origin).origin);
    } catch {
      // ignore malformed origin
    }
  }
  return allowed.has(parsed.origin);
}

function renderHomePage({ issuer, providers, ephemeralKey }) {
  const buttons = providers
    .map((p) => {
      if (p.configured) {
        return `<a class="btn btn-primary" href="/auth/${p.id}?redirect_uri=${encodeURIComponent(issuer + '/')}">Sign in with ${p.label}</a>`;
      }
      return `<span class="btn btn-disabled" title="Set ${p.id.toUpperCase()}_CLIENT_ID and ${p.id.toUpperCase()}_CLIENT_SECRET to enable">${p.label} (not configured)</span>`;
    })
    .join('\n        ');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>WOWA — Wide Open Web Auth</title>
  <style>
    :root { --bg:#0b0f14; --card:#111822; --text:#eef2f6; --muted:#94a3b8; --accent:#2dd4bf; --border:rgba(148,163,184,0.18); }
    * { box-sizing:border-box; }
    body { margin:0; font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif; background:var(--bg); color:var(--text); line-height:1.6; padding:32px 18px; }
    .wrap { max-width:740px; margin:0 auto; }
    h1 { margin:0 0 8px; letter-spacing:-0.03em; }
    .sub { color:var(--muted); margin:0 0 24px; }
    .card { background:var(--card); border:1px solid var(--border); border-radius:14px; padding:22px; margin-bottom:18px; }
    .btns { display:flex; flex-wrap:wrap; gap:10px; }
    .btn { display:inline-flex; align-items:center; padding:10px 16px; border-radius:10px; font-weight:600; text-decoration:none; border:1px solid var(--border); font-size:0.94rem; }
    .btn-primary { background:var(--accent); color:#061316; border-color:var(--accent); }
    .btn-disabled { color:var(--muted); opacity:0.55; cursor:not-allowed; }
    pre { background:#080c11; border:1px solid var(--border); border-radius:10px; padding:14px; overflow-x:auto; font-size:0.84rem; color:#cbd5e1; }
    code { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }
    a { color:var(--accent); }
    .warn { color:#fbbf24; font-size:0.86rem; margin-top:10px; }
    .ok { color:var(--accent); font-weight:600; }
    .err { color:#f87171; font-weight:600; }
  </style>
</head>
<body>
  <div class="wrap">
    <h1>Wide Open Web Auth (WOWA)</h1>
    <p class="sub">Stateless, zero-database OAuth attestation broker. Providers verify who you are; your identity stays portable.</p>

    <div class="card">
      <h2 style="margin-top:0;font-size:1.1rem;">Try Signing In</h2>
      <div class="btns">
        ${buttons}
      </div>
      ${ephemeralKey ? '<p class="warn">Running with an ephemeral dev signing key. Run <code>npm run keygen</code> and set <code>WOWA_PRIVATE_JWK</code> for persistent signatures.</p>' : ''}
    </div>

    <div class="card" id="result-card" style="display:none;">
      <h2 style="margin-top:0;font-size:1.1rem;">Verified WOWA Attestation</h2>
      <p id="verify-status"></p>
      <pre id="payload-out"></pre>
      <details>
        <summary style="cursor:pointer;color:var(--muted);">Raw WOWA JWT</summary>
        <pre id="token-out" style="word-break:break-all;white-space:pre-wrap;"></pre>
      </details>
    </div>

    <div class="card">
      <h2 style="margin-top:0;font-size:1.1rem;">Discovery Endpoints</h2>
      <ul>
        <li><a href="/providers"><code>GET /providers</code></a> — Enabled OAuth providers</li>
        <li><a href="/.well-known/jwks.json"><code>GET /.well-known/jwks.json</code></a> — Public ES256 key for offline verification</li>
        <li><a href="/.well-known/openid-configuration"><code>GET /.well-known/openid-configuration</code></a> — Broker discovery metadata</li>
        <li><code>POST /verify</code> — Verify a WOWA JWT online (<code>{"token":"..."}</code>)</li>
      </ul>
    </div>
  </div>
  <script>
  (async function() {
    var hash = new URLSearchParams(location.hash.replace(/^#/, ''));
    var token = hash.get('wowa_token');
    if (!token) return;
    history.replaceState(null, '', location.pathname);
    document.getElementById('result-card').style.display = 'block';
    document.getElementById('token-out').textContent = token;
    try {
      var res = await fetch('/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: token })
      });
      var data = await res.json();
      if (data.valid) {
        document.getElementById('verify-status').innerHTML = '<span class="ok">✓ Signature verified against /.well-known/jwks.json</span>';
        document.getElementById('payload-out').textContent = JSON.stringify(data.payload, null, 2);
      } else {
        document.getElementById('verify-status').innerHTML = '<span class="err">✗ Verification failed: ' + (data.error || 'unknown') + '</span>';
      }
    } catch (err) {
      document.getElementById('verify-status').innerHTML = '<span class="err">✗ Error: ' + err.message + '</span>';
    }
  })();
  </script>
</body>
</html>`;
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function renderLoginPage({ providers, redirectUri }) {
  let hostLabel = '';
  try {
    hostLabel = new URL(redirectUri).host;
  } catch {
    hostLabel = redirectUri;
  }

  const providerButtons = providers
    .map((p) => {
      if (p.configured) {
        return `<a class="provider-btn provider-active" href="/auth/${escapeHtml(p.id)}?redirect_uri=${encodeURIComponent(redirectUri)}">
          <span class="provider-name">Continue with ${escapeHtml(p.label)}</span>
          <span class="provider-arrow">&rarr;</span>
        </a>`;
      }
      return `<div class="provider-btn provider-disabled" aria-disabled="true">
        <span class="provider-name">${escapeHtml(p.label)}</span>
        <span class="provider-soon">Coming soon</span>
      </div>`;
    })
    .join('\n      ');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Sign in with WOW Auth</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px 16px;
      background: #0c111b;
      color: #edf2f7;
      font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      -webkit-font-smoothing: antialiased;
    }
    .card {
      width: 100%;
      max-width: 400px;
      background: #131b2b;
      border: 1px solid rgba(255, 255, 255, 0.1);
      border-radius: 14px;
      padding: 28px 24px;
      box-shadow: 0 12px 36px rgba(0, 0, 0, 0.45);
    }
    .badge {
      display: inline-block;
      font-size: 0.72rem;
      font-weight: 700;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      color: #6ee7b7;
      background: rgba(110, 231, 183, 0.12);
      padding: 3px 9px;
      border-radius: 999px;
      margin-bottom: 12px;
    }
    h1 {
      margin: 0 0 6px;
      font-size: 1.35rem;
      font-weight: 700;
    }
    .subtitle {
      margin: 0 0 22px;
      font-size: 0.9rem;
      color: #a0aec0;
    }
    .subtitle strong {
      color: #edf2f7;
    }
    .providers {
      display: flex;
      flex-direction: column;
      gap: 10px;
    }
    .provider-btn {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 12px 16px;
      border-radius: 10px;
      text-decoration: none;
      font-size: 0.95rem;
      font-weight: 600;
      border: 1px solid rgba(255, 255, 255, 0.14);
      transition: background 0.15s ease, border-color 0.15s ease;
    }
    .provider-active {
      background: #1a263b;
      color: #edf2f7;
    }
    .provider-active:hover {
      background: #22324d;
      border-color: #6ee7b7;
    }
    .provider-arrow {
      color: #6ee7b7;
    }
    .provider-disabled {
      background: rgba(255, 255, 255, 0.02);
      border-color: rgba(255, 255, 255, 0.06);
      color: #718096;
      cursor: not-allowed;
    }
    .provider-soon {
      font-size: 0.75rem;
      font-weight: 500;
      color: #718096;
    }
    .footer {
      margin-top: 20px;
      padding-top: 16px;
      border-top: 1px solid rgba(255, 255, 255, 0.08);
      display: flex;
      justify-content: space-between;
      align-items: center;
      font-size: 0.78rem;
      color: #718096;
    }
    .footer a {
      color: #a0aec0;
      text-decoration: none;
    }
    .footer a:hover {
      color: #edf2f7;
      text-decoration: underline;
    }
  </style>
</head>
<body>
  <main class="card">
    <div class="badge">Wide Open Web Auth</div>
    <h1>Sign in with WOW Auth</h1>
    <p class="subtitle">Choose an identity provider to continue to <strong>${escapeHtml(hostLabel)}</strong>.</p>
    <div class="providers">
      ${providerButtons}
    </div>
    <div class="footer">
      <span>Stateless · No user database</span>
      <a href="${escapeHtml(redirectUri)}">Cancel</a>
    </div>
  </main>
</body>
</html>`;
}

export function createWowaApp(env = {}, { fetchImpl = fetch } = {}) {
  let keyPromise = null;
  const getKeys = () => {
    if (!keyPromise) keyPromise = loadKeyMaterial(env.WOWA_PRIVATE_JWK);
    return keyPromise;
  };

  return {
    async fetch(request) {
      if (request.method === 'OPTIONS') {
        return json({}, 204);
      }

      const url = new URL(request.url);
      const pathname = url.pathname.replace(/\/+$/, '') || '/';
      const issuer = resolveIssuer(request, env);
      const keys = await getKeys();

      // Home / interactive inspector
      if (request.method === 'GET' && pathname === '/') {
        return html(
          renderHomePage({
            issuer,
            providers: listConfiguredProviders(env),
            ephemeralKey: keys.ephemeral,
          })
        );
      }

      // Hosted WOW Auth sign-in chooser: GET /login?redirect_uri=...
      if (request.method === 'GET' && pathname === '/login') {
        const redirectUri = url.searchParams.get('redirect_uri') || `${issuer}/`;
        if (!isAllowedRedirect(redirectUri, issuer, env)) {
          return json({ error: 'redirect_uri origin is not in WOWA_ALLOWED_ORIGINS' }, 400);
        }
        return html(
          renderLoginPage({
            providers: listConfiguredProviders(env),
            redirectUri,
          })
        );
      }

      // Privacy Policy & Terms of Service (for OAuth provider branding)
      if (request.method === 'GET' && pathname === '/privacy') {
        return html(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Privacy Policy — WOW Auth</title>
<style>body{font-family:-apple-system,BlinkMacSystemFont,sans-serif;max-width:680px;margin:48px auto;padding:0 20px;line-height:1.65;color:#edf2f7;background:#0c111b}a{color:#6ee7b7}</style></head>
<body><h1>WOW Auth Privacy Policy</h1>
<p><strong>Wide Open Web Auth (WOWA)</strong> is a stateless, zero-database OAuth attestation broker.</p>
<ul>
<li><strong>What we receive:</strong> When you sign in with an identity provider (such as GitHub or Google), WOW Auth reads only your basic profile information (name, handle/email, avatar URL) needed to verify your identity.</li>
<li><strong>What we store:</strong> Nothing. WOW Auth does not maintain a user database, does not persist personal data, and does not sell or share data with third parties.</li>
<li><strong>How your identity is used:</strong> WOW Auth mints a short-lived (1-hour) signed attestation token (<code>wowa+jwt</code>) and returns it directly to the Wide Open Web site you initiated sign-in from.</li>
<li><strong>Contact:</strong> <a href="https://wideopenweb.com">wideopenweb.com</a></li>
</ul></body></html>`);
      }

      if (request.method === 'GET' && pathname === '/terms') {
        return html(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Terms of Service — WOW Auth</title>
<style>body{font-family:-apple-system,BlinkMacSystemFont,sans-serif;max-width:680px;margin:48px auto;padding:0 20px;line-height:1.65;color:#edf2f7;background:#0c111b}a{color:#6ee7b7}</style></head>
<body><h1>WOW Auth Terms of Service</h1>
<p><strong>Wide Open Web Auth (WOWA)</strong> is an open-source, stateless identity verification bridge provided &ldquo;as is&rdquo; without warranty.</p>
<ul>
<li>By signing in through WOW Auth, you authorize it to verify your basic profile with your chosen OAuth provider and pass a signed attestation back to the requesting Wide Open Web site.</li>
<li>Individual sites that accept WOW Auth attestations govern their own content and moderation policies.</li>
<li>Source code: <a href="https://github.com/wideopenweb/authentication">github.com/wideopenweb/authentication</a></li>
</ul></body></html>`);
      }

      // Provider status
      if (request.method === 'GET' && pathname === '/providers') {
        return json({
          issuer,
          providers: listConfiguredProviders(env),
        });
      }

      // Public JWKS for offline verification
      if (request.method === 'GET' && pathname === '/.well-known/jwks.json') {
        return json(
          { keys: [keys.publicJwk] },
          200,
          { 'Cache-Control': 'public, max-age=300' }
        );
      }

      // Discovery metadata
      if (request.method === 'GET' && pathname === '/.well-known/openid-configuration') {
        return json({
          issuer,
          jwks_uri: `${issuer}/.well-known/jwks.json`,
          providers_uri: `${issuer}/providers`,
          verify_uri: `${issuer}/verify`,
          id_token_signing_alg_values_supported: ['ES256'],
        });
      }

      // Start OAuth flow: GET /auth/:provider?redirect_uri=...
      const authMatch = pathname.match(/^\/auth\/([a-z0-9_-]+)$/);
      if (request.method === 'GET' && authMatch) {
        const providerId = authMatch[1];
        const provider = getProviderConfig(providerId, env);
        if (!provider) {
          return json({ error: `Provider '${providerId}' is not configured` }, 400);
        }

        const redirectUri = url.searchParams.get('redirect_uri') || `${issuer}/`;
        if (!isAllowedRedirect(redirectUri, issuer, env)) {
          return json({ error: 'redirect_uri origin is not in WOWA_ALLOWED_ORIGINS' }, 400);
        }

        const nonce = randomToken(16);
        const codeVerifier = provider.supportsPkce ? randomToken(32) : null;
        const stateToken = await signJwt(
          {
            iss: issuer,
            provider: provider.id,
            redirect_uri: redirectUri,
            nonce,
            code_verifier: codeVerifier,
          },
          keys,
          { typ: 'wowa-state+jwt', expiresInSeconds: STATE_TTL_SECONDS }
        );

        const callbackUrl = `${issuer}/callback/${provider.id}`;
        const authUrl = new URL(provider.authorizeUrl);
        authUrl.searchParams.set('client_id', provider.clientId);
        authUrl.searchParams.set('redirect_uri', callbackUrl);
        authUrl.searchParams.set('response_type', 'code');
        authUrl.searchParams.set('scope', provider.scope);
        authUrl.searchParams.set('state', stateToken);
        if (provider.supportsPkce && codeVerifier) {
          authUrl.searchParams.set('code_challenge', await sha256Base64Url(codeVerifier));
          authUrl.searchParams.set('code_challenge_method', 'S256');
        }

        const isHttps = issuer.startsWith('https://');
        const cookie = [
          `${STATE_COOKIE}=${encodeURIComponent(nonce)}`,
          'Path=/callback',
          'HttpOnly',
          'SameSite=Lax',
          `Max-Age=${STATE_TTL_SECONDS}`,
          ...(isHttps ? ['Secure'] : []),
        ].join('; ');

        return new Response(null, {
          status: 302,
          headers: {
            Location: authUrl.toString(),
            'Set-Cookie': cookie,
          },
        });
      }

      // OAuth callback: GET /callback/:provider
      const cbMatch = pathname.match(/^\/callback\/([a-z0-9_-]+)$/);
      if (request.method === 'GET' && cbMatch) {
        const providerId = cbMatch[1];
        const provider = getProviderConfig(providerId, env);
        if (!provider) {
          return json({ error: `Provider '${providerId}' is not configured` }, 400);
        }

        const oauthError = url.searchParams.get('error');
        if (oauthError) {
          return json(
            { error: oauthError, error_description: url.searchParams.get('error_description') || '' },
            400
          );
        }

        const code = url.searchParams.get('code');
        const stateToken = url.searchParams.get('state');
        if (!code || !stateToken) {
          return json({ error: 'Missing code or state parameter' }, 400);
        }

        let statePayload;
        try {
          const verified = await verifyJwt(stateToken, keys.publicKey, {
            expectedIssuer: issuer,
            expectedTyp: 'wowa-state+jwt',
          });
          statePayload = verified.payload;
        } catch (err) {
          return json({ error: `Invalid state: ${err.message}` }, 400);
        }

        if (statePayload.provider !== provider.id) {
          return json({ error: 'State provider mismatch' }, 400);
        }

        const cookies = parseCookies(request.headers.get('cookie'));
        if (!cookies[STATE_COOKIE] || cookies[STATE_COOKIE] !== statePayload.nonce) {
          return json({ error: 'State CSRF cookie mismatch' }, 400);
        }

        try {
          const accessToken = await exchangeAuthorizationCode(
            provider,
            {
              code,
              redirectUri: `${issuer}/callback/${provider.id}`,
              codeVerifier: statePayload.code_verifier,
            },
            fetchImpl
          );

          const identity = await provider.fetchIdentity(accessToken, fetchImpl);
          const attestation = await signJwt(
            {
              iss: issuer,
              sub: identity.handle,
              ...identity,
            },
            keys,
            { typ: 'wowa+jwt', expiresInSeconds: ATTESTATION_TTL_SECONDS }
          );

          const target = new URL(statePayload.redirect_uri);
          target.hash = `wowa_token=${encodeURIComponent(attestation)}`;

          const clearCookie = `${STATE_COOKIE}=; Path=/callback; HttpOnly; SameSite=Lax; Max-Age=0`;
          return new Response(null, {
            status: 302,
            headers: {
              Location: target.toString(),
              'Set-Cookie': clearCookie,
            },
          });
        } catch (err) {
          return json({ error: err.message }, 502);
        }
      }

      // Online verification convenience endpoint: POST /verify
      if (request.method === 'POST' && pathname === '/verify') {
        let body;
        try {
          body = await request.json();
        } catch {
          return json({ valid: false, error: 'Invalid JSON body' }, 400);
        }
        try {
          const { header, payload } = await verifyJwt(body?.token, keys.publicKey, {
            expectedIssuer: issuer,
            expectedTyp: 'wowa+jwt',
          });
          return json({ valid: true, header, payload });
        } catch (err) {
          return json({ valid: false, error: err.message }, 401);
        }
      }

      return json({ error: 'Not found' }, 404);
    },
  };
}
