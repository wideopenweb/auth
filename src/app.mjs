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
import { WOWA_CLIENT_JS, WOWA_VERIFY_JS } from './static-modules.mjs';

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

function js(body, status = 200) {
  return new Response(body, {
    status,
    headers: {
      'Content-Type': 'application/javascript; charset=utf-8',
      'Access-Control-Allow-Origin': '*',
      'Cache-Control': 'public, max-age=300',
    },
  });
}

function isPrivateHost(hostname) {
  const h = hostname.toLowerCase();
  if (h === 'localhost' || h.endsWith('.local') || h.endsWith('.internal')) return true;
  if (/^(127\.|10\.|192\.168\.|169\.254\.|0\.|\[::1\]|\[fc|\[fd|\[fe80)/i.test(h)) return true;
  if (/^172\.(1[6-9]|2\d|3[01])\./.test(h)) return true;
  return false;
}

async function checkWellKnownOptIn(origin, hostname, issuer, fetchImpl) {
  if (isPrivateHost(hostname)) return false;
  const cleanIssuer = issuer.replace(/\/+$/, '');

  // 1. Explicit /.well-known/wowa.json opt-in
  try {
    const res = await fetchImpl(`${origin}/.well-known/wowa.json`, {
      headers: { Accept: 'application/json', 'User-Agent': 'wowa-auth' },
    });
    if (res.ok) {
      const doc = await res.json();
      const single = String(doc?.issuer || doc?.wowa_issuer || '').replace(/\/+$/, '');
      const list = Array.isArray(doc?.issuers)
        ? doc.issuers.map((s) => String(s).replace(/\/+$/, ''))
        : [];
      if (single === cleanIssuer || list.includes(cleanIssuer) || doc?.allow === true) {
        return true;
      }
    }
  } catch {
    // ignore fetch/parse errors and try wow-identity.json
  }

  // 2. Existing Wide Open Web identity manifest (/.well-known/wow-identity.json)
  try {
    const res = await fetchImpl(`${origin}/.well-known/wow-identity.json`, {
      headers: { Accept: 'application/json', 'User-Agent': 'wowa-auth' },
    });
    if (res.ok) {
      const doc = await res.json();
      const claimedDomain = String(doc?.domain || '').toLowerCase().replace(/^www\./, '');
      const reqDomain = hostname.toLowerCase().replace(/^www\./, '');
      if (claimedDomain && claimedDomain === reqDomain) {
        return true;
      }
    }
  } catch {
    // ignore
  }

  return false;
}

async function isAllowedRedirect(targetUrl, issuer, env, fetchImpl = fetch) {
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
  if (allowed.has(parsed.origin)) return true;

  // Dynamic zero-config opt-in for any public HTTPS site publishing /.well-known/wowa.json or wow-identity.json
  if (parsed.protocol === 'https:' && env.WOWA_DISABLE_WELL_KNOWN_OPT_IN !== 'true') {
    return checkWellKnownOptIn(parsed.origin, parsed.hostname, issuer, fetchImpl);
  }

  return false;
}

function renderHomePage({ issuer, providers, ephemeralKey }) {
  const configured = providers.filter((p) => p.configured);
  const buttons =
    configured.length > 0
      ? configured
          .map((p) => {
            const icon = PROVIDER_ICONS[p.id] || '';
            return `<a class="btn btn-provider" href="/auth/${escapeHtml(p.id)}?redirect_uri=${encodeURIComponent(issuer + '/')}">${icon}<span>Sign in with ${escapeHtml(p.label)}</span></a>`;
          })
          .join('\n        ')
      : '<p class="muted">No OAuth providers configured yet. Run <code>npm run setup</code> or set provider env vars to enable sign-in.</p>';

  const snippetHtml = escapeHtml(
`<script type="module" src="${issuer}/wowa.js"></script>
<wowa-login></wowa-login>`
  );
  const wellKnownJson = escapeHtml(`{\n  "issuer": "${issuer}"\n}`);

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>WOWA — Wide Open Web Auth</title>
  <style>
    :root { --bg:#0b0f14; --card:#111822; --text:#eef2f6; --muted:#94a3b8; --accent:#6ee7b7; --border:rgba(148,163,184,0.18); }
    * { box-sizing:border-box; }
    body { margin:0; font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif; background:var(--bg); color:var(--text); line-height:1.6; padding:36px 18px 56px; }
    .wrap { max-width:760px; margin:0 auto; }
    .badge { display:inline-block; font-size:0.72rem; font-weight:700; letter-spacing:0.08em; text-transform:uppercase; color:var(--accent); background:rgba(110,231,183,0.12); padding:3px 10px; border-radius:999px; margin-bottom:10px; }
    h1 { margin:0 0 8px; letter-spacing:-0.03em; font-size:1.85rem; }
    h2 { margin:0 0 12px; font-size:1.08rem; }
    .sub { color:var(--muted); margin:0 0 26px; font-size:1rem; }
    .muted { color:var(--muted); font-size:0.9rem; margin:0 0 12px; }
    .card { background:var(--card); border:1px solid var(--border); border-radius:14px; padding:22px; margin-bottom:18px; }
    .btns { display:flex; flex-wrap:wrap; gap:10px; }
    .btn { display:inline-flex; align-items:center; gap:9px; padding:10px 15px; border-radius:10px; font-weight:600; text-decoration:none; border:1px solid var(--border); font-size:0.92rem; transition:background 0.15s, border-color 0.15s; }
    .btn-provider { background:#182234; color:var(--text); }
    .btn-provider:hover { background:#202e46; border-color:var(--accent); }
    pre { background:#080c11; border:1px solid var(--border); border-radius:10px; padding:14px; overflow-x:auto; font-size:0.83rem; color:#cbd5e1; margin:10px 0 0; }
    code { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }
    a { color:var(--accent); }
    ul { margin:0; padding-left:18px; }
    li { margin-bottom:6px; }
    .warn { color:#fbbf24; font-size:0.86rem; margin-top:12px; }
    .ok { color:var(--accent); font-weight:600; }
    .err { color:#f87171; font-weight:600; }
    .foot { margin-top:24px; color:var(--muted); font-size:0.84rem; display:flex; flex-wrap:wrap; gap:14px; }
    .foot a { color:var(--muted); text-decoration:none; }
    .foot a:hover { color:var(--text); text-decoration:underline; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="badge">Wide Open Web</div>
    <h1>Wide Open Web Auth (WOWA)</h1>
    <p class="sub">Stateless, zero-database OAuth attestation broker. Verify logins with major providers, get a short-lived ES256-signed <code>wowa+jwt</code>, and verify it offline with JWKS.</p>

    <div class="card">
      <h2>Try It Live</h2>
      <div class="btns">
        ${buttons}
      </div>
      ${ephemeralKey ? '<p class="warn">Running with an ephemeral dev signing key. Run <code>npm run setup</code> or set <code>WOWA_PRIVATE_JWK</code> for persistent signatures.</p>' : ''}
    </div>

    <div class="card" id="result-card" style="display:none;">
      <h2>Verified WOWA Attestation</h2>
      <p id="verify-status"></p>
      <pre id="payload-out"></pre>
      <details style="margin-top:10px;">
        <summary style="cursor:pointer;color:var(--muted);">Raw WOWA JWT</summary>
        <pre id="token-out" style="word-break:break-all;white-space:pre-wrap;"></pre>
      </details>
    </div>

    <div class="card">
      <h2>Add to Any Site in 2 Lines</h2>
      <p class="muted">Drop <code>&lt;wowa-login&gt;</code> on any HTTPS page and publish <code>/.well-known/wowa.json</code> on your domain to opt in:</p>
      <pre><code>${snippetHtml}</code></pre>
      <pre><code>// https://yoursite.com/.well-known/wowa.json\n${wellKnownJson}</code></pre>
    </div>

    <div class="card">
      <h2>Endpoints &amp; Offline Verification</h2>
      <ul>
        <li><a href="/login?redirect_uri=${encodeURIComponent(issuer + '/')}"><code>GET /login?redirect_uri=...</code></a> — Hosted provider chooser</li>
        <li><a href="/wowa.js"><code>GET /wowa.js</code></a> — Drop-in browser client &amp; <code>&lt;wowa-login&gt;</code> component</li>
        <li><a href="/verify.mjs"><code>GET /verify.mjs</code></a> — Standalone WebCrypto ES256 verifier</li>
        <li><a href="/.well-known/jwks.json"><code>GET /.well-known/jwks.json</code></a> — Public ES256 key for offline JWT verification</li>
        <li><a href="/.well-known/openid-configuration"><code>GET /.well-known/openid-configuration</code></a> — Broker discovery metadata</li>
        <li><a href="/providers"><code>GET /providers</code></a> — Enabled OAuth providers</li>
      </ul>
    </div>

    <div class="foot">
      <a href="https://github.com/wideopenweb/auth">GitHub (wideopenweb/auth)</a>
      <a href="https://wideopenweb.com">wideopenweb.com</a>
      <a href="/privacy">Privacy Policy</a>
      <a href="/terms">Terms of Service</a>
    </div>
  </div>
  <script>
  (async function() {
    var hash = new URLSearchParams(location.hash.replace(/^#/, ''));
    var token = hash.get('wowa_token');
    var errParam = hash.get('wowa_error');
    if (errParam) {
      history.replaceState(null, '', location.pathname);
      document.getElementById('result-card').style.display = 'block';
      document.getElementById('verify-status').innerHTML = '<span class="err">Sign-in cancelled: ' + errParam + '</span>';
      return;
    }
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

const PROVIDER_ICONS = {
  github: `<svg class="provider-icon" width="20" height="20" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 .5C5.65.5.5 5.65.5 12c0 5.08 3.29 9.39 7.86 10.91.58.11.79-.25.79-.56 0-.28-.01-1.02-.02-2-3.2.69-3.88-1.54-3.88-1.54-.52-1.33-1.28-1.69-1.28-1.69-1.05-.72.08-.7.08-.7 1.16.08 1.77 1.19 1.77 1.19 1.03 1.76 2.7 1.25 3.36.96.1-.75.4-1.25.73-1.54-2.55-.29-5.24-1.28-5.24-5.69 0-1.26.45-2.29 1.19-3.1-.12-.29-.52-1.46.11-3.05 0 0 .97-.31 3.18 1.18a11.05 11.05 0 0 1 5.79 0c2.21-1.49 3.18-1.18 3.18-1.18.63 1.59.23 2.76.11 3.05.74.81 1.19 1.84 1.19 3.1 0 4.42-2.69 5.39-5.26 5.68.41.36.78 1.06.78 2.14 0 1.55-.01 2.8-.01 3.18 0 .31.21.67.8.56A11.51 11.51 0 0 0 23.5 12C23.5 5.65 18.35.5 12 .5z"/></svg>`,
  google: `<svg class="provider-icon" width="20" height="20" viewBox="0 0 24 24" aria-hidden="true"><path fill="#4285F4" d="M23.49 12.27c0-.85-.08-1.67-.22-2.45H12v4.64h6.44a5.5 5.5 0 0 1-2.39 3.61v3h3.87c2.26-2.08 3.57-5.15 3.57-8.8z"/><path fill="#34A853" d="M12 24c3.24 0 5.95-1.07 7.93-2.91l-3.87-3c-1.07.72-2.45 1.15-4.06 1.15-3.12 0-5.77-2.11-6.71-4.95H1.29v3.1A12 12 0 0 0 12 24z"/><path fill="#FBBC05" d="M5.29 14.29A7.18 7.18 0 0 1 4.91 12c0-.8.14-1.57.38-2.29v-3.1H1.29A12 12 0 0 0 0 12c0 1.94.46 3.77 1.29 5.39l4-3.1z"/><path fill="#EA4335" d="M12 4.76c1.76 0 3.34.61 4.58 1.8l3.44-3.44C17.95 1.19 15.24 0 12 0A12 12 0 0 0 1.29 6.61l4 3.1c.94-2.84 3.59-4.95 6.71-4.95z"/></svg>`,
  microsoft: `<svg class="provider-icon" width="20" height="20" viewBox="0 0 24 24" aria-hidden="true"><rect x="1" y="1" width="10.5" height="10.5" fill="#F25022"/><rect x="12.5" y="1" width="10.5" height="10.5" fill="#7FBA00"/><rect x="1" y="12.5" width="10.5" height="10.5" fill="#00A4EF"/><rect x="12.5" y="12.5" width="10.5" height="10.5" fill="#FFB900"/></svg>`,
  x: `<svg class="provider-icon" width="19" height="19" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-5.214-6.817L4.99 21.75H1.68l7.73-8.835L1.254 2.25H8.08l4.713 6.231zm-1.161 17.52h1.833L7.084 4.126H5.117z"/></svg>`,
  facebook: `<svg class="provider-icon" width="20" height="20" viewBox="0 0 24 24" aria-hidden="true"><path fill="#1877F2" d="M24 12.07C24 5.41 18.63 0 12 0S0 5.41 0 12.07c0 6.02 4.39 11.01 10.13 11.93v-8.44H7.08v-3.49h3.05V9.41c0-3.02 1.79-4.69 4.53-4.69 1.31 0 2.68.24 2.68.24v2.96h-1.51c-1.49 0-1.95.93-1.95 1.88v2.26h3.32l-.53 3.49h-2.79V24C19.61 23.08 24 18.09 24 12.07z"/></svg>`,
};

function renderLoginPage({ providers, redirectUri }) {
  let hostLabel = '';
  try {
    hostLabel = new URL(redirectUri).host;
  } catch {
    hostLabel = redirectUri;
  }

  const providerButtons = providers
    .map((p) => {
      const icon = PROVIDER_ICONS[p.id] || '';
      if (p.configured) {
        return `<a class="provider-btn provider-active" href="/auth/${escapeHtml(p.id)}?redirect_uri=${encodeURIComponent(redirectUri)}">
          <span class="provider-left">${icon}<span class="provider-name">Continue with ${escapeHtml(p.label)}</span></span>
          <span class="provider-arrow">&rarr;</span>
        </a>`;
      }
      return `<div class="provider-btn provider-disabled" aria-disabled="true">
        <span class="provider-left">${icon}<span class="provider-name">${escapeHtml(p.label)}</span></span>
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
      margin: 0 0 20px;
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
    .provider-left {
      display: inline-flex;
      align-items: center;
      gap: 12px;
    }
    .provider-icon {
      flex-shrink: 0;
    }
    .provider-disabled .provider-icon {
      opacity: 0.45;
      filter: grayscale(40%);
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
      justify-content: flex-end;
      align-items: center;
      font-size: 0.82rem;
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
    <h1 style="margin-bottom:6px;">Sign in with WOW Auth</h1>
    <p class="subtitle">Continue to <strong>${escapeHtml(hostLabel)}</strong></p>
    <div class="providers">
      ${providerButtons}
    </div>
    <div class="footer">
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

      // Drop-in client & standalone verifier modules
      if (request.method === 'GET' && pathname === '/wowa.js') {
        return js(WOWA_CLIENT_JS);
      }
      if (request.method === 'GET' && pathname === '/verify.mjs') {
        return js(WOWA_VERIFY_JS);
      }

      // Hosted WOW Auth sign-in chooser: GET /login?redirect_uri=...
      if (request.method === 'GET' && pathname === '/login') {
        const redirectUri = url.searchParams.get('redirect_uri') || `${issuer}/`;
        if (!(await isAllowedRedirect(redirectUri, issuer, env, fetchImpl))) {
          return json(
            {
              error:
                'redirect_uri origin is not in WOWA_ALLOWED_ORIGINS and has no valid /.well-known/wowa.json or /.well-known/wow-identity.json opt-in',
            },
            400
          );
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
<li>Source code: <a href="https://github.com/wideopenweb/auth">github.com/wideopenweb/auth</a></li>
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
        if (!(await isAllowedRedirect(redirectUri, issuer, env, fetchImpl))) {
          return json(
            {
              error:
                'redirect_uri origin is not in WOWA_ALLOWED_ORIGINS and has no valid /.well-known/wowa.json or /.well-known/wow-identity.json opt-in',
            },
            400
          );
        }

        const nonce = randomToken(16);
        const codeVerifier = provider.supportsPkce ? randomToken(32) : null;
        const stateToken = await signJwt(
          {
            iss: issuer,
            provider: provider.id,
            redirect_uri: redirectUri,
            nonce,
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
        const cookieValue = codeVerifier ? `${nonce}.${codeVerifier}` : nonce;
        const cookie = [
          `${STATE_COOKIE}=${encodeURIComponent(cookieValue)}`,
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

        const isHttps = issuer.startsWith('https://');
        const clearCookie = [
          `${STATE_COOKIE}=`,
          'Path=/callback',
          'HttpOnly',
          'SameSite=Lax',
          'Max-Age=0',
          ...(isHttps ? ['Secure'] : []),
        ].join('; ');

        const oauthError = url.searchParams.get('error');
        const stateToken = url.searchParams.get('state');
        const cookies = parseCookies(request.headers.get('cookie'));
        const rawCookie = cookies[STATE_COOKIE] || '';
        const dotIdx = rawCookie.indexOf('.');
        const cookieNonce = dotIdx === -1 ? rawCookie : rawCookie.slice(0, dotIdx);
        const cookieCodeVerifier = dotIdx === -1 ? null : rawCookie.slice(dotIdx + 1);

        if (oauthError) {
          if (stateToken && cookieNonce) {
            try {
              const { payload: sp } = await verifyJwt(stateToken, keys.publicKey, {
                expectedIssuer: issuer,
                expectedTyp: 'wowa-state+jwt',
              });
              if (
                sp.provider === provider.id &&
                sp.nonce === cookieNonce &&
                (await isAllowedRedirect(sp.redirect_uri, issuer, env, fetchImpl))
              ) {
                const target = new URL(sp.redirect_uri);
                target.hash = `wowa_error=${encodeURIComponent(oauthError)}`;
                return new Response(null, {
                  status: 302,
                  headers: { Location: target.toString(), 'Set-Cookie': clearCookie },
                });
              }
            } catch {
              // fall through to JSON error
            }
          }
          return json(
            { error: oauthError, error_description: url.searchParams.get('error_description') || '' },
            400
          );
        }

        const code = url.searchParams.get('code');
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

        if (!cookieNonce || cookieNonce !== statePayload.nonce) {
          return json({ error: 'State CSRF cookie mismatch' }, 400);
        }

        if (provider.supportsPkce && !cookieCodeVerifier) {
          return json({ error: 'Missing PKCE verifier cookie' }, 400);
        }

        try {
          const accessToken = await exchangeAuthorizationCode(
            provider,
            {
              code,
              redirectUri: `${issuer}/callback/${provider.id}`,
              codeVerifier: cookieCodeVerifier,
            },
            fetchImpl
          );

          const identity = await provider.fetchIdentity(accessToken, fetchImpl);
          const targetOrigin = new URL(statePayload.redirect_uri).origin;
          const attestation = await signJwt(
            {
              iss: issuer,
              aud: targetOrigin,
              jti: randomToken(16),
              sub: `${identity.provider}:${identity.provider_sub}`,
              ...identity,
            },
            keys,
            { typ: 'wowa+jwt', expiresInSeconds: ATTESTATION_TTL_SECONDS }
          );

          const target = new URL(statePayload.redirect_uri);
          target.hash = `wowa_token=${encodeURIComponent(attestation)}`;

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
