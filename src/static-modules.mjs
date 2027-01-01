// Self-contained browser/edge ESM modules served at /wowa.js and /verify.mjs.
// Exported as strings so they work identically in Cloudflare Workers and Node.js with zero build step.

export const WOWA_CLIENT_JS = `// Wide Open Web Auth (WOWA) drop-in client & <wowa-login> Web Component
function decodeBase64Url(str) {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

export function decodeWowaToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    return {
      header: JSON.parse(decodeBase64Url(parts[0])),
      payload: JSON.parse(decodeBase64Url(parts[1])),
    };
  } catch {
    return null;
  }
}

function isExpired(payload) {
  return Boolean(payload && typeof payload.exp === 'number' && payload.exp <= Math.floor(Date.now() / 1000));
}

function defaultIssuer() {
  try { return new URL(import.meta.url).origin; } catch { return 'https://auth.wideopenweb.com'; }
}

export function initWowa({
  issuer = defaultIssuer(),
  redirectUri = typeof location !== 'undefined' ? location.href.split('#')[0] : '',
  storageKey = 'wowa_token',
  storage = typeof sessionStorage !== 'undefined' ? sessionStorage : null,
} = {}) {
  const cleanIssuer = String(issuer).replace(/\\/+$/, '');
  let token = null;
  let error = null;

  if (typeof location !== 'undefined' && location.hash) {
    const params = new URLSearchParams(location.hash.replace(/^#/, ''));
    const hashToken = params.get('wowa_token');
    const hashError = params.get('wowa_error');
    if (hashToken || hashError) {
      if (hashToken) {
        token = hashToken;
        try { storage?.setItem(storageKey, hashToken); } catch {}
      }
      if (hashError) error = hashError;
      params.delete('wowa_token');
      params.delete('wowa_error');
      const rem = params.toString();
      try { history.replaceState(null, '', location.pathname + location.search + (rem ? '#' + rem : '')); } catch {}
    }
  }

  if (!token && storage) {
    try { token = storage.getItem(storageKey); } catch { token = null; }
  }

  let user = null;
  if (token) {
    const decoded = decodeWowaToken(token);
    if (!decoded || isExpired(decoded.payload)) {
      token = null;
      try { storage?.removeItem(storageKey); } catch {}
    } else {
      user = decoded.payload;
    }
  }

  const loginUrl = (provider) => {
    const path = provider ? '/auth/' + encodeURIComponent(provider) : '/login';
    return cleanIssuer + path + '?redirect_uri=' + encodeURIComponent(redirectUri);
  };

  return {
    issuer: cleanIssuer,
    token,
    user,
    error,
    isAuthenticated: Boolean(user && token),
    loginUrl,
    login(provider) { if (typeof location !== 'undefined') location.href = loginUrl(provider); },
    logout() {
      token = null;
      user = null;
      try { storage?.removeItem(storageKey); } catch {}
    },
  };
}

if (typeof HTMLElement !== 'undefined' && typeof customElements !== 'undefined') {
  class WowaLoginElement extends HTMLElement {
    connectedCallback() {
      if (!this.shadowRoot) this.attachShadow({ mode: 'open' });
      this.render();
    }
    render() {
      const issuer = this.getAttribute('issuer') || defaultIssuer();
      const redirectUri = this.getAttribute('redirect-uri') || location.href.split('#')[0];
      const label = this.getAttribute('label') || 'Sign in with WOW Auth';
      const wowa = initWowa({ issuer, redirectUri });
      const esc = (s) => String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');

      this.shadowRoot.innerHTML = \`
        <style>
          :host { display: inline-flex; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
          .btn {
            display: inline-flex; align-items: center; gap: 8px; padding: 9px 15px; border-radius: 9px;
            font-size: 14px; font-weight: 600; text-decoration: none; cursor: pointer;
            border: 1px solid rgba(110, 231, 183, 0.35); background: #131b2b; color: #edf2f7;
            transition: background 0.15s, border-color 0.15s;
          }
          .btn:hover { background: #1c2840; border-color: #6ee7b7; }
          .pill {
            display: inline-flex; align-items: center; gap: 10px; padding: 6px 12px; border-radius: 999px;
            font-size: 13px; background: #131b2b; color: #edf2f7; border: 1px solid rgba(255,255,255,0.14);
          }
          .avatar { width: 22px; height: 22px; border-radius: 50%; object-fit: cover; }
          .out { background: transparent; border: none; color: #94a3b8; cursor: pointer; font-size: 12px; padding: 2px 4px; text-decoration: underline; }
          .out:hover { color: #edf2f7; }
        </style>
        \${wowa.isAuthenticated
          ? \`<span class="pill">\${wowa.user.avatar ? \`<img class="avatar" src="\${esc(wowa.user.avatar)}" alt="">\` : ''}<span>\${esc(wowa.user.name || wowa.user.handle)}</span><button class="out" type="button">Sign out</button></span>\`
          : \`<a class="btn" href="\${esc(wowa.loginUrl())}">\${esc(label)}</a>\`}
      \`;

      const outBtn = this.shadowRoot.querySelector('.out');
      if (outBtn) {
        outBtn.addEventListener('click', () => {
          wowa.logout();
          this.dispatchEvent(new CustomEvent('wowa-logout', { bubbles: true }));
          this.render();
        });
      }
      if (wowa.isAuthenticated) {
        this.dispatchEvent(new CustomEvent('wowa-auth', { bubbles: true, detail: { user: wowa.user, token: wowa.token } }));
      }
    }
  }
  if (!customElements.get('wowa-login')) customElements.define('wowa-login', WowaLoginElement);
}
`;

export const WOWA_VERIFY_JS = `// Standalone zero-dependency WOWA ES256 attestation verifier (WebCrypto).
const enc = new TextEncoder();
const dec = new TextDecoder();

function b64UrlDecode(str) {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export async function verifyWowaAttestation(
  token,
  { issuer, allowedIssuers, expectedAudience, fetchImpl = fetch } = {}
) {
  if (!token || typeof token !== 'string') throw new Error('Missing WOWA token');
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('Malformed WOWA token');

  const header = JSON.parse(dec.decode(b64UrlDecode(parts[0])));
  const payload = JSON.parse(dec.decode(b64UrlDecode(parts[1])));

  const normIssuer = issuer ? issuer.replace(/\\/+$/, '') : '';
  const normAllowed = Array.isArray(allowedIssuers)
    ? allowedIssuers.map((s) => String(s).replace(/\\/+$/, '')).filter(Boolean)
    : [];

  if (!normIssuer && normAllowed.length === 0) {
    throw new Error('Trusted issuer or allowedIssuers is required');
  }

  let targetIssuer = normIssuer;
  if (!targetIssuer) {
    const claimed = String(payload.iss || '').replace(/\\/+$/, '');
    if (!claimed || !normAllowed.includes(claimed)) {
      throw new Error('Untrusted issuer: ' + (claimed || '(missing)'));
    }
    targetIssuer = claimed;
  }

  if (header.alg !== 'ES256') throw new Error('Unsupported alg: ' + header.alg);
  if (header.typ !== 'wowa+jwt') throw new Error('Unexpected typ: ' + header.typ);

  const jwksRes = await fetchImpl(targetIssuer + '/.well-known/jwks.json');
  if (!jwksRes.ok) throw new Error('Failed to fetch JWKS (' + jwksRes.status + ')');
  const { keys = [] } = await jwksRes.json();
  const jwk = keys.find((k) => !header.kid || k.kid === header.kid) || keys[0];
  if (!jwk) throw new Error('No matching public key in JWKS');

  const key = await crypto.subtle.importKey(
    'jwk',
    jwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify']
  );
  const ok = await crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    b64UrlDecode(parts[2]),
    enc.encode(parts[0] + '.' + parts[1])
  );
  if (!ok) throw new Error('Invalid JWT signature');
  if (typeof payload.exp === 'number' && payload.exp < Math.floor(Date.now() / 1000)) {
    throw new Error('JWT expired');
  }
  if (payload.iss !== targetIssuer) throw new Error('Issuer mismatch');
  if (expectedAudience) {
    const aud = payload.aud;
    const match = Array.isArray(aud) ? aud.includes(expectedAudience) : aud === expectedAudience;
    if (!match) throw new Error('Audience mismatch');
  }
  return { header, payload };
}
`;
