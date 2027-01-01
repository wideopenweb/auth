// Zero-dependency browser client & <wowa-login> Web Component for Wide Open Web Auth (WOWA).
// Load directly from https://auth.wideopenweb.com/wowa.js or import from 'wowa-auth/client'.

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
    const header = JSON.parse(decodeBase64Url(parts[0]));
    const payload = JSON.parse(decodeBase64Url(parts[1]));
    return { header, payload };
  } catch {
    return null;
  }
}

function isExpired(payload) {
  if (!payload || typeof payload.exp !== 'number') return false;
  return payload.exp <= Math.floor(Date.now() / 1000);
}

function defaultIssuer() {
  try {
    return new URL(import.meta.url).origin;
  } catch {
    return 'https://auth.wideopenweb.com';
  }
}

export function initWowa({
  issuer = defaultIssuer(),
  redirectUri = typeof location !== 'undefined' ? location.href.split('#')[0] : '',
  storageKey = 'wowa_token',
  storage = typeof sessionStorage !== 'undefined' ? sessionStorage : null,
} = {}) {
  const cleanIssuer = String(issuer).replace(/\/+$/, '');
  let token = null;
  let error = null;

  // 1. Capture #wowa_token or #wowa_error from URL fragment on OAuth return
  if (typeof location !== 'undefined' && location.hash) {
    const params = new URLSearchParams(location.hash.replace(/^#/, ''));
    const hashToken = params.get('wowa_token');
    const hashError = params.get('wowa_error');
    if (hashToken || hashError) {
      if (hashToken) {
        token = hashToken;
        try {
          storage?.setItem(storageKey, hashToken);
        } catch {
          // ignore storage restrictions
        }
      }
      if (hashError) error = hashError;
      params.delete('wowa_token');
      params.delete('wowa_error');
      const remaining = params.toString();
      const cleanUrl = location.pathname + location.search + (remaining ? `#${remaining}` : '');
      try {
        history.replaceState(null, '', cleanUrl);
      } catch {
        // ignore history errors
      }
    }
  }

  // 2. Fall back to stored token
  if (!token && storage) {
    try {
      token = storage.getItem(storageKey);
    } catch {
      token = null;
    }
  }

  // 3. Decode & check expiry (client-side UX only; backends must verify signature via JWKS)
  let user = null;
  if (token) {
    const decoded = decodeWowaToken(token);
    if (!decoded || isExpired(decoded.payload)) {
      token = null;
      try {
        storage?.removeItem(storageKey);
      } catch {
        // ignore
      }
    } else {
      user = decoded.payload;
    }
  }

  const loginUrl = (provider) => {
    const path = provider ? `/auth/${encodeURIComponent(provider)}` : '/login';
    return `${cleanIssuer}${path}?redirect_uri=${encodeURIComponent(redirectUri)}`;
  };

  return {
    issuer: cleanIssuer,
    token,
    user,
    error,
    isAuthenticated: Boolean(user && token),
    loginUrl,
    login(provider) {
      if (typeof location !== 'undefined') location.href = loginUrl(provider);
    },
    logout() {
      token = null;
      user = null;
      try {
        storage?.removeItem(storageKey);
      } catch {
        // ignore
      }
    },
  };
}

// Optional <wowa-login> Web Component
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

      this.shadowRoot.innerHTML = `
        <style>
          :host { display: inline-flex; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
          .btn {
            display: inline-flex; align-items: center; gap: 8px;
            padding: 9px 15px; border-radius: 9px; font-size: 14px; font-weight: 600;
            text-decoration: none; cursor: pointer; border: 1px solid rgba(110, 231, 183, 0.35);
            background: #131b2b; color: #edf2f7; transition: background 0.15s, border-color 0.15s;
          }
          .btn:hover { background: #1c2840; border-color: #6ee7b7; }
          .pill {
            display: inline-flex; align-items: center; gap: 10px;
            padding: 6px 12px; border-radius: 999px; font-size: 13px;
            background: #131b2b; color: #edf2f7; border: 1px solid rgba(255,255,255,0.14);
          }
          .avatar { width: 22px; height: 22px; border-radius: 50%; object-fit: cover; }
          .out {
            background: transparent; border: none; color: #94a3b8; cursor: pointer;
            font-size: 12px; padding: 2px 4px; text-decoration: underline;
          }
          .out:hover { color: #edf2f7; }
        </style>
        ${
          wowa.isAuthenticated
            ? `<span class="pill">
                ${wowa.user.avatar ? `<img class="avatar" src="${wowa.user.avatar}" alt="">` : ''}
                <span>${wowa.user.name || wowa.user.handle}</span>
                <button class="out" type="button">Sign out</button>
              </span>`
            : `<a class="btn" href="${wowa.loginUrl()}">${label}</a>`
        }
      `;

      const outBtn = this.shadowRoot.querySelector('.out');
      if (outBtn) {
        outBtn.addEventListener('click', () => {
          wowa.logout();
          this.dispatchEvent(new CustomEvent('wowa-logout', { bubbles: true }));
          this.render();
        });
      }

      if (wowa.isAuthenticated) {
        this.dispatchEvent(
          new CustomEvent('wowa-auth', {
            bubbles: true,
            detail: { user: wowa.user, token: wowa.token },
          })
        );
      }
    }
  }

  if (!customElements.get('wowa-login')) {
    customElements.define('wowa-login', WowaLoginElement);
  }
}
