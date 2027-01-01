// Pluggable OAuth 2.0 / OIDC provider adapters for WOWA.
// Every provider normalizes into the exact same portable identity proof shape:
//   { provider, provider_sub, handle, name, email, email_verified, avatar, profile_url }

export const PROVIDERS = {
  github: {
    id: 'github',
    label: 'GitHub',
    authorizeUrl: 'https://github.com/login/oauth/authorize',
    tokenUrl: 'https://github.com/login/oauth/access_token',
    scope: 'read:user user:email',
    supportsPkce: true,
    envKeys: ['GITHUB_CLIENT_ID', 'GITHUB_CLIENT_SECRET'],
    async fetchIdentity(accessToken, fetchImpl = fetch) {
      const headers = {
        Authorization: `Bearer ${accessToken}`,
        Accept: 'application/vnd.github+json',
        'User-Agent': 'wowa-auth',
      };
      const userRes = await fetchImpl('https://api.github.com/user', { headers });
      if (!userRes.ok) throw new Error(`GitHub user fetch failed (${userRes.status})`);
      const user = await userRes.json();

      let email = user.email || null;
      let emailVerified = false;
      const emailRes = await fetchImpl('https://api.github.com/user/emails', { headers });
      if (emailRes.ok) {
        const emails = await emailRes.json();
        if (email) {
          const match = emails.find((e) => e.email?.toLowerCase() === email.toLowerCase());
          if (match) emailVerified = Boolean(match.verified);
        } else {
          const primary = emails.find((e) => e.primary && e.verified) || emails.find((e) => e.verified);
          if (primary) {
            email = primary.email;
            emailVerified = Boolean(primary.verified);
          }
        }
      }

      return {
        provider: 'github',
        provider_sub: String(user.id),
        handle: `github:${user.login}`,
        name: user.name || user.login,
        email,
        email_verified: emailVerified,
        avatar: user.avatar_url || null,
        profile_url: user.html_url || `https://github.com/${user.login}`,
      };
    },
  },

  google: {
    id: 'google',
    label: 'Google',
    authorizeUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
    tokenUrl: 'https://oauth2.googleapis.com/token',
    scope: 'openid email profile',
    supportsPkce: true,
    envKeys: ['GOOGLE_CLIENT_ID', 'GOOGLE_CLIENT_SECRET'],
    async fetchIdentity(accessToken, fetchImpl = fetch) {
      const res = await fetchImpl('https://openidconnect.googleapis.com/v1/userinfo', {
        headers: { Authorization: `Bearer ${accessToken}` },
      });
      if (!res.ok) throw new Error(`Google userinfo fetch failed (${res.status})`);
      const u = await res.json();
      return {
        provider: 'google',
        provider_sub: String(u.sub),
        handle: u.email ? `google:${u.email}` : `google:${u.sub}`,
        name: u.name || u.email || 'Google User',
        email: u.email || null,
        email_verified: Boolean(u.email_verified),
        avatar: u.picture || null,
        profile_url: null,
      };
    },
  },

  microsoft: {
    id: 'microsoft',
    label: 'Microsoft',
    authorizeUrl: 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize',
    tokenUrl: 'https://login.microsoftonline.com/common/oauth2/v2.0/token',
    scope: 'openid email profile User.Read',
    supportsPkce: true,
    envKeys: ['MICROSOFT_CLIENT_ID', 'MICROSOFT_CLIENT_SECRET'],
    async fetchIdentity(accessToken, fetchImpl = fetch) {
      const res = await fetchImpl('https://graph.microsoft.com/v1.0/me', {
        headers: { Authorization: `Bearer ${accessToken}` },
      });
      if (!res.ok) throw new Error(`Microsoft Graph /me fetch failed (${res.status})`);
      const u = await res.json();
      const email = u.mail || u.userPrincipalName || null;
      return {
        provider: 'microsoft',
        provider_sub: String(u.id),
        handle: email ? `microsoft:${email}` : `microsoft:${u.id}`,
        name: u.displayName || email || 'Microsoft User',
        email,
        email_verified: Boolean(email),
        avatar: null,
        profile_url: null,
      };
    },
  },

  x: {
    id: 'x',
    label: 'X',
    authorizeUrl: 'https://x.com/i/oauth2/authorize',
    tokenUrl: 'https://api.x.com/2/oauth2/token',
    scope: 'tweet.read users.read',
    supportsPkce: true,
    tokenAuth: 'basic',
    envKeys: ['X_CLIENT_ID', 'X_CLIENT_SECRET'],
    async fetchIdentity(accessToken, fetchImpl = fetch) {
      const res = await fetchImpl(
        'https://api.x.com/2/users/me?user.fields=profile_image_url,name,username',
        { headers: { Authorization: `Bearer ${accessToken}` } }
      );
      if (!res.ok) throw new Error(`X /2/users/me fetch failed (${res.status})`);
      const json = await res.json();
      const u = json.data || {};
      return {
        provider: 'x',
        provider_sub: String(u.id || ''),
        handle: u.username ? `x:${u.username}` : `x:${u.id}`,
        name: u.name || u.username || 'X User',
        email: null,
        email_verified: false,
        avatar: u.profile_image_url ? u.profile_image_url.replace('_normal', '_400x400') : null,
        profile_url: u.username ? `https://x.com/${u.username}` : null,
      };
    },
  },

  facebook: {
    id: 'facebook',
    label: 'Facebook',
    authorizeUrl: 'https://www.facebook.com/v21.0/dialog/oauth',
    tokenUrl: 'https://graph.facebook.com/v21.0/oauth/access_token',
    scope: 'public_profile,email',
    supportsPkce: false,
    envKeys: ['FACEBOOK_CLIENT_ID', 'FACEBOOK_CLIENT_SECRET'],
    async fetchIdentity(accessToken, fetchImpl = fetch) {
      const url = new URL('https://graph.facebook.com/v21.0/me');
      url.searchParams.set('fields', 'id,name,email,picture.type(large)');
      url.searchParams.set('access_token', accessToken);
      const res = await fetchImpl(url.toString());
      if (!res.ok) throw new Error(`Facebook /me fetch failed (${res.status})`);
      const u = await res.json();
      return {
        provider: 'facebook',
        provider_sub: String(u.id),
        handle: `facebook:${u.id}`,
        name: u.name || 'Facebook User',
        email: u.email || null,
        email_verified: Boolean(u.email),
        avatar: u.picture?.data?.url || null,
        profile_url: null,
      };
    },
  },
};

export function getProviderConfig(providerId, env) {
  const def = PROVIDERS[providerId];
  if (!def) return null;
  const [idKey, secretKey] = def.envKeys;
  const clientId = env[idKey];
  const clientSecret = env[secretKey];
  if (!clientId || !clientSecret) return null;
  return { ...def, clientId, clientSecret };
}

export function listConfiguredProviders(env) {
  return Object.values(PROVIDERS).map((p) => {
    const configured = Boolean(env[p.envKeys[0]] && env[p.envKeys[1]]);
    return { id: p.id, label: p.label, configured };
  });
}

export async function exchangeAuthorizationCode(provider, { code, redirectUri, codeVerifier }, fetchImpl = fetch) {
  const params = new URLSearchParams({
    client_id: provider.clientId,
    code,
    redirect_uri: redirectUri,
    grant_type: 'authorization_code',
  });
  const headers = {
    'Content-Type': 'application/x-www-form-urlencoded',
    Accept: 'application/json',
  };
  if (provider.tokenAuth === 'basic') {
    headers.Authorization = `Basic ${btoa(`${provider.clientId}:${provider.clientSecret}`)}`;
  } else {
    params.set('client_secret', provider.clientSecret);
  }
  if (provider.supportsPkce && codeVerifier) {
    params.set('code_verifier', codeVerifier);
  }

  const res = await fetchImpl(provider.tokenUrl, {
    method: 'POST',
    headers,
    body: params.toString(),
  });

  if (!res.ok) {
    const detail = await res.text().catch(() => '');
    throw new Error(`${provider.label} token exchange failed (${res.status}): ${detail.slice(0, 200)}`);
  }

  const data = await res.json();
  if (!data.access_token) {
    throw new Error(`${provider.label} token response missing access_token`);
  }
  return data.access_token;
}
