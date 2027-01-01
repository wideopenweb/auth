import test from 'node:test';
import assert from 'node:assert/strict';
import { createWowaApp } from '../src/app.mjs';
import { base64UrlDecode, generateSigningKeyPair, verifyJwt } from '../src/crypto.mjs';
import { verifyWowaAttestation } from '../src/verify.mjs';

async function makeTestApp(extraEnv = {}, mockResponses = {}) {
  const { privateJwk } = await generateSigningKeyPair();
  const env = {
    WOWA_ISSUER: 'https://auth.wideopenweb.com',
    WOWA_ALLOWED_ORIGINS: 'https://benlackey.com,https://wideopenweb.com',
    WOWA_PRIVATE_JWK: JSON.stringify(privateJwk),
    GITHUB_CLIENT_ID: 'gh_id',
    GITHUB_CLIENT_SECRET: 'gh_secret',
    GOOGLE_CLIENT_ID: 'goog_id',
    GOOGLE_CLIENT_SECRET: 'goog_secret',
    MICROSOFT_CLIENT_ID: 'ms_id',
    MICROSOFT_CLIENT_SECRET: 'ms_secret',
    X_CLIENT_ID: 'x_id',
    X_CLIENT_SECRET: 'x_secret',
    FACEBOOK_CLIENT_ID: 'fb_id',
    FACEBOOK_CLIENT_SECRET: 'fb_secret',
    ...extraEnv,
  };

  const fetchImpl = async (url, opts) => {
    const key = String(url);
    for (const [pattern, handler] of Object.entries(mockResponses)) {
      if (key.startsWith(pattern)) {
        const result = typeof handler === 'function' ? handler(url, opts) : handler;
        return new Response(JSON.stringify(result), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
    }
    throw new Error(`Unexpected fetch in test: ${key}`);
  };

  return createWowaApp(env, { fetchImpl });
}

test('JWKS and discovery endpoints expose ES256 public key', async () => {
  const app = await makeTestApp();

  const jwksRes = await app.fetch(new Request('https://auth.wideopenweb.com/.well-known/jwks.json'));
  assert.equal(jwksRes.status, 200);
  const jwks = await jwksRes.json();
  assert.equal(jwks.keys.length, 1);
  assert.equal(jwks.keys[0].kty, 'EC');
  assert.equal(jwks.keys[0].crv, 'P-256');
  assert.equal(jwks.keys[0].alg, 'ES256');
  assert.equal(jwks.keys[0].d, undefined, 'private key parameter must never be leaked');

  const oidcRes = await app.fetch(
    new Request('https://auth.wideopenweb.com/.well-known/openid-configuration')
  );
  assert.equal(oidcRes.status, 200);
  const oidc = await oidcRes.json();
  assert.equal(oidc.jwks_uri, 'https://auth.wideopenweb.com/.well-known/jwks.json');
});

test('hosted /login, /privacy, and /terms pages render cleanly', async () => {
  const app = await makeTestApp();

  const loginRes = await app.fetch(
    new Request('https://auth.wideopenweb.com/login?redirect_uri=https://benlackey.com/')
  );
  assert.equal(loginRes.status, 200);
  const loginHtml = await loginRes.text();
  assert.match(loginHtml, /Sign in with WOW Auth/);
  assert.match(loginHtml, /Continue with GitHub/);
  assert.match(loginHtml, /Continue with X/);

  const badLogin = await app.fetch(
    new Request('https://auth.wideopenweb.com/login?redirect_uri=https://evil.example/')
  );
  assert.equal(badLogin.status, 400);

  const privacyRes = await app.fetch(new Request('https://auth.wideopenweb.com/privacy'));
  assert.equal(privacyRes.status, 200);
  assert.match(await privacyRes.text(), /WOW Auth Privacy Policy/);

  const termsRes = await app.fetch(new Request('https://auth.wideopenweb.com/terms'));
  assert.equal(termsRes.status, 200);
  assert.match(await termsRes.text(), /github\.com\/wideopenweb\/auth/);
});

test('blocks disallowed redirect_uri origins', async () => {
  const app = await makeTestApp();
  const res = await app.fetch(
    new Request('https://auth.wideopenweb.com/auth/github?redirect_uri=https://evil.example/steal')
  );
  assert.equal(res.status, 400);
  const body = await res.json();
  assert.match(body.error, /WOWA_ALLOWED_ORIGINS/);
});

test('full GitHub OAuth flow keeps PKCE verifier out of state JWT and issues immutable sub + aud', async () => {
  let receivedCodeVerifier = null;
  const app = await makeTestApp(
    {},
    {
      'https://github.com/login/oauth/access_token': (_url, opts) => {
        const params = new URLSearchParams(opts.body);
        receivedCodeVerifier = params.get('code_verifier');
        return { access_token: 'gho_test_token' };
      },
      'https://api.github.com/user/emails': [
        { email: 'ben@example.com', primary: true, verified: true },
      ],
      'https://api.github.com/user': {
        id: 42,
        login: 'benofben',
        name: 'Ben Lackey',
        email: 'ben@example.com',
        avatar_url: 'https://avatars.githubusercontent.com/u/42',
        html_url: 'https://github.com/benofben',
      },
    }
  );

  // 1. Start OAuth
  const startRes = await app.fetch(
    new Request('https://auth.wideopenweb.com/auth/github?redirect_uri=https://benlackey.com/posts/wow/')
  );
  assert.equal(startRes.status, 302);
  const location = new URL(startRes.headers.get('location'));
  assert.equal(location.origin, 'https://github.com');
  const state = location.searchParams.get('state');
  assert.ok(state);
  assert.ok(location.searchParams.get('code_challenge'));

  // Verify code_verifier is NOT leaked inside the unencrypted state JWT
  const statePayload = JSON.parse(new TextDecoder().decode(base64UrlDecode(state.split('.')[1])));
  assert.equal(statePayload.code_verifier, undefined, 'code_verifier must not be in state JWT');

  const setCookie = startRes.headers.get('set-cookie');
  assert.match(setCookie, /HttpOnly/);
  assert.match(setCookie, /Secure/);
  const cookiePair = setCookie.split(';')[0];

  // 2. Callback with matching CSRF + PKCE cookie
  const cbRes = await app.fetch(
    new Request(
      `https://auth.wideopenweb.com/callback/github?code=abc123&state=${encodeURIComponent(state)}`,
      { headers: { Cookie: cookiePair } }
    )
  );
  assert.equal(cbRes.status, 302);
  assert.ok(receivedCodeVerifier, 'PKCE code_verifier must be sent to token endpoint');
  const redirectBack = new URL(cbRes.headers.get('location'));
  assert.equal(redirectBack.origin, 'https://benlackey.com');
  const hashParams = new URLSearchParams(redirectBack.hash.replace(/^#/, ''));
  const token = hashParams.get('wowa_token');
  assert.ok(token);

  // 3. Verify online via POST /verify
  const verifyRes = await app.fetch(
    new Request('https://auth.wideopenweb.com/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token }),
    })
  );
  assert.equal(verifyRes.status, 200);
  const verified = await verifyRes.json();
  assert.equal(verified.valid, true);
  assert.equal(verified.payload.sub, 'github:42');
  assert.equal(verified.payload.handle, 'github:benofben');
  assert.equal(verified.payload.aud, 'https://benlackey.com');
  assert.ok(verified.payload.jti);
  assert.equal(verified.payload.provider, 'github');
  assert.equal(verified.payload.email, 'ben@example.com');
  assert.equal(verified.payload.email_verified, true);

  // 4. Verify offline via verifyWowaAttestation with explicit issuer & audience
  const offline = await verifyWowaAttestation(token, {
    issuer: 'https://auth.wideopenweb.com',
    expectedAudience: 'https://benlackey.com',
    fetchImpl: (u) => app.fetch(new Request(u)),
  });
  assert.equal(offline.payload.sub, 'github:42');
  assert.equal(offline.payload.handle, 'github:benofben');

  // 5. Verify offline with allowedIssuers
  const allowedOffline = await verifyWowaAttestation(token, {
    allowedIssuers: ['https://auth.wideopenweb.com'],
    expectedAudience: 'https://benlackey.com',
    fetchImpl: (u) => app.fetch(new Request(u)),
  });
  assert.equal(allowedOffline.payload.sub, 'github:42');

  // 6. Reject missing issuer/allowedIssuers (prevents untrusted iss spoofing)
  await assert.rejects(
    verifyWowaAttestation(token, { fetchImpl: (u) => app.fetch(new Request(u)) }),
    /Trusted issuer or allowedIssuers is required/
  );

  // 7. Reject audience mismatch
  await assert.rejects(
    verifyWowaAttestation(token, {
      issuer: 'https://auth.wideopenweb.com',
      expectedAudience: 'https://wideopenweb.com',
      fetchImpl: (u) => app.fetch(new Request(u)),
    }),
    /Audience mismatch/
  );

  // 8. Reject tampered token
  const tampered = token.slice(0, -4) + 'AAAA';
  const badRes = await app.fetch(
    new Request('https://auth.wideopenweb.com/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: tampered }),
    })
  );
  assert.equal(badRes.status, 401);
});

test('Google, Microsoft, X, and Facebook callbacks normalize to the same attestation schema', async () => {
  let xTokenAuthHeader = null;
  const cases = [
    {
      provider: 'google',
      mocks: {
        'https://oauth2.googleapis.com/token': { access_token: 'g_tok' },
        'https://openidconnect.googleapis.com/v1/userinfo': {
          sub: '1001',
          name: 'Alice G',
          email: 'alice@gmail.com',
          email_verified: true,
          picture: 'https://lh3.googleusercontent.com/a',
        },
      },
      expectedSub: 'google:1001',
      expectedHandle: 'google:alice@gmail.com',
    },
    {
      provider: 'microsoft',
      mocks: {
        'https://login.microsoftonline.com/common/oauth2/v2.0/token': { access_token: 'ms_tok' },
        'https://graph.microsoft.com/v1.0/me': {
          id: 'ms-99',
          displayName: 'Bob M',
          mail: 'bob@outlook.com',
        },
      },
      expectedSub: 'microsoft:ms-99',
      expectedHandle: 'microsoft:bob@outlook.com',
    },
    {
      provider: 'x',
      mocks: {
        'https://api.x.com/2/oauth2/token': (_url, opts) => {
          xTokenAuthHeader = opts.headers.Authorization;
          return { access_token: 'x_tok' };
        },
        'https://api.x.com/2/users/me': {
          data: {
            id: '98765',
            name: 'Ben Lackey',
            username: 'benlackey',
            profile_image_url: 'https://pbs.twimg.com/profile_images/1_normal.jpg',
          },
        },
      },
      expectedSub: 'x:98765',
      expectedHandle: 'x:benlackey',
    },
    {
      provider: 'facebook',
      mocks: {
        'https://graph.facebook.com/v21.0/oauth/access_token': { access_token: 'fb_tok' },
        'https://graph.facebook.com/v21.0/me': {
          id: 'fb-77',
          name: 'Carol F',
          email: 'carol@example.com',
          picture: { data: { url: 'https://graph.facebook.com/77/picture' } },
        },
      },
      expectedSub: 'facebook:fb-77',
      expectedHandle: 'facebook:fb-77',
    },
  ];

  for (const c of cases) {
    const app = await makeTestApp({}, c.mocks);
    const start = await app.fetch(
      new Request(`https://auth.wideopenweb.com/auth/${c.provider}?redirect_uri=https://wideopenweb.com/`)
    );
    assert.equal(start.status, 302);
    const state = new URL(start.headers.get('location')).searchParams.get('state');
    const cookie = start.headers.get('set-cookie').split(';')[0];

    const cb = await app.fetch(
      new Request(
        `https://auth.wideopenweb.com/callback/${c.provider}?code=xyz&state=${encodeURIComponent(state)}`,
        { headers: { Cookie: cookie } }
      )
    );
    assert.equal(cb.status, 302);
    const token = new URLSearchParams(new URL(cb.headers.get('location')).hash.replace(/^#/, '')).get(
      'wowa_token'
    );
    const jwks = await (await app.fetch(new Request('https://auth.wideopenweb.com/.well-known/jwks.json'))).json();
    const { payload } = await verifyJwt(token, jwks.keys[0], {
      expectedIssuer: 'https://auth.wideopenweb.com',
      expectedTyp: 'wowa+jwt',
      expectedAudience: 'https://wideopenweb.com',
    });
    assert.equal(payload.provider, c.provider);
    assert.equal(payload.sub, c.expectedSub);
    assert.equal(payload.handle, c.expectedHandle);
    assert.equal(payload.aud, 'https://wideopenweb.com');
  }

  assert.equal(xTokenAuthHeader, `Basic ${btoa('x_id:x_secret')}`);
});

test('redirects cleanly with #wowa_error when user cancels OAuth', async () => {
  const app = await makeTestApp();
  const start = await app.fetch(
    new Request('https://auth.wideopenweb.com/auth/github?redirect_uri=https://benlackey.com/posts/wow/')
  );
  const state = new URL(start.headers.get('location')).searchParams.get('state');
  const cookie = start.headers.get('set-cookie').split(';')[0];

  const cb = await app.fetch(
    new Request(
      `https://auth.wideopenweb.com/callback/github?error=access_denied&state=${encodeURIComponent(state)}`,
      { headers: { Cookie: cookie } }
    )
  );
  assert.equal(cb.status, 302);
  const target = new URL(cb.headers.get('location'));
  assert.equal(target.origin, 'https://benlackey.com');
  assert.equal(target.hash, '#wowa_error=access_denied');
});

test('rejects callback when CSRF state cookie is missing', async () => {
  const app = await makeTestApp();
  const start = await app.fetch(
    new Request('https://auth.wideopenweb.com/auth/github?redirect_uri=https://benlackey.com/')
  );
  const state = new URL(start.headers.get('location')).searchParams.get('state');
  const cb = await app.fetch(
    new Request(`https://auth.wideopenweb.com/callback/github?code=abc&state=${encodeURIComponent(state)}`)
  );
  assert.equal(cb.status, 400);
  const body = await cb.json();
  assert.match(body.error, /CSRF cookie/);
});

test('allows any HTTPS site with /.well-known/wowa.json or /.well-known/wow-identity.json opt-in', async () => {
  const app = await makeTestApp(
    {},
    {
      'https://alice.example/.well-known/wowa.json': {
        issuer: 'https://auth.wideopenweb.com',
      },
      'https://bob.example/.well-known/wowa.json': () => {
        throw new Error('404');
      },
      'https://bob.example/.well-known/wow-identity.json': {
        version: '0.1',
        domain: 'bob.example',
      },
    }
  );

  const aliceLogin = await app.fetch(
    new Request('https://auth.wideopenweb.com/login?redirect_uri=https://alice.example/post/')
  );
  assert.equal(aliceLogin.status, 200);
  const aliceHtml = await aliceLogin.text();
  assert.match(aliceHtml, /Continue to <strong>alice\.example<\/strong>/);

  const bobAuth = await app.fetch(
    new Request('https://auth.wideopenweb.com/auth/github?redirect_uri=https://bob.example/')
  );
  assert.equal(bobAuth.status, 302);

  // Private/localhost origins are never allowed via .well-known
  const localBlocked = await app.fetch(
    new Request('https://auth.wideopenweb.com/login?redirect_uri=https://127.0.0.1/steal')
  );
  assert.equal(localBlocked.status, 400);
});

test('serves /wowa.js, /verify.mjs, and polished landing page on /', async () => {
  const app = await makeTestApp();

  const homeRes = await app.fetch(new Request('https://auth.wideopenweb.com/'));
  assert.equal(homeRes.status, 200);
  const homeHtml = await homeRes.text();
  assert.match(homeHtml, /Add to Any Site in 2 Lines/);
  assert.match(homeHtml, /wowa-login/);

  const clientRes = await app.fetch(new Request('https://auth.wideopenweb.com/wowa.js'));
  assert.equal(clientRes.status, 200);
  assert.match(clientRes.headers.get('content-type'), /application\/javascript/);
  const clientJs = await clientRes.text();
  assert.match(clientJs, /export function initWowa/);
  assert.match(clientJs, /customElements\.define\('wowa-login'/);

  const verifyRes = await app.fetch(new Request('https://auth.wideopenweb.com/verify.mjs'));
  assert.equal(verifyRes.status, 200);
  assert.match(verifyRes.headers.get('content-type'), /application\/javascript/);
  const verifyJs = await verifyRes.text();
  assert.match(verifyJs, /export async function verifyWowaAttestation/);
});
