import test from 'node:test';
import assert from 'node:assert/strict';
import { createWowaApp } from '../src/app.mjs';
import { generateSigningKeyPair, verifyJwt } from '../src/crypto.mjs';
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

test('blocks disallowed redirect_uri origins', async () => {
  const app = await makeTestApp();
  const res = await app.fetch(
    new Request('https://auth.wideopenweb.com/auth/github?redirect_uri=https://evil.example/steal')
  );
  assert.equal(res.status, 400);
  const body = await res.json();
  assert.match(body.error, /WOWA_ALLOWED_ORIGINS/);
});

test('full GitHub OAuth flow issues verifiable WOWA attestation', async () => {
  const app = await makeTestApp(
    {},
    {
      'https://github.com/login/oauth/access_token': { access_token: 'gho_test_token' },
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
  const setCookie = startRes.headers.get('set-cookie');
  const cookiePair = setCookie.split(';')[0];

  // 2. Callback with matching CSRF cookie
  const cbRes = await app.fetch(
    new Request(
      `https://auth.wideopenweb.com/callback/github?code=abc123&state=${encodeURIComponent(state)}`,
      { headers: { Cookie: cookiePair } }
    )
  );
  assert.equal(cbRes.status, 302);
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
  assert.equal(verified.payload.sub, 'github:benofben');
  assert.equal(verified.payload.provider, 'github');
  assert.equal(verified.payload.email, 'ben@example.com');

  // 4. Verify offline via verifyWowaAttestation using JWKS
  const offline = await verifyWowaAttestation(token, {
    issuer: 'https://auth.wideopenweb.com',
    fetchImpl: (u) => app.fetch(new Request(u)),
  });
  assert.equal(offline.payload.handle, 'github:benofben');

  // 5. Reject tampered token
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

test('Google, Microsoft, and Facebook callbacks normalize to the same attestation schema', async () => {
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
      expectedHandle: 'microsoft:bob@outlook.com',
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
    });
    assert.equal(payload.provider, c.provider);
    assert.equal(payload.handle, c.expectedHandle);
  }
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
