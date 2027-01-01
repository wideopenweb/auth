// Zero-dependency WebCrypto (ES256 / P-256) JWT, JWKS, and PKCE utilities.
// Works identically in Node.js (>=20), Cloudflare Workers, Deno, and browsers.

const enc = new TextEncoder();
const dec = new TextDecoder();

export function base64UrlEncode(input) {
  const bytes = input instanceof Uint8Array ? input : enc.encode(String(input));
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function base64UrlDecode(str) {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export function randomToken(byteLen = 24) {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

export async function sha256Base64Url(str) {
  const digest = await crypto.subtle.digest('SHA-256', enc.encode(str));
  return base64UrlEncode(new Uint8Array(digest));
}

export async function generateSigningKeyPair() {
  const pair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const privateJwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  const publicJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  const thumbprint = await jwkThumbprint(publicJwk);
  privateJwk.kid = thumbprint;
  privateJwk.alg = 'ES256';
  privateJwk.use = 'sig';
  publicJwk.kid = thumbprint;
  publicJwk.alg = 'ES256';
  publicJwk.use = 'sig';
  return { privateJwk, publicJwk, kid: thumbprint };
}

export async function jwkThumbprint(jwk) {
  // RFC 7638 canonical JSON for EC P-256 public key
  const canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
  const hash = await sha256Base64Url(canonical);
  return hash.slice(0, 16);
}

export async function loadKeyMaterial(privateJwkJson) {
  let privateJwk;
  if (privateJwkJson) {
    privateJwk = typeof privateJwkJson === 'string' ? JSON.parse(privateJwkJson) : privateJwkJson;
  } else {
    const generated = await generateSigningKeyPair();
    privateJwk = generated.privateJwk;
  }

  const publicJwk = {
    kty: privateJwk.kty,
    crv: privateJwk.crv,
    x: privateJwk.x,
    y: privateJwk.y,
    use: 'sig',
    alg: 'ES256',
    kid: privateJwk.kid || (await jwkThumbprint(privateJwk)),
  };

  const privateKey = await crypto.subtle.importKey(
    'jwk',
    privateJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign']
  );

  const publicKey = await crypto.subtle.importKey(
    'jwk',
    publicJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify']
  );

  return { privateKey, publicKey, publicJwk, kid: publicJwk.kid, ephemeral: !privateJwkJson };
}

export async function signJwt(payload, keyMaterial, { typ = 'wowa+jwt', expiresInSeconds = 3600 } = {}) {
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: 'ES256', typ, kid: keyMaterial.kid };
  const body = {
    iat: now,
    exp: now + expiresInSeconds,
    ...payload,
  };
  const signingInput = `${base64UrlEncode(JSON.stringify(header))}.${base64UrlEncode(JSON.stringify(body))}`;
  const sigBuf = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    keyMaterial.privateKey,
    enc.encode(signingInput)
  );
  return `${signingInput}.${base64UrlEncode(new Uint8Array(sigBuf))}`;
}

export async function verifyJwt(
  token,
  publicKeyOrJwk,
  { expectedIssuer, expectedTyp, expectedAudience } = {}
) {
  if (!token || typeof token !== 'string') {
    throw new Error('Missing JWT');
  }
  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new Error('Malformed JWT');
  }
  const [headerB64, payloadB64, sigB64] = parts;
  const header = JSON.parse(dec.decode(base64UrlDecode(headerB64)));
  const payload = JSON.parse(dec.decode(base64UrlDecode(payloadB64)));

  if (header.alg !== 'ES256') {
    throw new Error(`Unsupported alg: ${header.alg}`);
  }
  if (expectedTyp && header.typ !== expectedTyp) {
    throw new Error(`Unexpected typ: ${header.typ}`);
  }

  const publicKey =
    publicKeyOrJwk instanceof CryptoKey
      ? publicKeyOrJwk
      : await crypto.subtle.importKey(
          'jwk',
          publicKeyOrJwk,
          { name: 'ECDSA', namedCurve: 'P-256' },
          false,
          ['verify']
        );

  const ok = await crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    publicKey,
    base64UrlDecode(sigB64),
    enc.encode(`${headerB64}.${payloadB64}`)
  );
  if (!ok) {
    throw new Error('Invalid JWT signature');
  }

  const now = Math.floor(Date.now() / 1000);
  if (typeof payload.exp === 'number' && payload.exp < now) {
    throw new Error('JWT expired');
  }
  if (expectedIssuer && payload.iss !== expectedIssuer) {
    throw new Error(`Issuer mismatch: expected ${expectedIssuer}, got ${payload.iss}`);
  }
  if (expectedAudience) {
    const aud = payload.aud;
    const matches = Array.isArray(aud) ? aud.includes(expectedAudience) : aud === expectedAudience;
    if (!matches) {
      throw new Error(`Audience mismatch: expected ${expectedAudience}, got ${aud}`);
    }
  }

  return { header, payload };
}
