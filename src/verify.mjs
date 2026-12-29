// Standalone zero-dependency verifier for any WOW site or relay.
// Verifies a WOWA attestation JWT offline against an issuer's /.well-known/jwks.json.

import { base64UrlDecode, verifyJwt } from './crypto.mjs';

const dec = new TextDecoder();

export async function verifyWowaAttestation(token, { issuer, fetchImpl = fetch } = {}) {
  if (!token || typeof token !== 'string') {
    throw new Error('Missing WOWA token');
  }
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('Malformed WOWA token');

  const header = JSON.parse(dec.decode(base64UrlDecode(parts[0])));
  const unverifiedPayload = JSON.parse(dec.decode(base64UrlDecode(parts[1])));
  const targetIssuer = (issuer || unverifiedPayload.iss || '').replace(/\/+$/, '');
  if (!targetIssuer) throw new Error('Missing issuer');

  const jwksRes = await fetchImpl(`${targetIssuer}/.well-known/jwks.json`);
  if (!jwksRes.ok) {
    throw new Error(`Failed to fetch JWKS from ${targetIssuer} (${jwksRes.status})`);
  }
  const { keys = [] } = await jwksRes.json();
  const jwk = keys.find((k) => !header.kid || k.kid === header.kid) || keys[0];
  if (!jwk) throw new Error('No matching public key in JWKS');

  return verifyJwt(token, jwk, {
    expectedIssuer: targetIssuer,
    expectedTyp: 'wowa+jwt',
  });
}
