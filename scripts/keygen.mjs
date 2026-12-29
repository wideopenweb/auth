import { generateSigningKeyPair } from '../src/crypto.mjs';

const { privateJwk, kid } = await generateSigningKeyPair();
console.log('# Generated ES256 signing keypair for WOWA (kid: ' + kid + ')');
console.log('WOWA_PRIVATE_JWK=' + JSON.stringify(privateJwk));
