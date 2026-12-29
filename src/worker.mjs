// Cloudflare Workers entrypoint for WOWA.
import { createWowaApp } from './app.mjs';

let cachedApp = null;
let cachedEnvKey = null;

export default {
  async fetch(request, env) {
    const key = env.WOWA_PRIVATE_JWK || '__ephemeral__';
    if (!cachedApp || cachedEnvKey !== key) {
      cachedApp = createWowaApp(env);
      cachedEnvKey = key;
    }
    return cachedApp.fetch(request);
  },
};
