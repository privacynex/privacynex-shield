# Optional ALTCHA verification

ALTCHA adds a checkbox for selected visits. The server verifies a proof of work. This does not establish a visitor’s identity.

## Test the server locally

From the extracted repository, with Node.js 22.23 or 24 and npm, run the following commands.

```sh
npm ci
npm run demo:altcha
```

Look for **3/3**. The server accepted a proof and the cookie opened the test page. The **403** in step two is expected because the same instance rejected a concurrent reuse of the proof. Test keys exist only in memory.

## Install on a new site

Install [the Shield archive](../README.md#install) first, then add the two optional packages in the website folder.

```sh
npm install altcha-lib@^2.8.0 altcha@^3.5.0
```

### Node.js / Fetch

Run `npx privacynex-shield assets --altcha --public public` instead of the default asset command. Use the same trusted IP configuration as in the Fetch example, with two distinct server secrets.

```js
import { createShieldHandler } from 'privacynex-shield/fetch';
import * as altcha from 'privacynex-shield/altcha';

const handle = createShieldHandler(app, {
  SHIELD_SECRET: process.env.SHIELD_SECRET,
  ALTCHA_HMAC_KEY: process.env.ALTCHA_HMAC_KEY,
  SHIELD_CLIENT_IP_HEADER: 'X-Real-IP',
}, altcha);
```

### Cloudflare Pages Functions

Run the initializer once in your website folder. For an existing installation, follow the migration instructions below.

```sh
npx privacynex-shield init --altcha --functions functions --public public
```

The initializer refuses overwrites. For an existing installation, merge the
three files under `server/altcha/` into your Functions routing and copy the
`altcha/i18n` browser bundle to `/pnx-shield/altcha.js`. Keep the widget MIT
license with the copied bundle. No CDN request is needed.

Configure `SHIELD_SECRET` and `ALTCHA_HMAC_KEY`. Admin paths and explicit hard signals keep their stronger PoW challenge.
Generate separate random keys per environment (for example `openssl rand -hex 32`)
and store them server-side as platform secrets. Never put their values in HTML,
Git or screenshots. A selected CAPTCHA challenge returns 503 when its ALTCHA key is absent; other requests and SHIELD_ENABLED=false retain their normal behavior.
The browser only receives a signed, expiring request-bound grant.

The adapter exports `altchaPage`, `handleAltchaChallenge`, and `verifyAltchaProof`.
Pass `altchaPage` as the fourth argument of `shieldFetch`; pass
`verifyAltchaProof` as the third argument of `handleShieldVerify`. Mount
`handleAltchaChallenge` at `/api/shield-altcha`. Custom same-origin widget and
challenge paths can be supplied in the fourth `shieldFetch` argument.
Serve the widget as JavaScript, never an HTML fallback. The challenge page CSP
allows same-origin scripts and `worker-src 'self' blob:` for ALTCHA's worker;
it does not allow inline scripts.

## Verification and limits

The CAPTCHA grant uses a separate HMAC domain from normal PoW tokens. The proof
must match that grant, action, host/network binding and policy version. The grant
expires after five minutes; each ALTCHA challenge expires after two minutes.
Verification and challenge requests are throttled in separate instance-local
buckets, and verification reads a bounded 8 KiB JSON body. Invalid proof returns
403; missing configuration or dependency errors fail closed.

No Durable Object, KV or D1 is required. Existing replay and rate-limit maps are
**local to each running instance**. They do not guarantee global single-use or a
global rate limit across isolates/restarts. A fully stateless mathematical token
cannot provide global proof consumption. Deployment-specific WAF limits remain
useful; no WAF change is performed by this package.

## Live widget

The actual optional adapter, with neutral branding and the French translation:

![Actual ALTCHA widget](../assets/screenshots/altcha-widget-live.png)

## Preview

Open [the demo](../example/altcha-preview.html) to try automatic checks and ALTCHA in English or French.
For your own site, use your name and logo. See the [brand guidelines](../TRADEMARKS.md).

![Verification required](../assets/screenshots/altcha-required.png)
![Verification complete — visual preview](../assets/screenshots/altcha-success.png)
![Verification error — visual preview](../assets/screenshots/altcha-error.png)
![Mobile — visual preview](../assets/screenshots/altcha-mobile.png)

Upstream: [widget installation](https://altcha.org/docs/integration/widget/),
[ALTCHA source and MIT license](https://github.com/altcha-org/altcha).
