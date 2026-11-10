# V.ZON E2EE proof of concept

This folder is deliberately isolated from the live V.ZON frontend, login keys, local storage, Worker routes, and D1 database.

It runs one real encrypted message exchange between two temporary test identities using the OpenE2EE Signal Protocol SDK (pinned to 14.3.0) and its hosted Sandbox relay.

## Requirements

- Node.js 22.18 or newer
- npm
- An OpenE2EE account and a Sandbox project (the Sandbox quickstart does not require a payment card)

## Run once

From this folder:

1. Install the pinned SDK: `npm install`
2. Install the OpenE2EE CLI: `npm install --global @open-e2ee/oe`
3. Authenticate and create a Sandbox project: `oe auth login`, then `oe new`
4. Run `npm install` again because `oe new` adds its CLI package to the project manifest.
5. Ensure the generated `.env.local` contains `VITE_OPEN_E2EE_SIGNAL_RELAY_URL` (or `OPEN_E2EE_SIGNAL_RELAY_URL`).
6. Run: `npm run test:e2ee`

The script creates two in-memory test identities, sends one encrypted message, waits for recipient-side decryption, checks the plaintext, and shuts down both clients.

## Important limits

- This is a protocol connectivity test, not production V.ZON integration.
- The in-memory test identities are lost when the process exits. The Sandbox may count each newly created identity toward its five-account limit. Do not repeatedly run this test.
- Sandbox limits include 5 test accounts, 10,000 delivery units, 2,500 attachment uploads, 100 MB monthly storage, and short ciphertext retention. It is not a production or unlimited-free relay.
- The SDK is not wire-compatible with Signal Messenger/libsignal.
- The SDK maintainers state that no independent security audit has been completed. Passing this test does not establish that V.ZON is secure.
- Do not put real conversations, existing V.ZON accounts, or production keys in this test.
- Do not connect the existing plaintext chat composer to this SDK until device persistence, identity verification, account binding, relay policy, recovery, and threat-model review are implemented.

See `../docs/E2EE-INTEGRATION-PLAN.md` for the production integration constraints.
