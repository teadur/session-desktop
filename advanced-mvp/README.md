# Advanced subscription MVP

This branch contains a first vertical slice of the subscription-gated
advanced communities/file-servers design:

- `ts/session/advanced/` — registry, entitlement-token parsing/validation,
  policy decisions, and a token provider.
- Community join gating for a recognised advanced SOGS.
- `X-Advanced-Entitlement` header attached only to recognised advanced SOGS
  requests, bound to the blinded identity presented to that server.
- Advanced file-server target selected for attachment uploads when configured
  and entitled; otherwise uploads fall back to the official file server.
- `advanced-mvp/issuer.mjs` — demo entitlement issuer.
- `advanced-mvp/demo-server.mjs` — demo server-side verification for SOGS
  checks and file uploads. Downloads are free.

This is **not** a production subscription system. There is no payment
provider, account portal, signed directory manifest, PySOGS integration, or
production file server yet. The demo server stores files in memory only.

## Run the demo issuer/server

```bash
cd session-desktop

# 1. Generate issuer keys and export them in your shell
eval "$(node advanced-mvp/issuer.mjs genkey)"
export ADVANCED_ISSUER_ED_PK ADVANCED_ISSUER_PRIVATE_KEY_PEM_B64

# 2. Issue tokens
node advanced-mvp/issuer.mjs issue \
  --aud advanced-sogs-1 \
  --scope community:advanced \
  --sub 15abc \
  --ttl 86400

node advanced-mvp/issuer.mjs issue \
  --aud advanced-files-1 \
  --scope files:advanced-upload \
  --sub quota-1 \
  --ttl 3600

# 3. Run the demo advanced server
PORT=8787 node advanced-mvp/demo-server.mjs
```

## Run tests

```bash
node --test advanced-mvp/entitlement.test.mjs
node advanced-mvp/e2e.mjs
```

Desktop unit tests for the policy layer are in
`ts/test/session/unit/advanced/advanced_policy_test.ts` and run with the
normal desktop test suite once dependencies are installed.

## Configure the desktop client for an advanced deployment

Set these environment variables before starting the fork:

```bash
ADVANCED_ISSUER_ED_PK=<issuer Ed25519 public key hex>
ADVANCED_ENTITLEMENT_TOKEN=<token issued for the relevant audience>

ADVANCED_SOGS_URL=https://advanced.example.invalid
ADVANCED_SOGS_PUBLIC_KEY=<SOGS Ed25519 public key hex>
ADVANCED_SOGS_ID=advanced-sogs-1

ADVANCED_FILE_SERVER_URL=https://files.example.invalid
ADVANCED_FILE_SERVER_ED_PK=<file server Ed25519 public key hex>
ADVANCED_FILE_SERVER_ID=advanced-files-1
```

Notes:

- A token is audience-bound. A community token and a file-upload token are
  different tokens. The environment-variable path holds one token for demo
  purposes; production should redeem/refresh per-audience tokens from the
  issuer and store them through `storeEntitlementToken()`.
- For SOGS, the token subject must be the blinded public key presented to
  that server (`15...`). The server must verify that binding.
- Official communities and the official file server remain free and do not
  receive entitlement tokens.
- Attachment downloads remain free so recipients on official/free clients can
  open files uploaded by subscribers.
- Files remain capped at the existing 10 MB onion/file-server limit in this
  MVP. Larger files need a chunked-transfer protocol.

## Next steps

1. Signed advanced-server directory manifest with expiry and key rotation.
2. Subscription portal + issuer refresh/revocation instead of env tokens.
3. PySOGS entitlement verification for protected rooms/actions.
4. Production advanced file server with quota accounting and retention.
5. Directory/subscription UI, expiry state, and localisation.
6. Compatibility tests against official desktop/mobile clients.
