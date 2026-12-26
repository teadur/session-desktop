#!/usr/bin/env node
import { generateIssuerKeys, issueToken } from './entitlement.mjs';

function arg(name, fallback) {
  const index = process.argv.indexOf(`--${name}`);
  return index >= 0 ? process.argv[index + 1] : fallback;
}

const command = process.argv[2];

if (command === 'genkey') {
  const keys = generateIssuerKeys();
  console.log(`ADVANCED_ISSUER_ED_PK=${keys.publicKeyHex}`);
  console.log(`ADVANCED_ISSUER_PRIVATE_KEY_PEM_B64=${keys.privateKeyPemB64}`);
} else if (command === 'issue') {
  const privateKeyPemB64 = process.env.ADVANCED_ISSUER_PRIVATE_KEY_PEM_B64;
  if (!privateKeyPemB64) {
    console.error('Set ADVANCED_ISSUER_PRIVATE_KEY_PEM_B64 (see: issuer.mjs genkey)');
    process.exit(1);
  }
  const audience = arg('aud');
  const scope = arg('scope');
  const subject = arg('sub');
  if (!audience || !scope || !subject) {
    console.error(
      'Usage: issuer.mjs issue --aud advanced-sogs-1 --scope community:advanced --sub <blinded-pubkey> [--ttl 86400]'
    );
    process.exit(1);
  }
  console.log(
    issueToken({
      privateKeyPemB64,
      audience,
      scope,
      subject,
      ttlSeconds: Number(arg('ttl', '3600')),
    })
  );
} else {
  console.error('Usage: issuer.mjs genkey | issue --aud <id> --scope <scope> --sub <subject>');
  process.exit(1);
}
