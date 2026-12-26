import crypto from 'node:crypto';

/**
 * Shared entitlement-token implementation for the MVP issuer and demo
 * advanced servers. This mirrors ts/session/advanced/entitlement.ts:
 *
 *   v1.<base64url(canonical-json-claims)>.<base64url(ed25519-signature)>
 */

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value) ?? 'null';
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalJson).join(',')}]`;
  }
  const entries = Object.entries(value)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(',')}}`;
}

function publicKeyHex(keyObject) {
  const jwk = keyObject.export({ format: 'jwk' });
  return Buffer.from(jwk.x, 'base64url').toString('hex');
}

export function generateIssuerKeys() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return {
    publicKeyHex: publicKeyHex(publicKey),
    privateKeyPemB64: Buffer.from(privateKey.export({ format: 'pem', type: 'pkcs8' })).toString(
      'base64'
    ),
  };
}

export function issueToken({ privateKeyPemB64, audience, scope, subject, ttlSeconds = 3600 }) {
  const now = Math.floor(Date.now() / 1000);
  const claims = {
    iss: 'advanced-entitlement-issuer-v1',
    aud: audience,
    scope: Array.isArray(scope) ? scope : [scope],
    sub: subject,
    iat: now,
    exp: now + ttlSeconds,
    jti: crypto.randomUUID(),
    quotaClass: 'standard',
    version: 1,
  };
  const payload = Buffer.from(canonicalJson(claims), 'utf8').toString('base64url');
  const signingInput = `v1.${payload}`;
  const privateKey = crypto.createPrivateKey(
    Buffer.from(privateKeyPemB64, 'base64').toString('utf8')
  );
  const signature = crypto.sign(null, Buffer.from(signingInput, 'utf8'), privateKey);
  return `${signingInput}.${signature.toString('base64url')}`;
}

export function verifyToken(
  token,
  { issuerPublicKeyHex, audience, scope, subject, nowSeconds = Math.floor(Date.now() / 1000) }
) {
  const fail = reason => ({ ok: false, reason });
  if (!token || typeof token !== 'string') return fail('ENTITLEMENT_REQUIRED');
  const parts = token.trim().split('.');
  if (parts.length !== 3 || parts[0] !== 'v1') return fail('ENTITLEMENT_MALFORMED');

  let claims;
  try {
    const claimsJson = Buffer.from(parts[1], 'base64url').toString('utf8');
    claims = JSON.parse(claimsJson);
    if (canonicalJson(claims) !== claimsJson) return fail('ENTITLEMENT_MALFORMED');
  } catch {
    return fail('ENTITLEMENT_MALFORMED');
  }

  const publicKey = crypto.createPublicKey({
    key: {
      kty: 'OKP',
      crv: 'Ed25519',
      x: Buffer.from(issuerPublicKeyHex, 'hex').toString('base64url'),
    },
    format: 'jwk',
  });
  const signature = Buffer.from(parts[2], 'base64url');
  const valid = crypto.verify(
    null,
    Buffer.from(`${parts[0]}.${parts[1]}`, 'utf8'),
    publicKey,
    signature
  );
  if (!valid) return fail('ENTITLEMENT_BAD_SIGNATURE');
  if (claims.aud !== audience) return fail('ENTITLEMENT_WRONG_AUDIENCE');
  if (!claims.scope?.includes(scope)) return fail('ENTITLEMENT_SCOPE_MISSING');
  if (claims.exp <= nowSeconds) return fail('ENTITLEMENT_EXPIRED');
  if (subject && claims.sub !== subject) return fail('ENTITLEMENT_SUBJECT_MISMATCH');
  return { ok: true, claims };
}
