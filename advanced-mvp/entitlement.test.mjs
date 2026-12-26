import assert from 'node:assert/strict';
import test from 'node:test';
import { generateIssuerKeys, issueToken, verifyToken } from './entitlement.mjs';

test('issued token verifies for the right audience, scope, and subject', () => {
  const keys = generateIssuerKeys();
  const token = issueToken({
    privateKeyPemB64: keys.privateKeyPemB64,
    audience: 'advanced-sogs-1',
    scope: 'community:advanced',
    subject: '15abc',
    ttlSeconds: 3600,
  });
  const result = verifyToken(token, {
    issuerPublicKeyHex: keys.publicKeyHex,
    audience: 'advanced-sogs-1',
    scope: 'community:advanced',
    subject: '15abc',
  });
  assert.equal(result.ok, true);
});

test('token is rejected for wrong subject, audience, scope, and issuer', () => {
  const keys = generateIssuerKeys();
  const other = generateIssuerKeys();
  const token = issueToken({
    privateKeyPemB64: keys.privateKeyPemB64,
    audience: 'advanced-sogs-1',
    scope: 'community:advanced',
    subject: '15abc',
  });
  const base = {
    issuerPublicKeyHex: keys.publicKeyHex,
    audience: 'advanced-sogs-1',
    scope: 'community:advanced',
    subject: '15abc',
  };
  assert.equal(
    verifyToken(token, { ...base, subject: '15other' }).reason,
    'ENTITLEMENT_SUBJECT_MISMATCH'
  );
  assert.equal(
    verifyToken(token, { ...base, audience: 'advanced-files-1' }).reason,
    'ENTITLEMENT_WRONG_AUDIENCE'
  );
  assert.equal(
    verifyToken(token, { ...base, scope: 'files:advanced-upload' }).reason,
    'ENTITLEMENT_SCOPE_MISSING'
  );
  assert.equal(
    verifyToken(token, { ...base, issuerPublicKeyHex: other.publicKeyHex }).reason,
    'ENTITLEMENT_BAD_SIGNATURE'
  );
});

test('expired token is rejected', () => {
  const keys = generateIssuerKeys();
  const token = issueToken({
    privateKeyPemB64: keys.privateKeyPemB64,
    audience: 'advanced-files-1',
    scope: 'files:advanced-upload',
    subject: 'quota-bucket-1',
    ttlSeconds: -10,
  });
  const result = verifyToken(token, {
    issuerPublicKeyHex: keys.publicKeyHex,
    audience: 'advanced-files-1',
    scope: 'files:advanced-upload',
  });
  assert.equal(result.reason, 'ENTITLEMENT_EXPIRED');
});
