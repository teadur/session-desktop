#!/usr/bin/env node
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { generateIssuerKeys, issueToken } from './entitlement.mjs';

const keys = generateIssuerKeys();
const port = 18787;
const server = spawn(process.execPath, ['advanced-mvp/demo-server.mjs'], {
  env: { ...process.env, PORT: String(port), ADVANCED_ISSUER_ED_PK: keys.publicKeyHex },
  stdio: ['ignore', 'pipe', 'inherit'],
});

try {
  await new Promise((resolve, reject) => {
    server.stdout.on('data', data => {
      if (String(data).includes('listening')) resolve();
    });
    server.on('exit', code => reject(new Error(`demo server exited early: ${code}`)));
    setTimeout(() => reject(new Error('demo server did not start')), 5000);
  });

  const sogsToken = issueToken({
    privateKeyPemB64: keys.privateKeyPemB64,
    audience: 'advanced-sogs-1',
    scope: 'community:advanced',
    subject: '15abc',
  });
  const fileToken = issueToken({
    privateKeyPemB64: keys.privateKeyPemB64,
    audience: 'advanced-files-1',
    scope: 'files:advanced-upload',
    subject: 'quota-1',
  });
  const base = `http://127.0.0.1:${port}`;

  let res = await fetch(`${base}/sogs/check`, {
    method: 'POST',
    headers: { 'x-advanced-entitlement': sogsToken, 'x-sogs-pubkey': '15abc' },
  });
  assert.equal(res.status, 200);

  res = await fetch(`${base}/sogs/check`, {
    method: 'POST',
    headers: { 'x-advanced-entitlement': sogsToken, 'x-sogs-pubkey': '15other' },
  });
  assert.equal(res.status, 403);
  assert.equal((await res.json()).reason, 'ENTITLEMENT_SUBJECT_MISMATCH');

  res = await fetch(`${base}/file`, { method: 'POST', body: 'hello' });
  assert.equal(res.status, 403);

  res = await fetch(`${base}/file`, {
    method: 'POST',
    headers: { 'x-advanced-entitlement': fileToken },
    body: 'hello advanced',
  });
  assert.equal(res.status, 200);
  const { id } = await res.json();

  res = await fetch(`${base}/file/${id}`);
  assert.equal(res.status, 200);
  assert.equal(await res.text(), 'hello advanced');

  console.log('advanced MVP e2e: ok');
} finally {
  server.kill();
}
