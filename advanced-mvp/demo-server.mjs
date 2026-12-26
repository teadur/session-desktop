#!/usr/bin/env node
import crypto from 'node:crypto';
import http from 'node:http';
import { verifyToken } from './entitlement.mjs';

/**
 * Minimal advanced-server demo. It is NOT a SOGS or production file server;
 * it demonstrates the server-side entitlement checks the real servers must
 * perform:
 *
 *   POST /sogs/check  requires community:advanced token bound to X-SOGS-Pubkey
 *   POST /file        requires files:advanced-upload token, stores blob in RAM
 *   GET  /file/:id    free download (recipients need no subscription)
 */
const port = Number(process.env.PORT || 8787);
const issuerPublicKeyHex = process.env.ADVANCED_ISSUER_ED_PK;
const sogsAudience = process.env.ADVANCED_SOGS_ID || 'advanced-sogs-1';
const fileAudience = process.env.ADVANCED_FILE_SERVER_ID || 'advanced-files-1';
const maxUploadBytes = 10_000_000;

if (!issuerPublicKeyHex) {
  console.error('Set ADVANCED_ISSUER_ED_PK (see: issuer.mjs genkey)');
  process.exit(1);
}

const files = new Map();

function sendJson(res, status, body) {
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(JSON.stringify(body));
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);

  if (req.method === 'GET' && url.pathname === '/health') {
    return sendJson(res, 200, { ok: true });
  }

  if (req.method === 'POST' && url.pathname === '/sogs/check') {
    const result = verifyToken(req.headers['x-advanced-entitlement'], {
      issuerPublicKeyHex,
      audience: sogsAudience,
      scope: 'community:advanced',
      subject: req.headers['x-sogs-pubkey'],
    });
    return sendJson(res, result.ok ? 200 : 403, result.ok ? { ok: true } : result);
  }

  if (req.method === 'POST' && url.pathname === '/file') {
    const result = verifyToken(req.headers['x-advanced-entitlement'], {
      issuerPublicKeyHex,
      audience: fileAudience,
      scope: 'files:advanced-upload',
    });
    if (!result.ok) {
      return sendJson(res, 403, result);
    }
    const chunks = [];
    let size = 0;
    req.on('data', chunk => {
      size += chunk.length;
      if (size > maxUploadBytes) {
        sendJson(res, 413, { ok: false, reason: 'FILE_TOO_LARGE' });
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const id = crypto.randomUUID();
      files.set(id, Buffer.concat(chunks));
      sendJson(res, 200, {
        id,
        expires: Math.floor(Date.now() / 1000) + 365 * 24 * 3600,
      });
    });
    return;
  }

  const fileMatch = url.pathname.match(/^\/file\/(.+)$/);
  if (req.method === 'GET' && fileMatch) {
    const data = files.get(fileMatch[1]);
    if (!data) return sendJson(res, 404, { ok: false, reason: 'NOT_FOUND' });
    res.writeHead(200, { 'content-type': 'application/octet-stream' });
    return res.end(data);
  }

  return sendJson(res, 404, { ok: false, reason: 'NOT_FOUND' });
});

server.listen(port, () => {
  console.log(`advanced demo server listening on http://127.0.0.1:${port}`);
});
