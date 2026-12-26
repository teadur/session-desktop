import { expect } from 'chai';

import { canonicalJson, parseEntitlementToken } from '../../../../session/advanced/entitlement';
import { decideAdvancedAccess } from '../../../../session/advanced/policy';
import { buildAdvancedRegistry, findServer } from '../../../../session/advanced/registry';
import { parseRegistryManifest } from '../../../../session/advanced/registryManifest';
import type { EntitlementClaims } from '../../../../session/advanced/types';

function makeToken(overrides: Partial<EntitlementClaims> = {}): string {
  const claims: EntitlementClaims = {
    iss: 'advanced-entitlement-issuer-v1',
    aud: 'advanced-sogs-1',
    scope: ['community:advanced'],
    sub: '15abc',
    iat: 1_700_000_000,
    exp: 1_700_086_400,
    jti: 'test-token-1',
    version: 1,
    ...overrides,
  };
  const payload = Buffer.from(canonicalJson(claims), 'utf8').toString('base64url');
  const signature = Buffer.alloc(64, 7).toString('base64url');
  return `v1.${payload}.${signature}`;
}

describe('advanced subscription MVP', () => {
  const registry = buildAdvancedRegistry({
    ADVANCED_SOGS_URL: 'https://advanced.example.invalid',
    ADVANCED_SOGS_PUBLIC_KEY: '11'.repeat(32),
    ADVANCED_FILE_SERVER_URL: 'https://files.example.invalid',
    ADVANCED_FILE_SERVER_ED_PK: '22'.repeat(32),
  });
  const advancedSogs = findServer(registry, {
    kind: 'sogs',
    serverUrl: 'https://advanced.example.invalid',
    serverPublicKey: '11'.repeat(32),
  });
  const officialSogs = findServer(registry, {
    kind: 'sogs',
    serverUrl: 'https://open.getsession.org',
  });

  it('pins official servers and adds configured advanced servers', () => {
    expect(officialSogs?.tier).to.eq('official');
    expect(advancedSogs?.tier).to.eq('advanced');
    expect(
      findServer(registry, {
        kind: 'sogs',
        serverUrl: 'https://advanced.example.invalid',
        serverPublicKey: '33'.repeat(32),
      })
    ).to.eq(null);
  });

  it('allows official communities without entitlement', () => {
    expect(
      decideAdvancedAccess({
        server: officialSogs,
        action: 'community:join',
        nowSeconds: 1_700_000_100,
      })
    ).to.deep.eq({ allowed: true, reason: 'free' });
  });

  it('requires entitlement for advanced communities', () => {
    expect(
      decideAdvancedAccess({
        server: advancedSogs,
        action: 'community:join',
        nowSeconds: 1_700_000_100,
      })
    ).to.deep.eq({ allowed: false, reason: 'ENTITLEMENT_REQUIRED' });
  });

  it('allows a valid-scoped, unexpired token for the right audience', () => {
    const token = makeToken();
    expect(parseEntitlementToken(token)?.claims.aud).to.eq('advanced-sogs-1');
    expect(
      decideAdvancedAccess({
        server: advancedSogs,
        action: 'community:post',
        token,
        nowSeconds: 1_700_000_100,
        subject: '15abc',
      })
    ).to.deep.eq({ allowed: true, reason: 'entitled' });
  });

  it('rejects expired, wrong-audience, and wrong-subject tokens', () => {
    expect(
      decideAdvancedAccess({
        server: advancedSogs,
        action: 'community:join',
        token: makeToken(),
        nowSeconds: 1_700_086_400,
      }).reason
    ).to.eq('ENTITLEMENT_EXPIRED');
    expect(
      decideAdvancedAccess({
        server: advancedSogs,
        action: 'community:join',
        token: makeToken({ aud: 'advanced-files-1' }),
        nowSeconds: 1_700_000_100,
      }).reason
    ).to.eq('ENTITLEMENT_WRONG_AUDIENCE');
    expect(
      decideAdvancedAccess({
        server: advancedSogs,
        action: 'community:join',
        token: makeToken(),
        nowSeconds: 1_700_000_100,
        subject: '15different',
      }).reason
    ).to.eq('ENTITLEMENT_SUBJECT_MISMATCH');
  });

  it('does not gate file downloads', () => {
    const advancedFiles = findServer(registry, {
      kind: 'file-server',
      serverUrl: 'https://files.example.invalid',
    });
    expect(
      decideAdvancedAccess({
        server: advancedFiles,
        action: 'files:download',
        nowSeconds: 1_700_000_100,
      })
    ).to.deep.eq({ allowed: true, reason: 'free' });
    expect(
      decideAdvancedAccess({
        server: advancedFiles,
        action: 'files:upload',
        nowSeconds: 1_700_000_100,
      })
    ).to.deep.eq({ allowed: false, reason: 'ENTITLEMENT_REQUIRED' });
  });

  it('parses a valid registry manifest and rejects official/expired entries', () => {
    const now = 1_700_000_100;
    const manifest = {
      version: 1,
      issuedAt: now - 60,
      expiresAt: now + 86400,
      servers: [
        {
          id: 'advanced-sogs-1',
          kind: 'sogs',
          tier: 'advanced',
          operator: 'Test',
          baseUrl: 'https://sogs.example.invalid',
          serverPublicKey: '33'.repeat(32),
          capabilities: ['entitlement-v1'],
          requiredScopes: ['community:advanced'],
        },
      ],
    };
    expect(parseRegistryManifest(manifest, now)?.servers).to.have.length(1);
    expect(parseRegistryManifest({ ...manifest, expiresAt: now - 1 }, now)).to.eq(null);
    const official = {
      ...manifest,
      servers: [{ ...manifest.servers[0], baseUrl: 'https://open.getsession.org' }],
    };
    expect(parseRegistryManifest(official, now)).to.eq(null);
  });

  it('manifest servers win over env servers with the same id', () => {
    const merged = buildAdvancedRegistry(
      {
        ADVANCED_SOGS_URL: 'https://env.example.invalid',
        ADVANCED_SOGS_PUBLIC_KEY: '11'.repeat(32),
      },
      [
        {
          id: 'advanced-sogs-1',
          kind: 'sogs',
          tier: 'advanced',
          operator: 'Manifest',
          baseUrl: 'https://manifest.example.invalid',
          serverPublicKey: '33'.repeat(32),
          capabilities: [],
          requiredScopes: ['community:advanced'],
        },
      ]
    );
    const sogs = merged.servers.filter(s => s.id === 'advanced-sogs-1');
    expect(sogs).to.have.length(1);
    expect(sogs[0].baseUrl).to.eq('https://manifest.example.invalid');
  });
});
