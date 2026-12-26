import { canonicalJson } from './entitlement';
import type { AdvancedScope, AdvancedServerDescriptor } from './types';

/**
 * Signed advanced-server registry manifest served by the issuer at
 * GET /v1/registry. The issuer signs `registry-v1.<canonical-json>` with the
 * same Ed25519 key that signs entitlement tokens. Official Session servers
 * are pinned in registry.ts and can never come from this manifest: entries
 * claiming the official tier, or reusing an official id/host/key, are dropped.
 */
export type AdvancedRegistryManifest = {
  version: 1;
  issuedAt: number;
  expiresAt: number;
  servers: Array<AdvancedServerDescriptor>;
};

const OFFICIAL_IDS = new Set(['official-sogs', 'official-file-server']);
const OFFICIAL_HOSTS = new Set(['open.getsession.org', 'filev2.getsession.org']);
const VALID_SCOPES: Array<AdvancedScope> = ['community:advanced', 'files:advanced-upload'];

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function parseServer(value: unknown): AdvancedServerDescriptor | null {
  if (!isRecord(value)) {
    return null;
  }
  const { id, kind, operator, baseUrl, serverPublicKey } = value;
  if (
    typeof id !== 'string' ||
    !id ||
    OFFICIAL_IDS.has(id) ||
    (kind !== 'sogs' && kind !== 'file-server') ||
    typeof operator !== 'string' ||
    typeof baseUrl !== 'string' ||
    !/^https?:\/\/[^/\s]+$/.test(baseUrl) ||
    typeof serverPublicKey !== 'string' ||
    !/^[0-9a-f]{64}$/.test(serverPublicKey)
  ) {
    return null;
  }
  try {
    if (OFFICIAL_HOSTS.has(new URL(baseUrl).host)) {
      return null;
    }
  } catch {
    return null;
  }
  const capabilities = Array.isArray(value.capabilities)
    ? value.capabilities.filter((c): c is string => typeof c === 'string')
    : [];
  const requiredScopes = Array.isArray(value.requiredScopes)
    ? value.requiredScopes.filter((s): s is AdvancedScope =>
        VALID_SCOPES.includes(s as AdvancedScope)
      )
    : [];
  return {
    id,
    kind,
    tier: 'advanced',
    operator,
    baseUrl: baseUrl.replace(/\/$/, ''),
    serverPublicKey,
    capabilities,
    requiredScopes,
    limits: isRecord(value.limits)
      ? {
          maxUploadBytes:
            typeof value.limits.maxUploadBytes === 'number'
              ? value.limits.maxUploadBytes
              : undefined,
          retentionDays:
            typeof value.limits.retentionDays === 'number'
              ? value.limits.retentionDays
              : undefined,
          monthlyQuotaBytes:
            typeof value.limits.monthlyQuotaBytes === 'number'
              ? value.limits.monthlyQuotaBytes
              : undefined,
        }
      : undefined,
  };
}

export function parseRegistryManifest(
  value: unknown,
  nowSeconds: number = Math.floor(Date.now() / 1000)
): AdvancedRegistryManifest | null {
  if (!isRecord(value) || value.version !== 1) {
    return null;
  }
  const { issuedAt, expiresAt, servers } = value;
  if (
    typeof issuedAt !== 'number' ||
    typeof expiresAt !== 'number' ||
    expiresAt <= nowSeconds ||
    issuedAt > nowSeconds + 300 ||
    !Array.isArray(servers)
  ) {
    return null;
  }
  const parsed = servers
    .map(parseServer)
    .filter((s): s is AdvancedServerDescriptor => s !== null);
  // Reject the whole manifest if any entry was malformed/hostile rather
  // than silently trusting the rest.
  if (parsed.length !== servers.length) {
    return null;
  }
  return { version: 1, issuedAt, expiresAt, servers: parsed };
}

export function registryManifestSigningInput(manifest: unknown): string {
  return `registry-v1.${canonicalJson(manifest)}`;
}

export function base64UrlToBytes(value: string): Uint8Array | null {
  try {
    const base64 = value.replace(/-/g, '+').replace(/_/g, '/');
    const padded = base64.padEnd(Math.ceil(base64.length / 4) * 4, '=');
    const binary = atob(padded);
    return Uint8Array.from(binary, c => c.charCodeAt(0));
  } catch {
    return null;
  }
}
