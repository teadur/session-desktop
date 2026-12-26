import type { AdvancedRegistry, AdvancedServerDescriptor } from './types';

/**
 * MVP server registry.
 *
 * Official entries are pinned in code. Advanced entries are supplied by the
 * operator through environment variables for local/MVP deployments:
 *
 *   ADVANCED_SOGS_URL, ADVANCED_SOGS_PUBLIC_KEY
 *   ADVANCED_FILE_SERVER_URL, ADVANCED_FILE_SERVER_ED_PK
 *   ADVANCED_ISSUER_ED_PK (used by the entitlement provider)
 *
 * A production build should replace/augment the advanced entries with a
 * signed, expiring directory manifest. Official entries must never be
 * replaceable by that manifest.
 */
export const OFFICIAL_SOGS: AdvancedServerDescriptor = {
  id: 'official-sogs',
  kind: 'sogs',
  tier: 'official',
  operator: 'Session',
  baseUrl: 'https://open.getsession.org',
  serverPublicKey: 'a03c383cf63c3c4efe67acc52112a6dd734b3a946b9545f488aaa93da7991238',
  capabilities: ['blind', 'reactions'],
  requiredScopes: [],
};

export const OFFICIAL_FILE_SERVER: AdvancedServerDescriptor = {
  id: 'official-file-server',
  kind: 'file-server',
  tier: 'official',
  operator: 'Session',
  baseUrl: 'http://filev2.getsession.org',
  serverPublicKey: 'b8eef9821445ae16e2e97ef8aa6fe782fd11ad5253cd6723b281341dba22e371',
  capabilities: [],
  requiredScopes: [],
  limits: { maxUploadBytes: 10_000_000 },
};

function cleanUrl(value: string | undefined): string | null {
  const trimmed = value?.trim().replace(/\/$/, '');
  if (!trimmed || !/^https?:\/\/[^/\s]+$/.test(trimmed)) {
    return null;
  }
  return trimmed;
}

function cleanHex64(value: string | undefined): string | null {
  const trimmed = value?.trim().toLowerCase();
  return trimmed && /^[0-9a-f]{64}$/.test(trimmed) ? trimmed : null;
}

export function buildAdvancedRegistry(
  env: Record<string, string | undefined> = process.env,
  manifestServers: Array<AdvancedServerDescriptor> = []
): AdvancedRegistry {
  const servers: Array<AdvancedServerDescriptor> = [OFFICIAL_SOGS, OFFICIAL_FILE_SERVER];

  // Signed-manifest entries (signature verified before caching, see
  // provider.refreshAdvancedRegistry). Manifest entries win over env
  // entries with the same id; official entries are pinned above and the
  // manifest parser rejects anything claiming to be official.
  const manifestIds = new Set(manifestServers.map(s => s.id));
  servers.push(...manifestServers);

  const sogsUrl = cleanUrl(env.ADVANCED_SOGS_URL);
  const sogsPublicKey = cleanHex64(env.ADVANCED_SOGS_PUBLIC_KEY);
  if (sogsUrl && sogsPublicKey && !manifestIds.has(env.ADVANCED_SOGS_ID?.trim() || 'advanced-sogs-1')) {
    servers.push({
      id: env.ADVANCED_SOGS_ID?.trim() || 'advanced-sogs-1',
      kind: 'sogs',
      tier: 'advanced',
      operator: env.ADVANCED_OPERATOR_NAME?.trim() || 'Advanced operator',
      baseUrl: sogsUrl,
      serverPublicKey: sogsPublicKey,
      capabilities: ['blind', 'reactions', 'entitlement-v1'],
      requiredScopes: ['community:advanced'],
    });
  }

  const fileServerUrl = cleanUrl(env.ADVANCED_FILE_SERVER_URL);
  const fileServerPublicKey = cleanHex64(env.ADVANCED_FILE_SERVER_ED_PK);
  if (fileServerUrl && fileServerPublicKey && !manifestIds.has(env.ADVANCED_FILE_SERVER_ID?.trim() || 'advanced-files-1')) {
    servers.push({
      id: env.ADVANCED_FILE_SERVER_ID?.trim() || 'advanced-files-1',
      kind: 'file-server',
      tier: 'advanced',
      operator: env.ADVANCED_OPERATOR_NAME?.trim() || 'Advanced operator',
      baseUrl: fileServerUrl,
      serverPublicKey: fileServerPublicKey,
      capabilities: ['entitlement-v1'],
      requiredScopes: ['files:advanced-upload'],
      limits: { maxUploadBytes: 10_000_000, retentionDays: 365 },
    });
  }

  return { version: 1, servers };
}

let cachedRegistry: AdvancedRegistry | null = null;
let manifestServers: Array<AdvancedServerDescriptor> = [];

export function setManifestServers(servers: Array<AdvancedServerDescriptor>): void {
  manifestServers = servers;
  cachedRegistry = null;
}

export function getAdvancedRegistry(): AdvancedRegistry {
  if (!cachedRegistry) {
    cachedRegistry = buildAdvancedRegistry(process.env, manifestServers);
  }
  return cachedRegistry;
}

export function normalizeServerHost(serverUrl: string): string {
  const trimmed = serverUrl.trim().toLowerCase();
  try {
    return new URL(trimmed.includes('://') ? trimmed : `https://${trimmed}`).host;
  } catch {
    return trimmed;
  }
}

export function findServer(
  registry: AdvancedRegistry,
  query: { kind: AdvancedServerDescriptor['kind']; serverUrl?: string; serverPublicKey?: string }
): AdvancedServerDescriptor | null {
  const host = query.serverUrl ? normalizeServerHost(query.serverUrl) : null;
  const publicKey = query.serverPublicKey?.trim().toLowerCase();
  return (
    registry.servers.find(server => {
      if (server.kind !== query.kind) {
        return false;
      }
      const hostMatches = !host || normalizeServerHost(server.baseUrl) === host;
      const keyMatches = !publicKey || server.serverPublicKey === publicKey;
      // When both are supplied, both must match: a familiar URL with a
      // different key (or vice versa) is a different server identity.
      return hostMatches && keyMatches && Boolean(host || publicKey);
    }) ?? null
  );
}
