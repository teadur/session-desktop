import { getSodiumRenderer } from '../crypto';
import { Storage } from '../../util/storage';
import { hexToBytes, parseEntitlementToken, validateEntitlementClaims } from './entitlement';
import { setManifestServers } from './registry';
import {
  base64UrlToBytes,
  parseRegistryManifest,
  registryManifestSigningInput,
} from './registryManifest';
import type { AdvancedScope } from './types';

const STORAGE_KEY = 'advanced_entitlement_tokens_v1';
const REFRESH_STORAGE_KEY = 'advanced_entitlement_refresh_v1';
const REGISTRY_STORAGE_KEY = 'advanced_registry_manifest_v1';

type TokenMap = Record<string, string>;

function readTokenMap(): TokenMap {
  try {
    const raw = Storage.get(STORAGE_KEY) as string | undefined;
    if (!raw) {
      return {};
    }
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return {};
    }
    return Object.fromEntries(
      Object.entries(parsed as Record<string, unknown>).filter(
        (entry): entry is [string, string] => typeof entry[1] === 'string'
      )
    );
  } catch {
    return {};
  }
}

export async function storeEntitlementToken(audience: string, token: string): Promise<void> {
  const map = readTokenMap();
  map[audience] = token;
  await Storage.put(STORAGE_KEY, JSON.stringify(map));
}

export async function clearEntitlementTokens(): Promise<void> {
  await Storage.remove(STORAGE_KEY);
  await Storage.remove(REFRESH_STORAGE_KEY);
}

type IssuerResponse = {
  tokens?: Record<string, string>;
  refresh_token?: string;
  device_id?: string;
  error?: string;
};

async function storeIssuerResponse(body: IssuerResponse): Promise<void> {
  if (body.tokens) {
    const map = readTokenMap();
    for (const [audience, token] of Object.entries(body.tokens)) {
      if (typeof token === 'string') {
        map[audience] = token;
      }
    }
    await Storage.put(STORAGE_KEY, JSON.stringify(map));
  }
  if (body.refresh_token) {
    await Storage.put(
      REFRESH_STORAGE_KEY,
      JSON.stringify({ refreshToken: body.refresh_token, deviceId: body.device_id })
    );
  }
}

function issuerUrl(): string | null {
  return process.env.ADVANCED_ISSUER_URL?.trim().replace(/\/$/, '') || null;
}

/**
 * Redeem a subscription code with the issuer. `subjects` maps audience id
 * to the per-server subject (blinded Session ID for SOGS, ephemeral subject
 * for the file server) so the issuer never learns the main Session ID.
 */
export async function redeemAdvancedSubscription(args: {
  code: string;
  subjects: Record<string, string>;
  deviceId?: string;
}): Promise<boolean> {
  const base = issuerUrl();
  if (!base) {
    return false;
  }
  try {
    const res = await fetch(`${base}/v1/redeem`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        code: args.code,
        subjects: args.subjects,
        device_id: args.deviceId,
      }),
    });
    if (!res.ok) {
      return false;
    }
    await storeIssuerResponse((await res.json()) as IssuerResponse);
    return true;
  } catch {
    return false;
  }
}

async function refreshEntitlement(subjects: Record<string, string>): Promise<boolean> {
  const base = issuerUrl();
  if (!base) {
    return false;
  }
  try {
    const raw = Storage.get(REFRESH_STORAGE_KEY) as string | undefined;
    const stored = raw ? (JSON.parse(raw) as { refreshToken?: string }) : null;
    if (!stored?.refreshToken) {
      return false;
    }
    const res = await fetch(`${base}/v1/refresh`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ refresh_token: stored.refreshToken, subjects }),
    });
    if (!res.ok) {
      return false;
    }
    await storeIssuerResponse((await res.json()) as IssuerResponse);
    return true;
  } catch {
    return false;
  }
}

function candidateToken(audience: string): string | null {
  const fromStorage = readTokenMap()[audience];
  if (fromStorage) {
    return fromStorage;
  }
  // MVP/demo path: a single token supplied through the environment. A
  // production build should redeem a subscription and refresh tokens from
  // the issuer instead of relying on this.
  return process.env.ADVANCED_ENTITLEMENT_TOKEN?.trim() || null;
}

async function verifySignature(token: string): Promise<boolean> {
  const issuerPublicKeyHex = process.env.ADVANCED_ISSUER_ED_PK?.trim().toLowerCase();
  const issuerPublicKey = issuerPublicKeyHex ? hexToBytes(issuerPublicKeyHex) : null;
  const parsed = parseEntitlementToken(token);
  if (!parsed || !issuerPublicKey || issuerPublicKey.length !== 32) {
    return false;
  }
  const sodium = await getSodiumRenderer();
  return sodium.crypto_sign_verify_detached(
    parsed.signature,
    new TextEncoder().encode(parsed.signingInput),
    issuerPublicKey
  );
}

/**
 * Returns a token only if it parses, is signed by the configured issuer,
 * and matches audience/scope/expiry (and subject, when supplied).
 */
export async function getValidEntitlementToken(args: {
  audience: string;
  scope: AdvancedScope;
  subject?: string;
  nowSeconds?: number;
}): Promise<string | null> {
  const check = async (): Promise<string | null> => {
    const token = candidateToken(args.audience);
    if (!token) {
      return null;
    }
    const parsed = parseEntitlementToken(token);
    if (!parsed) {
      return null;
    }
    const error = validateEntitlementClaims(parsed.claims, {
      audience: args.audience,
      scope: args.scope,
      nowSeconds: args.nowSeconds ?? Math.floor(Date.now() / 1000),
      subject: args.subject,
    });
    if (error) {
      return null;
    }
    return (await verifySignature(token)) ? token : null;
  };

  const existing = await check();
  if (existing) {
    return existing;
  }
  // Token missing/expired: try one issuer refresh, reusing the subject the
  // caller supplied or the subject from the previous token for this audience.
  const previous = candidateToken(args.audience);
  const previousSubject = previous ? parseEntitlementToken(previous)?.claims.sub : undefined;
  const subject = args.subject ?? previousSubject;
  if (subject && (await refreshEntitlement({ [args.audience]: subject }))) {
    return check();
  }
  return null;
}

/**
 * Fetch the signed advanced-server registry manifest from the issuer,
 * verify it against ADVANCED_ISSUER_ED_PK, cache it, and merge it into the
 * in-memory registry. Returns false (keeping any previous registry) on any
 * failure: unsigned, expired, or malformed manifests are never trusted.
 */
export async function refreshAdvancedRegistry(): Promise<boolean> {
  const base = issuerUrl();
  const issuerPublicKeyHex = process.env.ADVANCED_ISSUER_ED_PK?.trim().toLowerCase();
  const issuerPublicKey = issuerPublicKeyHex ? hexToBytes(issuerPublicKeyHex) : null;
  if (!base || !issuerPublicKey || issuerPublicKey.length !== 32) {
    return false;
  }
  try {
    const res = await fetch(`${base}/v1/registry`);
    if (!res.ok) {
      return false;
    }
    const body = (await res.json()) as { manifest?: unknown; signature?: string };
    const manifest = parseRegistryManifest(body.manifest);
    const signature = body.signature ? base64UrlToBytes(body.signature) : null;
    if (!manifest || !signature) {
      return false;
    }
    const sodium = await getSodiumRenderer();
    const valid = sodium.crypto_sign_verify_detached(
      signature,
      new TextEncoder().encode(registryManifestSigningInput(body.manifest)),
      issuerPublicKey
    );
    if (!valid) {
      return false;
    }
    await Storage.put(REGISTRY_STORAGE_KEY, JSON.stringify(manifest));
    setManifestServers(manifest.servers);
    return true;
  } catch {
    return false;
  }
}

/** Load a previously verified cached manifest (expiry re-checked). */
export function loadCachedAdvancedRegistry(): boolean {
  try {
    const raw = Storage.get(REGISTRY_STORAGE_KEY) as string | undefined;
    const manifest = raw ? parseRegistryManifest(JSON.parse(raw)) : null;
    if (!manifest) {
      return false;
    }
    setManifestServers(manifest.servers);
    return true;
  } catch {
    return false;
  }
}

export type AdvancedSubscriptionStatus = {
  hasRefreshToken: boolean;
  audiences: Array<{ audience: string; expiresAt: number | null; active: boolean }>;
};

/** Local subscription status for UI display; does not contact the issuer. */
export function getAdvancedSubscriptionStatus(
  nowSeconds: number = Math.floor(Date.now() / 1000)
): AdvancedSubscriptionStatus {
  const audiences = Object.entries(readTokenMap()).map(([audience, token]) => {
    const claims = parseEntitlementToken(token)?.claims;
    return {
      audience,
      expiresAt: claims?.exp ?? null,
      active: Boolean(claims && claims.exp > nowSeconds),
    };
  });
  let hasRefreshToken = false;
  try {
    const raw = Storage.get(REFRESH_STORAGE_KEY) as string | undefined;
    hasRefreshToken = Boolean(raw && (JSON.parse(raw) as { refreshToken?: string }).refreshToken);
  } catch {
    hasRefreshToken = false;
  }
  return { hasRefreshToken, audiences };
}
