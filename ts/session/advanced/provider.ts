import { getSodiumRenderer } from '../crypto';
import { Storage } from '../../util/storage';
import { hexToBytes, parseEntitlementToken, validateEntitlementClaims } from './entitlement';
import type { AdvancedScope } from './types';

const STORAGE_KEY = 'advanced_entitlement_tokens_v1';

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
}
