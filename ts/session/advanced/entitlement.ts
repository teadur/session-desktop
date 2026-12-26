import type { EntitlementClaims, EntitlementErrorCode } from './types';

/**
 * Entitlement token format (MVP):
 *
 *   v1.<base64url(canonical-json-claims)>.<base64url(ed25519-signature)>
 *
 * The signature is over the ASCII bytes of `v1.<base64url-claims>`.
 * The issuer in `advanced-mvp/` produces exactly this format, and advanced
 * servers must verify it independently: the client check is only for UX.
 */
export type ParsedEntitlementToken = {
  claims: EntitlementClaims;
  signingInput: string;
  signature: Uint8Array;
};

function base64UrlToBytes(value: string): Uint8Array {
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, '=');
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value) ?? 'null';
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalJson).join(',')}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(',')}}`;
}

function isClaims(value: unknown): value is EntitlementClaims {
  if (!value || typeof value !== 'object') {
    return false;
  }
  const claims = value as Record<string, unknown>;
  return (
    claims.version === 1 &&
    typeof claims.iss === 'string' &&
    typeof claims.aud === 'string' &&
    Array.isArray(claims.scope) &&
    claims.scope.every(scope => typeof scope === 'string') &&
    typeof claims.sub === 'string' &&
    typeof claims.iat === 'number' &&
    typeof claims.exp === 'number' &&
    typeof claims.jti === 'string'
  );
}

export function parseEntitlementToken(token: string): ParsedEntitlementToken | null {
  const parts = token.trim().split('.');
  if (parts.length !== 3 || parts[0] !== 'v1') {
    return null;
  }
  try {
    const claimsJson = new TextDecoder().decode(base64UrlToBytes(parts[1]));
    const claims: unknown = JSON.parse(claimsJson);
    // Reject non-canonical claims so there is exactly one signed encoding.
    if (!isClaims(claims) || canonicalJson(claims) !== claimsJson) {
      return null;
    }
    const signature = base64UrlToBytes(parts[2]);
    if (signature.length !== 64) {
      return null;
    }
    return { claims, signingInput: `${parts[0]}.${parts[1]}`, signature };
  } catch {
    return null;
  }
}

export function validateEntitlementClaims(
  claims: EntitlementClaims,
  expected: { audience: string; scope: string; nowSeconds: number; subject?: string }
): EntitlementErrorCode | null {
  if (claims.aud !== expected.audience) {
    return 'ENTITLEMENT_WRONG_AUDIENCE';
  }
  if (!claims.scope.includes(expected.scope)) {
    return 'ENTITLEMENT_SCOPE_MISSING';
  }
  // Small clock-skew allowance for iat; expiry itself is strict.
  if (claims.iat > expected.nowSeconds + 300) {
    return 'ENTITLEMENT_MALFORMED';
  }
  if (claims.exp <= expected.nowSeconds) {
    return 'ENTITLEMENT_EXPIRED';
  }
  if (expected.subject && claims.sub !== expected.subject) {
    return 'ENTITLEMENT_SUBJECT_MISMATCH';
  }
  return null;
}

export function hexToBytes(hex: string): Uint8Array | null {
  const normalized = hex.trim().toLowerCase();
  if (!/^[0-9a-f]*$/.test(normalized) || normalized.length % 2 !== 0) {
    return null;
  }
  const bytes = new Uint8Array(normalized.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = Number.parseInt(normalized.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}
