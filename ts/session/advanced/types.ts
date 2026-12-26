export type AdvancedServerTier = 'official' | 'public' | 'advanced';
export type AdvancedServerKind = 'sogs' | 'file-server';

export type AdvancedScope = 'community:advanced' | 'files:advanced-upload';

export type AdvancedServerDescriptor = {
  id: string;
  kind: AdvancedServerKind;
  tier: AdvancedServerTier;
  operator: string;
  baseUrl: string;
  /** Ed25519 server public key, lowercase hex. For SOGS this is the room URL public_key. */
  serverPublicKey: string;
  capabilities: Array<string>;
  requiredScopes: Array<AdvancedScope>;
  limits?: {
    maxUploadBytes?: number;
    retentionDays?: number;
    monthlyQuotaBytes?: number;
  };
};

export type AdvancedRegistry = {
  version: number;
  servers: Array<AdvancedServerDescriptor>;
};

export type EntitlementClaims = {
  iss: string;
  aud: string;
  scope: Array<string>;
  /** Per-server blinded public key (SOGS) or ephemeral/quota subject (file server). */
  sub: string;
  iat: number;
  exp: number;
  jti: string;
  quotaClass?: string;
  version: 1;
};

export type EntitlementErrorCode =
  | 'ENTITLEMENT_REQUIRED'
  | 'ENTITLEMENT_EXPIRED'
  | 'ENTITLEMENT_WRONG_AUDIENCE'
  | 'ENTITLEMENT_SCOPE_MISSING'
  | 'ENTITLEMENT_SUBJECT_MISMATCH'
  | 'ENTITLEMENT_MALFORMED'
  | 'ENTITLEMENT_BAD_SIGNATURE';

export type EntitlementDecision =
  | { allowed: true; reason: 'free' | 'entitled' }
  | { allowed: false; reason: EntitlementErrorCode };
