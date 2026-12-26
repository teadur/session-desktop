import { parseEntitlementToken, validateEntitlementClaims } from './entitlement';
import type { AdvancedScope, AdvancedServerDescriptor, EntitlementDecision } from './types';

export type AdvancedAction =
  | 'community:join'
  | 'community:post'
  | 'community:upload'
  | 'files:upload'
  | 'files:download';

const ACTION_SCOPES: Partial<Record<AdvancedAction, AdvancedScope>> = {
  'community:join': 'community:advanced',
  'community:post': 'community:advanced',
  'community:upload': 'community:advanced',
  'files:upload': 'files:advanced-upload',
  // Downloads intentionally have no scope: recipients must be able to open
  // attachments without a subscription.
};

/**
 * Client-side policy decision for UX. Advanced servers must repeat this
 * check (including signature verification) before allowing the action.
 */
export function decideAdvancedAccess(args: {
  server: AdvancedServerDescriptor | null;
  action: AdvancedAction;
  token?: string | null;
  nowSeconds: number;
  subject?: string;
}): EntitlementDecision {
  const { server, action, token, nowSeconds, subject } = args;
  if (!server || server.tier !== 'advanced') {
    return { allowed: true, reason: 'free' };
  }
  const scope = ACTION_SCOPES[action];
  if (!scope || !server.requiredScopes.includes(scope)) {
    return { allowed: true, reason: 'free' };
  }
  if (!token) {
    return { allowed: false, reason: 'ENTITLEMENT_REQUIRED' };
  }
  const parsed = parseEntitlementToken(token);
  if (!parsed) {
    return { allowed: false, reason: 'ENTITLEMENT_MALFORMED' };
  }
  const error = validateEntitlementClaims(parsed.claims, {
    audience: server.id,
    scope,
    nowSeconds,
    subject,
  });
  return error ? { allowed: false, reason: error } : { allowed: true, reason: 'entitled' };
}

export function requiredScopeForAction(action: AdvancedAction): AdvancedScope | null {
  return ACTION_SCOPES[action] ?? null;
}
