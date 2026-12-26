import { useEffect, useState } from 'react';
import styled from 'styled-components';
import { type UserSettingsModalState } from '../../../../state/ducks/modalDialog';
import { PanelButtonGroup } from '../../../buttons/panel/PanelButton';
import { ModalBasicHeader } from '../../../SessionWrapperModal';
import { ModalBackButton } from '../../shared/ModalBackButton';
import {
  useUserSettingsBackAction,
  useUserSettingsCloseAction,
  useUserSettingsTitle,
} from './userSettingsHooks';
import { UserSettingsModalContainer } from '../components/UserSettingsModalContainer';
import { getAdvancedRegistry } from '../../../../session/advanced/registry';
import {
  clearEntitlementTokens,
  getAdvancedSubscriptionStatus,
  loadCachedAdvancedRegistry,
  redeemAdvancedSubscription,
  refreshAdvancedRegistry,
  type AdvancedSubscriptionStatus,
} from '../../../../session/advanced/provider';
import { buildAdvancedSubjects } from '../../../../session/advanced/subjects';

// NOTE: strings on this page are plain English for the MVP fork; move them
// into the localization submodule before a public release.

const Section = styled.div`
  padding-inline: var(--margins-lg);
  padding-block: var(--margins-sm);
  display: flex;
  flex-direction: column;
  gap: var(--margins-sm);
  color: var(--text-primary-color);
`;

const Label = styled.p`
  color: var(--text-secondary-color);
  margin: 0;
`;

const CodeInput = styled.input`
  background: var(--background-secondary-color);
  color: var(--text-primary-color);
  border: 1px solid var(--border-color);
  border-radius: 8px;
  padding: 10px 12px;
  font-size: var(--font-size-md);
`;

const ActionButton = styled.button`
  background: var(--primary-color);
  color: var(--text-opposite-color);
  border: none;
  border-radius: 8px;
  padding: 10px 16px;
  cursor: pointer;
  align-self: flex-start;
  &:disabled {
    opacity: 0.5;
    cursor: default;
  }
`;

const SecondaryButton = styled(ActionButton)`
  background: transparent;
  color: var(--text-primary-color);
  border: 1px solid var(--border-color);
`;

export function AdvancedSettingsPage(modalState: UserSettingsModalState) {
  const backAction = useUserSettingsBackAction(modalState);
  const closeAction = useUserSettingsCloseAction(modalState);
  const title = useUserSettingsTitle(modalState);

  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [status, setStatus] = useState<AdvancedSubscriptionStatus>(() =>
    getAdvancedSubscriptionStatus()
  );
  const [servers, setServers] = useState(() => getAdvancedRegistry().servers);

  useEffect(() => {
    loadCachedAdvancedRegistry();
    setServers(getAdvancedRegistry().servers);
    void refreshAdvancedRegistry().then(ok => {
      if (ok) {
        setServers(getAdvancedRegistry().servers);
      }
    });
  }, []);

  const advancedServers = servers.filter(s => s.tier === 'advanced');
  const issuerConfigured = Boolean(process.env.ADVANCED_ISSUER_URL?.trim());

  async function onRedeem() {
    setBusy(true);
    setMessage(null);
    try {
      const subjects = await buildAdvancedSubjects();
      if (!Object.keys(subjects).length) {
        setMessage('No advanced servers are configured yet.');
        return;
      }
      const ok = await redeemAdvancedSubscription({ code: code.trim(), subjects });
      setMessage(
        ok
          ? 'Subscription activated. Advanced communities and uploads are unlocked.'
          : 'That code was not accepted. Check it and try again.'
      );
      if (ok) {
        setCode('');
      }
      setStatus(getAdvancedSubscriptionStatus());
    } catch {
      setMessage('Something went wrong while redeeming. Try again.');
    } finally {
      setBusy(false);
    }
  }

  async function onClear() {
    await clearEntitlementTokens();
    setStatus(getAdvancedSubscriptionStatus());
    setMessage('Subscription tokens removed from this device.');
  }

  return (
    <UserSettingsModalContainer
      headerChildren={
        <ModalBasicHeader
          title={title}
          bigHeader={true}
          showExitIcon={true}
          extraLeftButton={backAction ? <ModalBackButton onClick={backAction} /> : undefined}
        />
      }
      onClose={closeAction || undefined}
    >
      <Section>
        <Label>Status</Label>
        {status.audiences.length ? (
          status.audiences.map(a => (
            <div key={a.audience}>
              {a.audience}:{' '}
              {a.active && a.expiresAt
                ? `active until ${new Date(a.expiresAt * 1000).toLocaleString()}`
                : 'expired'}
            </div>
          ))
        ) : (
          <div>No active subscription on this device.</div>
        )}
        {status.hasRefreshToken ? <div>Auto-refresh is enabled.</div> : null}
      </Section>

      <PanelButtonGroup>
        <Section>
          <Label>Redeem subscription code</Label>
          {issuerConfigured ? (
            <>
              <CodeInput
                value={code}
                onChange={e => setCode(e.target.value)}
                placeholder="ADV-…"
                data-testid="advanced-redeem-code"
              />
              <ActionButton
                onClick={() => void onRedeem()}
                disabled={busy || !code.trim()}
                data-testid="advanced-redeem-submit"
              >
                {busy ? 'Redeeming…' : 'Redeem'}
              </ActionButton>
            </>
          ) : (
            <div>Subscription issuer is not configured in this build.</div>
          )}
          {message ? <div>{message}</div> : null}
        </Section>
      </PanelButtonGroup>

      <Section>
        <Label>Advanced servers</Label>
        {advancedServers.length ? (
          advancedServers.map(s => (
            <div key={s.id}>
              {s.operator} — {s.kind === 'sogs' ? 'communities' : 'file server'} ({s.baseUrl})
            </div>
          ))
        ) : (
          <div>None configured. Official communities and file server remain free.</div>
        )}
      </Section>

      {status.audiences.length || status.hasRefreshToken ? (
        <Section>
          <SecondaryButton onClick={() => void onClear()} data-testid="advanced-clear">
            Remove subscription from this device
          </SecondaryButton>
        </Section>
      ) : null}
    </UserSettingsModalContainer>
  );
}
