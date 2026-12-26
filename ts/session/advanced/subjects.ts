import { getSodiumRenderer } from '../crypto';
import { SogsBlinding } from '../apis/open_group_api/sogsv3/sogsBlinding';
import { fromHexToArray } from '../../utils/String';
import { UserUtils } from '../utils';
import { Storage } from '../../util/storage';
import { getAdvancedRegistry } from './registry';

const FILE_SUBJECT_STORAGE_KEY = 'advanced_file_subject_v1';

/**
 * Build the per-server subjects sent to the issuer on redeem/refresh.
 *
 * - Advanced SOGS: the blinded Session ID for that server (same derivation
 *   as normal SOGS auth), so the issued token's `sub` matches the
 *   `X-SOGS-Pubkey` the client later presents.
 * - Advanced file server: a stable ephemeral subject generated once and
 *   kept in encrypted local storage. It is not derived from the Session ID.
 *
 * The issuer never sees the main Session ID.
 */
export async function buildAdvancedSubjects(): Promise<Record<string, string>> {
  const subjects: Record<string, string> = {};
  const advanced = getAdvancedRegistry().servers.filter(s => s.tier === 'advanced');
  if (!advanced.length) {
    return subjects;
  }

  const sodium = await getSodiumRenderer();
  const signingKeys = await UserUtils.getUserED25519KeyPairBytes();

  for (const server of advanced) {
    if (server.kind === 'sogs') {
      subjects[server.id] = SogsBlinding.getBlindedPubKey(
        fromHexToArray(server.serverPublicKey),
        signingKeys,
        sodium
      );
    } else {
      subjects[server.id] = await getOrCreateFileSubject();
    }
  }
  return subjects;
}

async function getOrCreateFileSubject(): Promise<string> {
  const existing = Storage.get(FILE_SUBJECT_STORAGE_KEY) as string | undefined;
  if (existing) {
    return existing;
  }
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  const subject = Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
  await Storage.put(FILE_SUBJECT_STORAGE_KEY, subject);
  return subject;
}
