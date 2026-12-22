import { createHash } from 'node:crypto';
import { SignJWT, jwtVerify } from 'jose';
import { z } from 'zod';
import type { Config } from '../config.js';
import { AppError } from '../errors.js';

const mapping = z.record(z.string().regex(/^[a-f0-9]{24}$/), z.object({
  accountId: z.string().regex(/^[a-zA-Z0-9_-]{1,255}$/), email: z.string().email().toLowerCase(),
}).strict());
export function shiptrackAccounts(config: Config) {
  return mapping.parse(JSON.parse(config.HR_SHIPTRACK_ACCOUNT_MAP || '{}'));
}
export function validateShiptrackConfig(config: Config) {
  const fields = [config.HR_SHIPTRACK_SSO_SECRET, config.HR_SHIPTRACK_API_URL, config.HR_SHIPTRACK_ACCOUNT_MAP];
  if (!fields.some(Boolean)) return;
  if (!config.HR_ENABLED || !fields.every(Boolean) || Buffer.byteLength(config.HR_SHIPTRACK_SSO_SECRET!) < 32) throw new Error('ShipTrack SSO requires HR enabled, a 32-byte secret, API URL and account map');
  const url = new URL(config.HR_SHIPTRACK_API_URL!);
  if (url.pathname !== '/' || url.search || url.hash || url.username || url.password || (url.protocol !== 'https:' && !(config.NODE_ENV !== 'production' && url.protocol === 'http:' && ['127.0.0.1','localhost'].includes(url.hostname)))) throw new Error('Invalid ShipTrack API URL');
  const entries = Object.values(shiptrackAccounts(config));
  if (!entries.length || new Set(entries.map(x => x.accountId)).size !== entries.length) throw new Error('Map each ShipTrack user to a unique canonical Stalwart ID');
  const ids = (config.HR_ADMIN_ACCOUNT_IDS || '').split(',').map(x => x.trim());
  const domains = (config.HR_ALLOWED_DOMAINS || '').split(',').map(x => x.trim());
  if (entries.some(x => !ids.includes(x.accountId) || !domains.includes(x.email.split('@')[1]!))) throw new Error('ShipTrack account mappings must be in the HR ID and domain allowlists');
}
export async function authorizeShiptrack(config: Config, sub: string, fetcher: typeof fetch = fetch): Promise<boolean> {
  if (!config.HR_SHIPTRACK_SSO_SECRET || !config.HR_SHIPTRACK_API_URL || !shiptrackAccounts(config)[sub]) return false;
  try {
    const key = new TextEncoder().encode(config.HR_SHIPTRACK_SSO_SECRET);
    const token = await new SignJWT({}).setProtectedHeader({ alg: 'HS256' }).setIssuer('hr-mail-backend').setAudience('shiptrack-email-authorize')
      .setSubject(sub).setIssuedAt().setExpirationTime('30s').sign(key);
    const response = await fetcher(new URL('/api/internal/hr-email-accounts/authorize', config.HR_SHIPTRACK_API_URL), {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(10000), headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' }, body: '{}',
    });
    return response.ok && (await response.json()).allowed === true;
  } catch { return false; }
}
export async function verifyShiptrackRequest(config: Config, authorization: string, method: string, path: string, body: unknown) {
  try {
    if (!config.HR_SHIPTRACK_SSO_SECRET || !authorization.startsWith('Bearer ')) throw new Error();
    const { payload } = await jwtVerify(authorization.slice(7), new TextEncoder().encode(config.HR_SHIPTRACK_SSO_SECRET), {
      algorithms: ['HS256'], issuer: 'shiptrack', audience: 'hr-email-accounts', maxTokenAge: '30s',
    });
    const account = shiptrackAccounts(config)[payload.sub || ''];
    const hash = createHash('sha256').update(method === 'GET' ? '' : JSON.stringify(body)).digest('hex');
    if (!account || payload.method !== method || payload.path !== path || payload.bodyHash !== hash || !payload.iat || !payload.exp || payload.exp - payload.iat > 30) throw new Error();
    if (!(await authorizeShiptrack(config, payload.sub!))) throw new Error();
    return { ...account, platformSubject: payload.sub! };
  } catch { throw new AppError('HR_FORBIDDEN', 403, 'ShipTrack email-management access could not be verified.'); }
}
