import { validateShiptrackConfig } from "./hr/shiptrackSso.js";
import { z } from 'zod';

const schema = z.object({
  HR_SHIPTRACK_SSO_SECRET: z.string().optional(),
  HR_SHIPTRACK_API_URL: z.string().url().optional(),
  HR_SHIPTRACK_ACCOUNT_MAP: z.string().optional(),
  HR_ENABLED: z.enum(['true','false']).transform(v=>v==='true').optional(),
  HR_ORIGIN: z.string().url().optional(),
  HR_ADMIN_ACCOUNT_IDS: z.string().optional(),
  HR_ALLOWED_DOMAINS: z.string().optional(),
  HR_MANAGEMENT_TOKEN: z.string().min(1).refine(v=>!/[\r\n]/.test(v)).optional(),
  INTERNAL_EMAIL_DOMAINS: z.string().default('muditam.com').refine(v => v.split(',').every(d => /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/i.test(d.trim())), 'Invalid internal domain list').optional(),
  IT_REPORT_EMAIL: z.string().email().optional(),
  SEND_RETRY_MAX_ATTEMPTS: z.coerce.number().int().min(1).max(20).optional(),
  SEND_RETRY_MAX_AGE_HOURS: z.coerce.number().int().min(1).max(72).optional(),
  SEND_RETRY_WORKER_ENABLED: z.enum(['true','false']).transform(v => v === 'true').optional(),
  SHUTDOWN_TIMEOUT_SECONDS: z.coerce.number().int().min(1).max(300).optional(),
  SEND_RETRY_POLL_SECONDS: z.coerce.number().int().min(10).max(300).optional(),
  NODE_ENV: z.enum(['development','test','production']).default('development'),
  HOST: z.string().default('127.0.0.1'),
  PORT: z.coerce.number().int().min(1).max(65535).default(3000),
  APP_ORIGIN: z.string().url(),
  STALWART_URL: z.string().url(),
  STALWART_AUTH_URL: z.string().url(),
  STALWART_TOKEN_URL: z.string().url(),
  STALWART_JMAP_SESSION_URL: z.string().url(),
  OAUTH_CLIENT_ID: z.string().min(1),
  OAUTH_REDIRECT_URI: z.string().url(),
  SESSION_ENCRYPTION_KEY: z.string().min(1),
  MONGODB_URI: z.string().refine(v => /^mongodb(\+srv)?:\/\//.test(v), 'MONGODB_URI must be a MongoDB connection URI'),
  MONGODB_DB_NAME: z.string().regex(/^[a-zA-Z0-9_-]+$/).default('webmail'),
  SESSION_IDLE_MINUTES: z.coerce.number().int().min(0).max(240).default(0),
  SESSION_ABSOLUTE_HOURS: z.coerce.number().int().min(1).max(720).default(720),
});
export type Config = z.infer<typeof schema>;
export function configFrom(env: NodeJS.ProcessEnv): Config {
  const c = schema.parse(env);
  if (Buffer.from(c.SESSION_ENCRYPTION_KEY, 'base64').length !== 32) throw new Error('SESSION_ENCRYPTION_KEY must be 32 base64-encoded bytes');
  if (new URL(c.STALWART_URL).protocol !== 'https:') throw new Error('STALWART_URL must be HTTPS');
  for (const name of ['STALWART_AUTH_URL','STALWART_TOKEN_URL','STALWART_JMAP_SESSION_URL'] as const) {
    const endpoint = new URL(c[name]);
    if (endpoint.protocol !== 'https:' || endpoint.origin !== new URL(c.STALWART_URL).origin) throw new Error(`${name} must be HTTPS and use the STALWART_URL origin`);
  }
  if (c.NODE_ENV === 'production' && (new URL(c.APP_ORIGIN).protocol !== 'https:' || new URL(c.OAUTH_REDIRECT_URI).protocol !== 'https:')) throw new Error('Production URLs must be HTTPS');
  if(c.HR_ENABLED){
    if(!c.HR_ADMIN_ACCOUNT_IDS?.trim()||!c.HR_ALLOWED_DOMAINS?.trim()||!c.HR_MANAGEMENT_TOKEN)throw new Error('HR_ENABLED requires HR_ADMIN_ACCOUNT_IDS, HR_ALLOWED_DOMAINS and HR_MANAGEMENT_TOKEN');
    if(c.HR_ORIGIN){
      const origin=new URL(c.HR_ORIGIN);
      if(origin.pathname!=='/'||origin.search||origin.hash||origin.username||origin.password||(c.NODE_ENV==='production'&&origin.protocol!=='https:'))throw new Error('HR_ORIGIN must be an origin and use HTTPS in production');
    }
    if(!c.HR_ALLOWED_DOMAINS.split(',').every(d=>/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(d.trim())))throw new Error('Invalid HR domain allowlist');
    if(!c.HR_ADMIN_ACCOUNT_IDS.split(',').every(id=>/^[a-zA-Z0-9_-]+$/.test(id.trim())))throw new Error('Invalid HR account allowlist');
  }
  validateShiptrackConfig(c);
  if(c.HR_ENABLED&&!c.HR_ORIGIN&&!c.HR_SHIPTRACK_SSO_SECRET)throw new Error('HR_ENABLED requires HR_ORIGIN for standalone access or complete ShipTrack SSO configuration');
  return c;
}
