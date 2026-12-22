import test from 'node:test';
import assert from 'node:assert/strict';
import { configFrom } from '../src/config.js';

function environment(): NodeJS.ProcessEnv {
  return {
    NODE_ENV: 'production',
    APP_ORIGIN: 'https://webmail.example.test',
    STALWART_URL: 'https://mail.example.test',
    STALWART_AUTH_URL: 'https://mail.example.test/api/auth',
    STALWART_TOKEN_URL: 'https://mail.example.test/auth/token',
    STALWART_JMAP_SESSION_URL: 'https://mail.example.test/.well-known/jmap',
    OAUTH_CLIENT_ID: 'test',
    OAUTH_REDIRECT_URI: 'https://webmail.example.test/auth/callback',
    SESSION_ENCRYPTION_KEY: Buffer.alloc(32, 1).toString('base64'),
    MONGODB_URI: 'mongodb://127.0.0.1:27017',
    HR_ENABLED: 'true',
    HR_ADMIN_ACCOUNT_IDS: 'hr-owner',
    HR_ALLOWED_DOMAINS: 'example.test',
    HR_MANAGEMENT_TOKEN: 'test-only-management-credential',
    HR_SHIPTRACK_SSO_SECRET: 'test-only-shiptrack-sso-secret-at-least-32-bytes',
    HR_SHIPTRACK_API_URL: 'https://shiptrack.example.test',
    HR_SHIPTRACK_ACCOUNT_MAP: JSON.stringify({
      '507f1f77bcf86cd799439011': { accountId: 'hr-owner', email: 'hr@example.test' },
    }),
  };
}

test('production HR supports ShipTrack-only, standalone-only and combined access', () => {
  const env = environment();
  assert.equal(configFrom(env).HR_ORIGIN, undefined);
  assert.equal(configFrom({ ...env, HR_ORIGIN: 'https://hr.example.test' }).HR_ORIGIN, 'https://hr.example.test');
  delete env.HR_SHIPTRACK_SSO_SECRET;
  delete env.HR_SHIPTRACK_API_URL;
  delete env.HR_SHIPTRACK_ACCOUNT_MAP;
  assert.equal(configFrom({ ...env, HR_ORIGIN: 'https://hr.example.test' }).HR_ENABLED, true);
  assert.throws(() => configFrom(env), /HR_ORIGIN.*complete ShipTrack SSO/);
  assert.equal(configFrom({ ...env, HR_ENABLED: 'false' }).HR_ENABLED, false);
});

test('ShipTrack-only startup still requires management settings and complete validated SSO', () => {
  for (const name of ['HR_ADMIN_ACCOUNT_IDS', 'HR_ALLOWED_DOMAINS', 'HR_MANAGEMENT_TOKEN', 'HR_SHIPTRACK_SSO_SECRET', 'HR_SHIPTRACK_API_URL', 'HR_SHIPTRACK_ACCOUNT_MAP']) {
    const env = environment();
    delete env[name];
    assert.throws(() => configFrom(env), undefined, name);
  }
  for (const overrides of [
    { HR_SHIPTRACK_SSO_SECRET: 'short' },
    { HR_SHIPTRACK_API_URL: 'http://shiptrack.example.test' },
    { HR_SHIPTRACK_API_URL: 'https://shiptrack.example.test/api' },
    { HR_SHIPTRACK_ACCOUNT_MAP: '{}' },
    { HR_ADMIN_ACCOUNT_IDS: 'different-owner' },
    { HR_ALLOWED_DOMAINS: 'outside.test' },
    { HR_ORIGIN: 'http://hr.example.test' },
    { HR_ORIGIN: 'https://hr.example.test/login' },
  ]) assert.throws(() => configFrom({ ...environment(), ...overrides }));
});
