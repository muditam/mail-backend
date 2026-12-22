import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { SignJWT } from 'jose';
import { verifyShiptrackRequest } from '../src/hr/shiptrackSso.js';
import type { Config } from '../src/config.js';
const sub = '507f1f77bcf86cd799439011';
const secret = 'test-only-mail-bridge-signing-secret-32bytes';
const config = { HR_SHIPTRACK_SSO_SECRET: secret, HR_SHIPTRACK_API_URL: 'https://platform.example.test', HR_SHIPTRACK_ACCOUNT_MAP: JSON.stringify({ [sub]: { accountId: 'hr-owner', email: 'hr@example.test' } }) } as Config;

test('SSO assertions reject wrong purpose, expired/missing expiry and unknown subjects before platform callbacks', async t => {
  let calls = 0;
  t.mock.method(globalThis, 'fetch', async () => { calls++; return Response.json({ allowed: true }); });
  const path = '/api/hr/v1/auth/session';
  const payload = { method:'GET', path, bodyHash:createHash('sha256').update('').digest('hex') };
  async function token({ audience = 'hr-email-accounts', subject = sub, expiry = Math.floor(Date.now()/1000) + 30, issuedAt = Math.floor(Date.now()/1000), key = secret } = {}) {
    return new SignJWT(payload).setProtectedHeader({alg:'HS256'}).setIssuer('shiptrack').setAudience(audience).setSubject(subject).setIssuedAt(issuedAt).setExpirationTime(expiry).sign(new TextEncoder().encode(key));
  }
  for (const overrides of [{ audience:'muditam-app-dashboard' }, { subject:'507f1f77bcf86cd799439012' }, { expiry:1 }, { expiry:Math.floor(Date.now()/1000)+300 }, { key:'different-test-secret-at-least-32-bytes' }]) {
    await assert.rejects(verifyShiptrackRequest(config, 'Bearer '+await token(overrides), 'GET', path, undefined));
  }
  const missing = await new SignJWT(payload).setProtectedHeader({alg:'HS256'}).setIssuer('shiptrack').setAudience('hr-email-accounts').setSubject(sub).setIssuedAt().sign(new TextEncoder().encode(secret));
  await assert.rejects(verifyShiptrackRequest(config,'Bearer '+missing,'GET',path,undefined));
  assert.equal(calls,0);
  const valid = await verifyShiptrackRequest(config,'Bearer '+await token(),'GET',path,undefined);
  assert.equal(valid.accountId,'hr-owner');
  assert.equal(calls,1);
});
