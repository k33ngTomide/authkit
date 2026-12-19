import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createAuthService, createMemoryStores, hashPassword, verifyPassword, signAccessToken, verifyAccessToken, generateOtp, hashOtp, verifyOtp, sessionCookie, parseCookies, requireRole } from '../src/index.js';
const secret = 'test-secret-at-least-32-characters-long!!';

test('password hashing', async () => {
  const h = await hashPassword('Str0ngPass');
  assert.equal(await verifyPassword('Str0ngPass', h), true);
  assert.equal(await verifyPassword('wrong', h), false);
});
test('jwt sign/verify + expiry tamper', () => {
  const t = signAccessToken({ sub: '1', role: 'admin' }, secret);
  assert.equal(verifyAccessToken(t, secret).sub, '1');
  assert.throws(() => verifyAccessToken(t + 'x', secret), e=>e.code==='INVALID_TOKEN');
});
test('otp', () => { const otp = generateOtp(); assert.match(otp, /^\d{6}$/); assert.equal(verifyOtp(otp, hashOtp(otp, secret), secret), true); assert.equal(verifyOtp('000000', hashOtp(otp, secret), secret), otp === '000000'); });
test('cookies + rbac', () => {
  const c = sessionCookie('refresh', 'abc'); assert.match(c, /HttpOnly/); assert.equal(parseCookies('a=1; b=2').b, '2');
  assert.throws(() => requireRole({ role: 'user' }, 'admin'), e=>e.code==='FORBIDDEN');
});
test('full flow: signup, login, refresh rotation, reuse detection, logout', async () => {
  const { users, refreshStore } = createMemoryStores();
  const auth = createAuthService({ users, refreshStore, secret });
  const s = await auth.signup({ email: 'Tomide@Example.com ', password: 'Str0ngPass', name: 'Tomide' });
  assert.equal(s.user.email, 'tomide@example.com'); assert.equal(s.user.passwordHash, undefined);
  await assert.rejects(() => auth.signup({ email: 'tomide@example.com', password: 'Str0ngPass' }), e=>e.code==='EMAIL_TAKEN');
  await assert.rejects(() => auth.login({ email: 'tomide@example.com', password: 'bad' }), e=>e.code==='INVALID_CREDENTIALS');
  const l = await auth.login({ email: 'tomide@example.com', password: 'Str0ngPass' });
  assert.equal(auth.authenticate(l.accessToken).sub, s.user.id);
  const r = await auth.refresh(l.refreshToken);
  assert.notEqual(r.refreshToken, l.refreshToken);
  await assert.rejects(() => auth.refresh(l.refreshToken), e=>e.code==='REFRESH_TOKEN_REUSE'); // reuse revokes family
  await assert.rejects(() => auth.refresh(r.refreshToken), e=>e.code==='INVALID_REFRESH_TOKEN');
  const l2 = await auth.login({ email: 'tomide@example.com', password: 'Str0ngPass' });
  await auth.logout(l2.refreshToken);
  await assert.rejects(() => auth.refresh(l2.refreshToken), e=>e.code==='INVALID_REFRESH_TOKEN');
});
test('signup cannot escalate role or inject hash via profile', async () => {
  const { users, refreshStore } = createMemoryStores();
  const auth = createAuthService({ users, refreshStore, secret });
  const s = await auth.signup({ email: 'evil@example.com', password: 'Str0ngPass', role: 'admin', passwordHash: 'x', id: '999' });
  assert.equal(s.user.role, 'user');
  assert.notEqual(s.user.id, '999');
  const l = await auth.login({ email: 'evil@example.com', password: 'Str0ngPass' });
  assert.equal(auth.authenticate(l.accessToken).role, 'user');
  await assert.rejects(() => auth.login({ email: 'nobody@example.com', password: 'Str0ngPass' }), e=>e.code==='INVALID_CREDENTIALS');
});
