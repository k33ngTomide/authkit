// @tomide/authkit — zero-dependency auth primitives (Node >= 18, node:crypto only)
import { randomBytes, scrypt, timingSafeEqual, createHmac, createHash } from 'node:crypto';
import { promisify } from 'node:util';
const scryptAsync = promisify(scrypt);
const b64url = (buf) => Buffer.from(buf).toString('base64url');
const fromB64url = (s) => Buffer.from(s, 'base64url');
const sha256 = (s) => createHash('sha256').update(s).digest('hex');
export class AuthError extends Error { constructor(code, msg) { super(msg || code); this.code = code; } }

// ---------- Passwords (scrypt, OWASP params) ----------
export async function hashPassword(password, { N = 16384, r = 8, p = 1, keylen = 64 } = {}) {
  if (!password || password.length < 8) throw new AuthError('WEAK_PASSWORD', 'Password must be at least 8 characters');
  const salt = randomBytes(16);
  const hash = await scryptAsync(password, salt, keylen, { N, r, p });
  return `scrypt$${N}$${r}$${p}$${salt.toString('base64url')}$${hash.toString('base64url')}`;
}
export async function verifyPassword(password, stored) {
  try {
    const [scheme, N, r, p, saltB64, hashB64] = String(stored).split('$');
    if (scheme !== 'scrypt') return false;
    const expected = fromB64url(hashB64);
    const actual = await scryptAsync(password, fromB64url(saltB64), expected.length, { N: +N, r: +r, p: +p });
    return actual.length === expected.length && timingSafeEqual(actual, expected);
  } catch { return false; }
}
export function validatePassword(password) {
  const errors = [];
  if (!password || password.length < 8) errors.push('at least 8 characters');
  if (!/[a-z]/.test(password || '')) errors.push('a lowercase letter');
  if (!/[A-Z]/.test(password || '')) errors.push('an uppercase letter');
  if (!/\d/.test(password || '')) errors.push('a number');
  return { ok: errors.length === 0, errors };
}
export const normalizeEmail = (email) => String(email || '').trim().toLowerCase();
export const isValidEmail = (email) => /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(normalizeEmail(email));

// ---------- JWT access tokens (HS256) ----------
export function signAccessToken(payload, secret, { expiresInSec = 900, issuer } = {}) {
  if (!secret || secret.length < 32) throw new AuthError('WEAK_SECRET', 'Secret must be at least 32 characters');
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = b64url(JSON.stringify({ ...payload, iat: now, exp: now + expiresInSec, ...(issuer ? { iss: issuer } : {}) }));
  const sig = createHmac('sha256', secret).update(`${header}.${body}`).digest('base64url');
  return `${header}.${body}.${sig}`;
}
export function verifyAccessToken(token, secret, { issuer } = {}) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) throw new AuthError('INVALID_TOKEN');
  const [header, body, sig] = parts;
  let hdr; try { hdr = JSON.parse(fromB64url(header).toString()); } catch { throw new AuthError('INVALID_TOKEN'); }
  if (hdr.alg !== 'HS256' || hdr.typ !== 'JWT') throw new AuthError('INVALID_TOKEN');
  const expected = createHmac('sha256', secret).update(`${header}.${body}`).digest();
  const actual = fromB64url(sig);
  if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) throw new AuthError('INVALID_TOKEN');
  let payload; try { payload = JSON.parse(fromB64url(body).toString()); } catch { throw new AuthError('INVALID_TOKEN'); }
  if (payload.exp && Math.floor(Date.now() / 1000) >= payload.exp) throw new AuthError('TOKEN_EXPIRED');
  if (issuer && payload.iss !== issuer) throw new AuthError('INVALID_TOKEN');
  return payload;
}

// ---------- Refresh tokens (rotating, hashed at rest) ----------
export function createRefreshToken() {
  const token = randomBytes(48).toString('base64url');
  return { token, tokenHash: sha256(token) }; // store ONLY tokenHash in DB
}
export const hashToken = sha256;
// store: { save({userId, tokenHash, familyId, expiresAt}), findByHash(hash), revokeFamily(familyId), revoke(hash) }
export async function issueRefreshToken(store, userId, { ttlDays = 30, familyId = randomBytes(16).toString('base64url') } = {}) {
  const { token, tokenHash } = createRefreshToken();
  await store.save({ userId, tokenHash, familyId, expiresAt: new Date(Date.now() + ttlDays * 864e5), usedAt: null });
  return { token, familyId };
}
export async function rotateRefreshToken(store, token, opts = {}) {
  const record = await store.findByHash(sha256(token || ''));
  if (!record) throw new AuthError('INVALID_REFRESH_TOKEN');
  if (record.usedAt) { await store.revokeFamily(record.familyId); throw new AuthError('REFRESH_TOKEN_REUSE', 'Token reuse detected; family revoked'); }
  if (new Date(record.expiresAt) < new Date()) throw new AuthError('REFRESH_TOKEN_EXPIRED');
  await store.markUsed(record.tokenHash);
  return { userId: record.userId, ...(await issueRefreshToken(store, record.userId, { ...opts, familyId: record.familyId })) };
}

// ---------- OTP + magic links ----------
export function generateOtp(length = 6) {
  const max = 10 ** length;
  const n = Number(randomBytes(4).readUInt32BE(0)) % max;
  return String(n).padStart(length, '0');
}
export const hashOtp = (otp, secret) => createHmac('sha256', secret).update(String(otp)).digest('hex');
export function verifyOtp(otp, storedHash, secret) {
  const a = Buffer.from(hashOtp(otp, secret)), b = Buffer.from(String(storedHash || ''));
  return a.length === b.length && timingSafeEqual(a, b);
}
export function createMagicToken() { const token = randomBytes(32).toString('base64url'); return { token, tokenHash: sha256(token) }; }

// ---------- Sessions / cookies ----------
export function sessionCookie(name, value, { maxAgeSec = 2592000, secure = true, sameSite = 'Lax', path = '/' } = {}) {
  return `${name}=${encodeURIComponent(value)}; Path=${path}; HttpOnly; SameSite=${sameSite}; Max-Age=${maxAgeSec}${secure ? '; Secure' : ''}`;
}
export function clearCookie(name, { path = '/' } = {}) { return `${name}=; Path=${path}; HttpOnly; SameSite=Lax; Max-Age=0`; }
export function parseCookies(header = '') {
  return Object.fromEntries(String(header).split(';').map(s => s.trim()).filter(Boolean).map(s => {
    const i = s.indexOf('='); return [s.slice(0, i), decodeURIComponent(s.slice(i + 1))];
  }));
}

// ---------- RBAC ----------
export const hasRole = (user, ...roles) => !!user && roles.includes(user.role);
export function requireRole(user, ...roles) { if (!hasRole(user, ...roles)) throw new AuthError('FORBIDDEN'); return user; }

// ---------- Rate limiting (in-memory; swap Redis in prod) ----------
export function createRateLimiter({ limit = 5, windowMs = 15 * 60e3 } = {}) {
  const hits = new Map();
  return {
    check(key) {
      const now = Date.now();
      const arr = (hits.get(key) || []).filter(t => now - t < windowMs);
      if (arr.length >= limit) { hits.set(key, arr); return { allowed: false, retryAfterMs: windowMs - (now - arr[0]) }; }
      arr.push(now); hits.set(key, arr);
      return { allowed: true, remaining: limit - arr.length };
    },
    reset(key) { hits.delete(key); },
  };
}

// ---------- High-level service (bring your own user store) ----------
// users: { findByEmail(email), create({email,passwordHash,...}), update(id, patch) }
// refreshStore: as above. Returns tokens; you set cookies / send OTP email.
export function createAuthService({ users, refreshStore, secret, issuer = 'authkit', accessTtlSec = 900, refreshTtlDays = 30 }) {
  if (!secret || secret.length < 32) throw new AuthError('WEAK_SECRET', 'Secret must be at least 32 characters');
  const limiter = createRateLimiter({ limit: 5, windowMs: 15 * 60e3 });
  async function tokensFor(user) {
    const accessToken = signAccessToken({ sub: user.id, role: user.role || 'user', email: user.email }, secret, { expiresInSec: accessTtlSec, issuer });
    const { token: refreshToken } = await issueRefreshToken(refreshStore, user.id, { ttlDays: refreshTtlDays });
    return { accessToken, refreshToken, tokenType: 'Bearer', expiresIn: accessTtlSec };
  }
  return {
    async signup({ email, password, ...profile }) {
      email = normalizeEmail(email);
      if (!isValidEmail(email)) throw new AuthError('INVALID_EMAIL');
      const v = validatePassword(password); if (!v.ok) throw new AuthError('WEAK_PASSWORD', `Password needs ${v.errors.join(', ')}`);
      if (await users.findByEmail(email)) throw new AuthError('EMAIL_TAKEN');
      // Never let caller-supplied profile fields override security fields (role escalation / hash injection)
      const { role: _r, passwordHash: _p, id: _id, email: _e, ...safeProfile } = profile;
      const user = await users.create({ ...safeProfile, email, passwordHash: await hashPassword(password), role: 'user' });
      return { user: publicUser(user), ...(await tokensFor(user)) };
    },
    async login({ email, password }) {
      email = normalizeEmail(email);
      const gate = limiter.check(`login:${email}`);
      if (!gate.allowed) throw new AuthError('RATE_LIMITED', `Try again in ${Math.ceil(gate.retryAfterMs / 60000)} minutes`);
      const user = await users.findByEmail(email);
      // Always run scrypt (dummy hash when user is absent) to avoid user-enumeration timing leaks
      const DUMMY_HASH = 'scrypt$16384$8$1$86P40rk105c5HK4ssNyqUA$51w3SIEP-oO9hDrkYA_dqwwFoolCTtrzlZx_53Hltw3jif0x7aSQXWLs4cTcRkumk5VLkPVBzWMT5IWgTaG20g';
      const ok = await verifyPassword(password || '', user?.passwordHash || DUMMY_HASH);
      if (!user || !ok) throw new AuthError('INVALID_CREDENTIALS');
      limiter.reset(`login:${email}`);
      return { user: publicUser(user), ...(await tokensFor(user)) };
    },
    async refresh(refreshToken) {
      const rotated = await rotateRefreshToken(refreshStore, refreshToken, { ttlDays: refreshTtlDays });
      const user = await users.findById(rotated.userId);
      if (!user) throw new AuthError('INVALID_REFRESH_TOKEN');
      const accessToken = signAccessToken({ sub: user.id, role: user.role || 'user', email: user.email }, secret, { expiresInSec: accessTtlSec, issuer });
      return { user: publicUser(user), accessToken, refreshToken: rotated.token, tokenType: 'Bearer', expiresIn: accessTtlSec };
    },
    async logout(refreshToken) { if (refreshToken) await refreshStore.revoke(sha256(refreshToken)); },
    authenticate(accessToken) { return verifyAccessToken(accessToken, secret, { issuer }); },
    async requestOtp(email) { // caller emails the otp; store hash+expiry on user record
      const otp = generateOtp(6);
      return { otp, otpHash: hashOtp(otp, secret), expiresAt: new Date(Date.now() + 10 * 60e3), email: normalizeEmail(email) };
    },
    verifyOtpCode(otp, otpHash) { return verifyOtp(otp, otpHash, secret); },
  };
}
export function publicUser(user) { if (!user) return null; const { passwordHash, otpHash, resetTokenHash, resetTokenExpiresAt, verificationTokenHash, ...rest } = user; return rest; }

// In-memory stores for dev/tests (replace with Prisma/Postgres in production)
export function createMemoryStores() {
  const usersByEmail = new Map(), usersById = new Map(), refresh = new Map();
  let seq = 1;
  return {
    users: {
      async findByEmail(email) { return usersByEmail.get(email) || null; },
      async findById(id) { return usersById.get(id) || null; },
      async create(data) { const user = { id: String(seq++), createdAt: new Date(), ...data }; usersByEmail.set(user.email, user); usersById.set(user.id, user); return user; },
      async update(id, patch) { const u = usersById.get(id); Object.assign(u, patch); return u; },
    },
    refreshStore: {
      async save(r) { refresh.set(r.tokenHash, { ...r }); },
      async findByHash(h) { return refresh.get(h) || null; },
      async markUsed(h) { const r = refresh.get(h); if (r) r.usedAt = new Date(); },
      async revoke(h) { refresh.delete(h); },
      async revokeFamily(fid) { for (const [h, r] of refresh) if (r.familyId === fid) refresh.delete(h); },
    },
  };
}
