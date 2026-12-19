# @tomide/authkit

One auth library for every signup/login you build — FundlyNG, client work, side projects. Zero dependencies, Node `crypto` only. Bring your own database (Prisma/Postgres/Mongo) via two small store interfaces.

## What it covers
- **Signup/login** service: email normalisation + validation, password policy, duplicate check, login rate limiting (5 / 15 min), no user-enumeration errors
- **Password hashing**: scrypt (OWASP params), timing-safe verify
- **Access tokens**: HS256 JWT, 15-min default
- **Refresh tokens**: rotating, hashed at rest (SHA-256), **reuse detection revokes the whole token family**, logout revocation
- **OTP** (email/SMS codes): 6-digit, HMAC-hashed, 10-min expiry shape
- **Magic links**: token + hash pair
- **Cookies**: HttpOnly/Secure/SameSite session cookie helpers + parser
- **RBAC**: `hasRole` / `requireRole`
- **Rate limiter**: in-memory (swap Redis in prod)

## Quick start
```js
import { createAuthService, createMemoryStores } from '@tomide/authkit';

// dev/tests
const { users, refreshStore } = createMemoryStores();
const auth = createAuthService({ users, refreshStore, secret: process.env.AUTH_SECRET }); // >= 32 chars

const { user, accessToken, refreshToken } = await auth.signup({ email, password, name });
const session = await auth.login({ email, password });
const fresh = await auth.refresh(refreshToken);      // rotates; old token reuse = family revoked
await auth.logout(refreshToken);
const claims = auth.authenticate(accessToken);       // { sub, role, email, exp }
```

## Production stores (Prisma sketch)
```prisma
model User { id String @id @default(cuid()) email String @unique passwordHash String role String @default("user") }
model RefreshToken { tokenHash String @id userId String familyId String expiresAt DateTime usedAt DateTime? }
```
Implement `users: { findByEmail, findById, create, update }` and
`refreshStore: { save, findByHash, markUsed, revoke, revokeFamily }` — see `createMemoryStores()` for the exact shapes.

## Next.js route example
```ts
// app/api/auth/login/route.ts
import { NextResponse } from 'next/server';
import { sessionCookie } from '@tomide/authkit';
export async function POST(req: Request) {
  const { email, password } = await req.json();
  try {
    const { user, accessToken, refreshToken } = await auth.login({ email, password });
    const res = NextResponse.json({ user, accessToken });
    res.headers.set('Set-Cookie', sessionCookie('refresh_token', refreshToken));
    return res;
  } catch (e: any) {
    return NextResponse.json({ error: e.code }, { status: e.code === 'RATE_LIMITED' ? 429 : 401 });
  }
}
```
Protect routes: read `Authorization: Bearer <accessToken>`, `auth.authenticate(token)`, then `requireRole(claims, 'admin')` where needed.

## Security notes
- Never store raw refresh/OTP/magic tokens — only hashes (the library returns both; persist the hash).
- `AUTH_SECRET` from env, 32+ random chars; rotate = all access tokens invalid.
- Access token short-lived (15m) + refresh rotation is the security model; don't lengthen access TTL.
- Add email verification + password reset with `createMagicToken()` / OTP helpers; send via Resend/SendGrid.
- OAuth (Google) and 2FA/TOTP are v2 — interface stays the same, add providers beside `login()`.

## Structure / install
```
authkit/ package.json  README.md  src/index.js  src/index.d.ts  test/auth.test.js
         examples/prisma-stores.ts  examples/express-auth.ts  examples/nextjs-auth.md
```
Local: `npm install ../authkit` · GitHub (after push): `npm install github:k33ngTomide/authkit` · npm (after publish, scope = your npm username): `npm install @tomide/authkit`.
Copy-paste wiring: `examples/prisma-stores.ts` (stores + schema), `examples/express-auth.ts` (signup/login/refresh/logout + requireAuth), `examples/nextjs-auth.md` (App Router + React Native notes).

## Test
`npm test` — 6 tests: hashing, JWT, OTP, cookies/RBAC, full signup→login→refresh→reuse→logout flow, signup role-escalation guard.
