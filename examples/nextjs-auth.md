# Next.js (App Router) wiring

Install: `npm install ../authkit` (local) · `npm install github:k33ngTomide/authkit` (after GitHub push) · `npm install @tomide/authkit` (after npm publish; scope must match your npm username).

1. Copy `prisma-stores.ts` to `lib/auth.ts`, add the Prisma models in its header, run `npx prisma migrate dev`.
2. Set `AUTH_SECRET` (32+ random chars) in `.env` — never commit it.
3. Routes — one file each under `app/api/auth/`:

```ts
// app/api/auth/login/route.ts  (signup/refresh/logout follow the same shape)
import { NextResponse } from 'next/server';
import { sessionCookie, parseCookies } from '@tomide/authkit';
import { auth } from '@/lib/auth';

export async function POST(req: Request) {
  try {
    const { user, accessToken, refreshToken } = await auth.login(await req.json());
    const res = NextResponse.json({ user, accessToken });
    res.headers.set('Set-Cookie', sessionCookie('refresh_token', refreshToken));
    return res;
  } catch (e: any) {
    return NextResponse.json({ error: e.code }, { status: e.code === 'RATE_LIMITED' ? 429 : 401 });
  }
}
// refresh: token = parseCookies(req.headers.get('cookie') ?? '').refresh_token; await auth.refresh(token)
// logout:  await auth.logout(token); set clearCookie('refresh_token')
```

4. Protect server code: `const claims = auth.authenticate(bearerToken)` then `requireRole(claims, 'admin')`.
5. React Native: no cookies — store the refresh token in SecureStore/Keychain, send access token as `Authorization: Bearer …`, call `/refresh` on 401 once, then retry.
