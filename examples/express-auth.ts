// Express / Nest-style wiring. Copy the handlers; `auth` comes from prisma-stores.ts.
import { sessionCookie, clearCookie, parseCookies, requireRole, AuthError } from '@tomide/authkit';
import { auth } from './prisma-stores';

const status = (e: any) => e?.code === 'RATE_LIMITED' ? 429 : e?.code === 'EMAIL_TAKEN' ? 409 : e?.code === 'FORBIDDEN' ? 403 : 401;

export async function signup(req: any, res: any) {
  try {
    const { user, accessToken, refreshToken } = await auth.signup(req.body); // { email, password, name }
    res.setHeader('Set-Cookie', sessionCookie('refresh_token', refreshToken));
    res.status(201).json({ user, accessToken });
  } catch (e: any) { res.status(status(e)).json({ error: e.code || 'AUTH_FAILED' }); }
}
export async function login(req: any, res: any) {
  try {
    const { user, accessToken, refreshToken } = await auth.login(req.body);
    res.setHeader('Set-Cookie', sessionCookie('refresh_token', refreshToken));
    res.json({ user, accessToken });
  } catch (e: any) { res.status(status(e)).json({ error: e.code || 'AUTH_FAILED' }); }
}
export async function refresh(req: any, res: any) {
  try {
    const token = parseCookies(req.headers.cookie).refresh_token;
    const out = await auth.refresh(token);
    res.setHeader('Set-Cookie', sessionCookie('refresh_token', out.refreshToken));
    res.json({ user: out.user, accessToken: out.accessToken });
  } catch (e: any) { res.status(401).json({ error: e.code || 'INVALID_REFRESH_TOKEN' }); }
}
export async function logout(req: any, res: any) {
  await auth.logout(parseCookies(req.headers.cookie).refresh_token);
  res.setHeader('Set-Cookie', clearCookie('refresh_token'));
  res.status(204).end();
}
// Protect a route: app.get('/admin', requireAuth('admin'), handler)
export function requireAuth(...roles: string[]) {
  return (req: any, res: any, next: any) => {
    try {
      const claims = auth.authenticate((req.headers.authorization || '').replace(/^Bearer /, ''));
      if (roles.length) requireRole(claims, ...roles);
      req.user = claims; next();
    } catch (e: any) { res.status(e instanceof AuthError && e.code === 'FORBIDDEN' ? 403 : 401).json({ error: e.code || 'UNAUTHORIZED' }); }
  };
}
