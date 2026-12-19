// Copy into your app (e.g. lib/auth.ts). Requires: npm install @tomide/authkit
// Prisma schema:
//   model User { id String @id @default(cuid()) email String @unique name String? passwordHash String role String @default("user") createdAt DateTime @default(now()) refreshTokens RefreshToken[] }
//   model RefreshToken { tokenHash String @id userId String familyId String expiresAt DateTime usedAt DateTime? user User @relation(fields: [userId], references: [id], onDelete: Cascade) @@index([familyId]) }
import { createAuthService } from '@tomide/authkit';
import { prisma } from './prisma'; // your PrismaClient singleton

export const auth = createAuthService({
  secret: process.env.AUTH_SECRET!, // 32+ chars, from env only
  users: {
    findByEmail: (email: string) => prisma.user.findUnique({ where: { email } }),
    findById: (id: string) => prisma.user.findUnique({ where: { id } }),
    create: (data: any) => prisma.user.create({ data }),
    update: (id: string, patch: any) => prisma.user.update({ where: { id }, data: patch }),
  },
  refreshStore: {
    save: (r: any) => prisma.refreshToken.create({ data: r }),
    findByHash: (tokenHash: string) => prisma.refreshToken.findUnique({ where: { tokenHash } }),
    markUsed: (tokenHash: string) => prisma.refreshToken.update({ where: { tokenHash }, data: { usedAt: new Date() } }),
    revoke: (tokenHash: string) => prisma.refreshToken.deleteMany({ where: { tokenHash } }),
    revokeFamily: (familyId: string) => prisma.refreshToken.deleteMany({ where: { familyId } }),
  },
});
