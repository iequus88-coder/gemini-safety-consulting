import { NextRequest, NextResponse } from 'next/server';
import { query, withTransaction } from '@/lib/db';
import crypto from 'crypto';

export const runtime = 'nodejs';

const HONEYPOT_PATHS = [
  '/wp-admin',
  '/wp-login.php',
  '/.env',
  '/.git',
  '/phpmyadmin',
  '/xmlrpc.php',
  '/config.php',
];

const ALLOWED_TARGET_STEPS = new Set(['STEP_1', 'STEP_2', 'STEP_3', 'STEP_4', 'STEP_5']);
const SESSION_COOKIE_NAME = 'sct_session';

const rateLimitMap = new Map<string, { count: number; resetAt: number }>();
const RATE_WINDOW_MS = 60_000;
const RATE_MAX_REQ = 60;

function getClientIp(req: NextRequest): string {
  const xff = req.headers.get('x-forwarded-for');
  if (xff) return xff.split(',')[0].trim();
  return req.headers.get('x-real-ip') || 'unknown';
}

function checkRateLimit(ip: string): { allowed: boolean; retryAfterSec: number } {
  const now = Date.now();
  const entry = rateLimitMap.get(ip);

  if (!entry || now > entry.resetAt) {
    rateLimitMap.set(ip, { count: 1, resetAt: now + RATE_WINDOW_MS });
    return { allowed: true, retryAfterSec: 0 };
  }

  entry.count += 1;
  if (entry.count > RATE_MAX_REQ) {
    return { allowed: false, retryAfterSec: Math.max(1, Math.ceil((entry.resetAt - now) / 1000)) };
  }
  return { allowed: true, retryAfterSec: 0 };
}

function sanitizeTargetStep(rawStep: unknown): string {
  if (typeof rawStep !== 'string') return 'STEP_1';
  const normalized = rawStep.trim().toUpperCase();
  return ALLOWED_TARGET_STEPS.has(normalized) ? normalized : 'STEP_1';
}

function applySecurityHeaders(res: NextResponse): NextResponse {
  res.headers.set('X-Content-Type-Options', 'nosniff');
  res.headers.set('X-Frame-Options', 'DENY');
  res.headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.headers.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.headers.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains; preload');
  res.headers.set(
    'Content-Security-Policy',
    [
      "default-src 'self'",
      "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com",
      "style-src 'self' 'unsafe-inline'",
      "img-src 'self' data: blob:",
      "font-src 'self' data:",
      "connect-src 'self' https://generativelanguage.googleapis.com",
      "frame-ancestors 'none'",
      "base-uri 'self'",
      "form-action 'self'",
    ].join('; ')
  );
  return res;
}

export async function proxy(req: NextRequest): Promise<NextResponse> {
  const { pathname, searchParams } = new URL(req.url);
  const lowerPath = pathname.toLowerCase();

  // 1. Honeypot 경로 즉시 차단
  if (HONEYPOT_PATHS.some((p) => lowerPath.startsWith(p))) {
    return applySecurityHeaders(NextResponse.json({ ok: false, error: 'FORBIDDEN' }, { status: 403 }));
  }

  // 2. IP 기반 Rate-Limit 검사
  const ip = getClientIp(req);
  const limit = checkRateLimit(ip);
  if (!limit.allowed) {
    const res = NextResponse.json(
      { ok: false, error: 'TOO_MANY_REQUESTS', retryAfterSec: limit.retryAfterSec },
      { status: 429 }
    );
    res.headers.set('Retry-After', String(limit.retryAfterSec));
    return applySecurityHeaders(res);
  }

  // 3. 웨일(Whale) -> 크롬(Chrome) 1회용 Handoff 토큰 안전 이관
  const handoffToken = searchParams.get('handoff');
  if (handoffToken) {
    try {
      const tokenHash = crypto.createHash('sha256').update(handoffToken).digest('hex');

      const validSession = await withTransaction(async (client) => {
        const res = await client.query(
          `SELECT id, subscription_id, user_id, target_step, expires_at, used_at
           FROM public.handoff_tokens
           WHERE token_hash = $1 FOR UPDATE`,
          [tokenHash]
        );

        if (res.rows.length === 0) throw new Error('INVALID_TOKEN');
        const tokenData = res.rows[0];
        if (tokenData.used_at !== null) throw new Error('TOKEN_ALREADY_USED');
        if (new Date(tokenData.expires_at) < new Date()) throw new Error('TOKEN_EXPIRED');

        await client.query('UPDATE public.handoff_tokens SET used_at = NOW() WHERE id = $1', [tokenData.id]);

        return {
          subscriptionId: tokenData.subscription_id,
          userId: tokenData.user_id,
          targetStep: sanitizeTargetStep(tokenData.target_step),
        };
      });

      const rawSessionToken = crypto.randomBytes(32).toString('hex');
      const sessionTokenHash = crypto.createHash('sha256').update(rawSessionToken).digest('hex');
      const sessionExpiresAt = new Date(Date.now() + 30 * 60 * 1000);

      await query(
        `INSERT INTO public.sessions (session_token_hash, subscription_id, user_id, user_agent, expires_at)
         VALUES ($1, $2, $3, $4, $5)`,
        [
          sessionTokenHash,
          validSession.subscriptionId,
          validSession.userId,
          req.headers.get('user-agent') || 'Chrome Handoff Agent',
          sessionExpiresAt,
        ]
      );

      const safeRedirectUrl = new URL('/index.html', req.url);
      safeRedirectUrl.searchParams.set('step', validSession.targetStep);

      const response = NextResponse.redirect(safeRedirectUrl, 307);
      response.cookies.set(SESSION_COOKIE_NAME, rawSessionToken, {
        httpOnly: true,
        secure: true,
        sameSite: 'lax',
        expires: sessionExpiresAt,
        path: '/',
      });
      return applySecurityHeaders(response);
    } catch (err) {
      console.error('[SCT-PROXY-HANDOFF]:', err instanceof Error ? err.message : err);
      const fallbackUrl = new URL('/index.html', req.url);
      fallbackUrl.searchParams.set('step', 'STEP_1');
      return applySecurityHeaders(NextResponse.redirect(fallbackUrl, 302));
    }
  }

  return applySecurityHeaders(NextResponse.next());
}

export const middleware = proxy;

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'],
};
