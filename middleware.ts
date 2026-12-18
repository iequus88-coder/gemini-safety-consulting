import { NextRequest, NextResponse } from 'next/server';

const SESSION_COOKIE_NAME = 'sct_session';

const HONEYPOT_PATHS = [
  '/wp-admin',
  '/wp-login.php',
  '/.env',
  '/.git',
  '/phpmyadmin',
  '/xmlrpc.php',
  '/config.php',
];

// 3-3단계 인증 → 4단계 → 5단계(최초 1회 직원 등록) 및 비상 게이트 공개 경로 전면 허용
const PUBLIC_EXACT_PATHS = new Set([
  '/login',
  '/gate',
  '/register',
  '/onboarding',
  '/index.html',
  '/favicon.ico',
]);

const PUBLIC_PREFIX_PATHS = [
  '/api/auth/',
  '/api/sync/emergency-key',
  '/api/cron/keep-alive',
  '/api/gate-check',
  '/_next/',
  '/images/',
];

const RATE_WINDOW_MS = 60_000;
const RATE_MAX_REQ = 60;
const rateLimitMap = new Map<string, { count: number; resetAt: number }>();

function getClientIp(req: NextRequest): string {
  const xff = req.headers.get('x-forwarded-for');
  if (xff) return xff.split(',')[0].trim();
  return req.headers.get('x-real-ip') || 'unknown';
}

function checkRateLimit(ip: string): { allowed: boolean; retryAfterSec: number } {
  const now = Date.now();
  if (rateLimitMap.size > 5000) {
    for (const [k, v] of rateLimitMap.entries()) {
      if (now > v.resetAt) rateLimitMap.delete(k);
    }
  }
  const entry = rateLimitMap.get(ip);
  if (!entry || now > entry.resetAt) {
    rateLimitMap.set(ip, { count: 1, resetAt: now + RATE_WINDOW_MS });
    return { allowed: true, retryAfterSec: 0 };
  }
  entry.count += 1;
  if (entry.count > RATE_MAX_REQ) {
    return {
      allowed: false,
      retryAfterSec: Math.max(1, Math.ceil((entry.resetAt - now) / 1000)),
    };
  }
  return { allowed: true, retryAfterSec: 0 };
}

function isAllowedOrigin(origin: string | null, reqOrigin: string): boolean {
  if (!origin) return true;
  if (origin === reqOrigin) return true;

  const allowed = new Set<string>([
    'https://ijk6036.com',
    'https://www.ijk6036.com',
    'https://app.ijk6036.com',
  ]);
  const mainAppUrl = (process.env.NEXT_PUBLIC_MAIN_APP_URL || '').trim().replace(/\/+$/, '');
  if (mainAppUrl) allowed.add(mainAppUrl);

  if (allowed.has(origin)) return true;
  if (origin.endsWith('.vercel.app') && origin.startsWith('https://')) return true;
  if (process.env.NODE_ENV !== 'production' && origin.startsWith('http://localhost:')) return true;
  return false;
}

function applySecurityHeaders(res: NextResponse): NextResponse {
  res.headers.set('X-Content-Type-Options', 'nosniff');
  res.headers.set('X-Frame-Options', 'SAMEORIGIN');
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
      "frame-src 'self'",
      "frame-ancestors 'self'",
      "base-uri 'self'",
      "form-action 'self'",
    ].join('; ')
  );
  return res;
}

function isPublicPath(pathname: string): boolean {
  if (PUBLIC_EXACT_PATHS.has(pathname)) return true;
  return PUBLIC_PREFIX_PATHS.some((prefix) => pathname.startsWith(prefix));
}

export function middleware(req: NextRequest): NextResponse {
  const { pathname } = req.nextUrl;
  const lowerPath = pathname.toLowerCase();

  // 1. 정적 에셋 통과
  if (
    pathname.startsWith('/_next/static') ||
    pathname.startsWith('/_next/image') ||
    pathname === '/favicon.ico'
  ) {
    return NextResponse.next();
  }

  // 2. Honeypot 경로 차단
  if (HONEYPOT_PATHS.some((p) => lowerPath.startsWith(p))) {
    return applySecurityHeaders(
      NextResponse.json({ ok: false, error: 'FORBIDDEN' }, { status: 403 })
    );
  }

  // 3. IP 기반 Rate-Limit 검사
  const isInternalWebhook =
    pathname.startsWith('/api/cron/keep-alive') ||
    pathname.startsWith('/api/sync/emergency-key');
  if (!isInternalWebhook) {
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
  }

  // 4. API Origin 검증
  if (pathname.startsWith('/api/') && !isInternalWebhook) {
    const origin = req.headers.get('origin');
    if (!isAllowedOrigin(origin, req.nextUrl.origin)) {
      return applySecurityHeaders(
        NextResponse.json({ ok: false, error: 'FORBIDDEN_ORIGIN' }, { status: 403 })
      );
    }
  }

  // 5. 공개 경로 허용
  if (isPublicPath(pathname)) {
    return applySecurityHeaders(NextResponse.next());
  }

  // 6. 세션 쿠키 검증 — 미인증 시 만료 프리뷰 주소가 아닌 현재 도메인 /login으로 안전 이동
  const sessionToken = req.cookies.get(SESSION_COOKIE_NAME)?.value;
  if (!sessionToken) {
    if (pathname.startsWith('/api/')) {
      return applySecurityHeaders(
        NextResponse.json({ ok: false, error: 'UNAUTHORIZED' }, { status: 401 })
      );
    }
    const loginUrl = new URL('/login', req.url);
    return applySecurityHeaders(NextResponse.redirect(loginUrl));
  }

  return applySecurityHeaders(NextResponse.next());
}

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'],
};
