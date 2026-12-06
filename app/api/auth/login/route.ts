import { NextRequest, NextResponse } from 'next/server';
import { cookies } from 'next/headers';
import crypto from 'crypto';
import { query, timingSafeEqualStr } from '@/lib/db';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const SESSION_COOKIE_NAME = 'sct_session';
const SESSION_IDLE_MS = 30 * 60 * 1000; // 30분 유휴 만료
const PIN_MAX_ATTEMPTS = 5;
const PIN_LOCK_MINUTES = 30;

function ensureDbEnv(): void {
  if (!process.env.POSTGRES_URL && process.env.DATABASE_URL) {
    process.env.POSTGRES_URL = process.env.DATABASE_URL;
  }
}

/**
 * 1차 PASS Code_v110_5H_MAIN.gs와 100% 동일한 순수 SHA-256 (콜론/페퍼 없음)
 */
function sha256Hex(raw: string): string {
  return crypto.createHash('sha256').update(raw.trim(), 'utf8').digest('hex');
}

function normalizePhone8(raw: unknown): string {
  const digits = String(raw || '').replace(/\D/g, '');
  if (digits.length === 11 && digits.startsWith('010')) {
    return digits.slice(3);
  }
  if (digits.length === 8) {
    return digits;
  }
  return '';
}

/**
 * 보안 보완: 비상 인증 키 상태는 ACTIVE 화이트리스트만 허용
 */
function isEmergencyStatusActive(status: unknown): boolean {
  return String(status || '').trim().toUpperCase() === 'ACTIVE';
}

function buildCookieOptions(req: NextRequest, expiresAt: Date) {
  const rawHost = req.headers.get('x-forwarded-host') || req.headers.get('host') || '';
  const hostname = rawHost.split(':')[0].toLowerCase();
  const isIjkDomain = hostname === 'ijk6036.com' || hostname.endsWith('.ijk6036.com');

  return {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax' as const,
    path: '/',
    expires: expiresAt,
    ...(isIjkDomain ? { domain: '.ijk6036.com' } : {}),
  };
}

interface CandidateRow {
  user_id: string | number;
  subscription_id: string | number;
  login_phone8: string;
  user_label: string;
  pin_hash: string | null;
  auth_origin: string | null;
  is_active: boolean;
  pin_fail_count: number;
  pin_locked_until: string | null;
  rep_email: string;
  company_name: string;
  plan_tier: string;
  sub_status: string;
  quota_total: number;
  quota_used: number;
  max_users: number;
  start_date: string | null;
  expires_at: string;
  emergency_key_status: string | null;
  emergency_key_expires_at: string | null;
}

/**
 * GET /api/auth/login
 * - HttpOnly 쿠키(sct_session) 기반 현재 활성 세션 조회 및 30분 슬라이딩 연장
 */
export async function GET(req: NextRequest) {
  ensureDbEnv();

  try {
    const cookieStore = await cookies();
    const rawToken = cookieStore.get(SESSION_COOKIE_NAME)?.value?.trim();
    if (!rawToken || !/^[a-f0-9]{64}$/i.test(rawToken)) {
      return NextResponse.json({ ok: false, authenticated: false }, { status: 401 });
    }

    const sessionTokenHash = sha256Hex(rawToken);
    const res = await query<{
      session_id: string | number;
      subscription_id: string | number;
      user_id: string | number;
      session_expires_at: string;
      login_phone8: string;
      user_label: string;
      auth_origin: string | null;
      is_active: boolean;
      rep_email: string;
      company_name: string;
      plan_tier: string;
      sub_status: string;
      quota_total: number;
      quota_used: number;
      max_users: number;
      start_date: string | null;
      expires_at: string;
      emergency_key_status: string | null;
      emergency_key_expires_at: string | null;
    }>(
      `SELECT
        se.id AS session_id,
        se.subscription_id,
        se.user_id,
        se.expires_at AS session_expires_at,
        u.login_phone8,
        u.user_label,
        u.auth_origin,
        u.is_active,
        s.rep_email,
        s.company_name,
        s.plan_tier,
        s.status AS sub_status,
        s.quota_total,
        s.quota_used,
        s.max_users,
        s.start_date,
        s.expires_at,
        s.emergency_key_status,
        s.emergency_key_expires_at
      FROM public.sessions se
      INNER JOIN public.users u ON u.id = se.user_id
      INNER JOIN public.subscriptions s ON s.id = se.subscription_id
      WHERE se.session_token_hash = $1
        AND se.expires_at > NOW()
      LIMIT 1`,
      [sessionTokenHash]
    );

    if (res.rows.length === 0) {
      return NextResponse.json({ ok: false, authenticated: false }, { status: 401 });
    }

    const row = res.rows[0];
    const now = new Date();
    if (
      !row.is_active ||
      row.sub_status !== 'ACTIVE' ||
      (row.start_date && new Date(row.start_date) > now) ||
      new Date(row.expires_at) <= now
    ) {
      await query('DELETE FROM public.sessions WHERE id = $1', [row.session_id]);
      return NextResponse.json(
        { ok: false, authenticated: false, error: 'SUBSCRIPTION_OR_USER_INACTIVE' },
        { status: 401 }
      );
    }

    // 보안 보완: EMERGENCY 세션은 비상키 ACTIVE 화이트리스트 및 만료 시각 재검증
    if (
      row.auth_origin === 'EMERGENCY' &&
      (!isEmergencyStatusActive(row.emergency_key_status) ||
        !row.emergency_key_expires_at ||
        new Date(row.emergency_key_expires_at) <= now)
    ) {
      await query('DELETE FROM public.sessions WHERE id = $1', [row.session_id]);
      return NextResponse.json(
        { ok: false, authenticated: false, error: 'EMERGENCY_KEY_INACTIVE' },
        { status: 401 }
      );
    }

    const nextExpires = new Date(Date.now() + SESSION_IDLE_MS);
    await Promise.all([
      query('UPDATE public.sessions SET expires_at = $1 WHERE id = $2', [nextExpires, row.session_id]),
      query('UPDATE public.users SET last_active_at = NOW() WHERE id = $1', [row.user_id]),
    ]);

    const quotaTotal = Number(row.quota_total ?? 0);
    const quotaUsed = Number(row.quota_used ?? 0);
    const quotaRemaining = Math.max(0, quotaTotal - quotaUsed);
    const isMaster = row.plan_tier === 'ADMIN' || row.rep_email === 'admin@sct.local';

    const response = NextResponse.json({
      ok: true,
      authenticated: true,
      user: {
        id: row.user_id,
        subscription_id: row.subscription_id,
        user_label: row.user_label,
        login_phone8: row.login_phone8,
        auth_origin: row.auth_origin === 'EMERGENCY' ? 'EMERGENCY' : 'NORMAL',
      },
      subscription: {
        id: row.subscription_id,
        rep_email: row.rep_email,
        company_name: row.company_name,
        plan_tier: row.plan_tier,
        status: row.sub_status,
        expires_at: row.expires_at,
        quota_total: quotaTotal,
        quota_used: quotaUsed,
        quota_remaining: quotaRemaining,
        max_users: Number(row.max_users ?? 2),
        is_master: isMaster,
      },
    });

    response.cookies.set(SESSION_COOKIE_NAME, rawToken, buildCookieOptions(req, nextExpires));
    return response;
  } catch (err) {
    const message = err instanceof Error ? err.message : 'SESSION_CHECK_FAILED';
    console.error('[SCT-AUTH-GET]:', message);
    return NextResponse.json({ ok: false, error: 'SESSION_CHECK_FAILED', message }, { status: 500 });
  }
}

/**
 * POST /api/auth/login
 * - mode === 'LOGOUT': 서버 세션 삭제 + 쿠키 만료
 * - 기본(LOGIN): 010 제외 8자리(login_phone8) + 개인 자율 비밀번호 검증 (pin_hash 단일화)
 *   (TRIAL 만료 후 유료 재가입 등 동일 번호 복수 행 시 활성 최신 구독 우선 정렬)
 */
export async function POST(req: NextRequest) {
  ensureDbEnv();

  try {
    const body = await req.json();
    const mode = String(body?.mode || 'LOGIN').trim().toUpperCase();

    // 1. 로그아웃 처리
    if (mode === 'LOGOUT') {
      const cookieStore = await cookies();
      const rawToken = cookieStore.get(SESSION_COOKIE_NAME)?.value?.trim();
      if (rawToken) {
        const sessionTokenHash = sha256Hex(rawToken);
        await query('DELETE FROM public.sessions WHERE session_token_hash = $1', [sessionTokenHash]).catch(
          () => null
        );
      }

      const res = NextResponse.json({ ok: true, loggedOut: true });
      const past = new Date(0);
      res.cookies.set(SESSION_COOKIE_NAME, '', buildCookieOptions(req, past));
      // 호스트 전용 쿠키가 남아 있을 경우도 함께 만료
      res.cookies.set(SESSION_COOKIE_NAME, '', {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'lax',
        path: '/',
        expires: past,
      });
      return res;
    }

    // 2. 일상 재방문 간편 로그인 (010 제외 8자리 + 자율 비밀번호)
    const loginPhone8 = normalizePhone8(body?.login_phone8 ?? body?.phone8 ?? body?.phone);
    const rawPassword = String(body?.password ?? body?.pin ?? '').trim();

    if (!loginPhone8) {
      return NextResponse.json(
        { ok: false, code: 'INVALID_PHONE8', message: '010을 제외한 휴대폰 뒤 8자리 숫자를 입력해 주세요.' },
        { status: 400 }
      );
    }
    if (rawPassword.length < 4) {
      return NextResponse.json(
        { ok: false, code: 'INVALID_PASSWORD', message: '비밀번호(4자 이상)를 입력해 주세요.' },
        { status: 400 }
      );
    }

    // Blocker 1 조치: 구 비밀번호 컬럼 제거 -> u.pin_hash 단일화
    // 동일 login_phone8 복수 행(TRIAL 만료 후 유료 재가입 등) 지원: 활성 최신 구독 우선 정렬
    const candidateRes = await query<CandidateRow>(
      `SELECT
        u.id AS user_id,
        u.subscription_id,
        u.login_phone8,
        u.user_label,
        u.pin_hash,
        u.auth_origin,
        u.is_active,
        u.pin_fail_count,
        u.pin_locked_until,
        s.rep_email,
        s.company_name,
        s.plan_tier,
        s.status AS sub_status,
        s.quota_total,
        s.quota_used,
        s.max_users,
        s.start_date,
        s.expires_at,
        s.emergency_key_status,
        s.emergency_key_expires_at
      FROM public.users u
      INNER JOIN public.subscriptions s ON s.id = u.subscription_id
      WHERE u.login_phone8 = $1
      ORDER BY
        CASE WHEN s.status = 'ACTIVE' AND s.expires_at > NOW() AND u.is_active = true THEN 0 ELSE 1 END ASC,
        CASE s.plan_tier
          WHEN 'ADMIN' THEN 0
          WHEN 'ULTRA' THEN 1
          WHEN 'PRO' THEN 2
          WHEN 'STANDARD' THEN 3
          ELSE 4
        END ASC,
        s.expires_at DESC,
        u.id DESC
      LIMIT 10`,
      [loginPhone8]
    );

    if (candidateRes.rows.length === 0) {
      return NextResponse.json(
        {
          ok: false,
          code: 'USER_NOT_FOUND',
          message: '등록된 휴대폰 번호가 없어요. 최초 방문이라면 [최초 1회 직원 등록]을 먼저 진행해 주세요.',
        },
        { status: 401 }
      );
    }

    const nowMs = Date.now();
    const activeCandidates = candidateRes.rows.filter(
      (r) => r.is_active && r.sub_status === 'ACTIVE' && new Date(r.expires_at).getTime() > nowMs
    );

    if (activeCandidates.length === 0) {
      const top = candidateRes.rows[0];
      if (!top.is_active) {
        return NextResponse.json(
          { ok: false, code: 'USER_DEACTIVATED', message: '비활성 처리된 계정이에요. 회사 관리자에게 문의해 주세요.' },
          { status: 403 }
        );
      }
      if (top.sub_status !== 'ACTIVE') {
        return NextResponse.json(
          { ok: false, code: `SUBSCRIPTION_${top.sub_status}`, message: `현재 구독 상태(${top.sub_status})에서는 이용할 수 없어요.` },
          { status: 403 }
        );
      }
      return NextResponse.json(
        { ok: false, code: 'SUBSCRIPTION_EXPIRED', message: '구독 기간이 만료되었어요. 갱신 후 다시 이용해 주세요.' },
        { status: 403 }
      );
    }

    const inputHash = sha256Hex(rawPassword);

    // 잠금 확인 및 비밀번호 일치 행 탐색 (최우선 활성 구독부터 순차 대조)
    let matchedRow: CandidateRow | null = null;
    for (const row of activeCandidates) {
      if (row.pin_locked_until && new Date(row.pin_locked_until).getTime() > nowMs) {
        return NextResponse.json(
          {
            ok: false,
            code: 'ACCOUNT_LOCKED',
            message: '비밀번호 5회 오류로 30분간 잠금 상태예요. 잠시 후 다시 시도해 주세요.',
            lockedUntil: row.pin_locked_until,
          },
          { status: 423 }
        );
      }
      if (row.pin_hash && timingSafeEqualStr(inputHash, row.pin_hash)) {
        matchedRow = row;
        break;
      }
    }

    if (!matchedRow) {
      const primary = activeCandidates[0];
      const nextFail = Number(primary.pin_fail_count || 0) + 1;
      const shouldLock = nextFail >= PIN_MAX_ATTEMPTS;
      const lockUntil = shouldLock ? new Date(Date.now() + PIN_LOCK_MINUTES * 60 * 1000) : null;

      await query(
        `UPDATE public.users
        SET pin_fail_count = $1, pin_locked_until = $2
        WHERE id = $3`,
        [nextFail, lockUntil, primary.user_id]
      );

      return NextResponse.json(
        {
          ok: false,
          code: shouldLock ? 'ACCOUNT_LOCKED' : 'INVALID_PASSWORD',
          message: shouldLock
            ? '비밀번호 5회 오류로 30분간 잠금 처리되었어요.'
            : `비밀번호가 일치하지 않아요. (${nextFail}/${PIN_MAX_ATTEMPTS})`,
          ...(lockUntil ? { lockedUntil: lockUntil.toISOString() } : {}),
        },
        { status: shouldLock ? 423 : 401 }
      );
    }

    // 시작일 미도래 검증
    if (matchedRow.start_date && new Date(matchedRow.start_date).getTime() > nowMs) {
      return NextResponse.json(
        { ok: false, code: 'SUBSCRIPTION_NOT_STARTED', message: '구독 이용 시작일이 아직 도래하지 않았어요.' },
        { status: 403 }
      );
    }

    // 보안 보완: EMERGENCY 계정은 비상키 ACTIVE 화이트리스트 및 만료 시각 검증
    if (matchedRow.auth_origin === 'EMERGENCY') {
      if (!isEmergencyStatusActive(matchedRow.emergency_key_status)) {
        return NextResponse.json(
          {
            ok: false,
            code: 'EMERGENCY_KEY_INACTIVE',
            message: '비상 인증 키가 활성(ACTIVE) 상태가 아니에요. 정식 라이선스 키로 재등록하거나 관리자에게 문의해 주세요.',
          },
          { status: 403 }
        );
      }
      if (!matchedRow.emergency_key_expires_at || new Date(matchedRow.emergency_key_expires_at).getTime() <= nowMs) {
        return NextResponse.json(
          {
            ok: false,
            code: 'EMERGENCY_KEY_EXPIRED',
            message: '비상 인증 키의 유효기간이 만료되었어요. 관리자에게 갱신 또는 정식 전환을 요청해 주세요.',
          },
          { status: 403 }
        );
      }
    }

    // 실패 카운트 초기화 및 서버 세션 발급 (실제 sessions 컬럼: session_token_hash)
    const rawSessionToken = crypto.randomBytes(32).toString('hex');
    const sessionTokenHash = sha256Hex(rawSessionToken);
    const sessionExpiresAt = new Date(Date.now() + SESSION_IDLE_MS);

    await Promise.all([
      query(
        `UPDATE public.users
        SET pin_fail_count = 0, pin_locked_until = NULL, last_active_at = NOW()
        WHERE id = $1`,
        [matchedRow.user_id]
      ),
      query(
        `INSERT INTO public.sessions (session_token_hash, subscription_id, user_id, user_agent, expires_at)
        VALUES ($1, $2, $3, $4, $5)`,
        [
          sessionTokenHash,
          matchedRow.subscription_id,
          matchedRow.user_id,
          (req.headers.get('user-agent') || 'SCT Web Client').slice(0, 250),
          sessionExpiresAt,
        ]
      ),
    ]);

    const quotaTotal = Number(matchedRow.quota_total ?? 0);
    const quotaUsed = Number(matchedRow.quota_used ?? 0);
    const quotaRemaining = Math.max(0, quotaTotal - quotaUsed);
    const isMaster = matchedRow.plan_tier === 'ADMIN' || matchedRow.rep_email === 'admin@sct.local';

    const response = NextResponse.json({
      ok: true,
      nextRoute: '/',
      user: {
        id: matchedRow.user_id,
        subscription_id: matchedRow.subscription_id,
        user_label: matchedRow.user_label,
        login_phone8: matchedRow.login_phone8,
        auth_origin: matchedRow.auth_origin === 'EMERGENCY' ? 'EMERGENCY' : 'NORMAL',
      },
      subscription: {
        id: matchedRow.subscription_id,
        rep_email: matchedRow.rep_email,
        company_name: matchedRow.company_name,
        plan_tier: matchedRow.plan_tier,
        status: matchedRow.sub_status,
        expires_at: matchedRow.expires_at,
        quota_total: quotaTotal,
        quota_used: quotaUsed,
        quota_remaining: quotaRemaining,
        max_users: Number(matchedRow.max_users ?? 2),
        is_master: isMaster,
      },
    });

    response.cookies.set(SESSION_COOKIE_NAME, rawSessionToken, buildCookieOptions(req, sessionExpiresAt));
    return response;
  } catch (err) {
    const message = err instanceof Error ? err.message : 'LOGIN_SERVER_ERROR';
    console.error('[SCT-AUTH-LOGIN]:', message);
    return NextResponse.json({ ok: false, code: 'LOGIN_SERVER_ERROR', message }, { status: 500 });
  }
}
