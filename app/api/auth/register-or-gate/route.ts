import { NextRequest, NextResponse } from 'next/server';
import crypto from 'crypto';
import { query, withTransaction, timingSafeEqualStr, verifyKeyInPool } from '@/lib/db';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const SESSION_COOKIE_NAME = 'sct_session';
const SESSION_IDLE_MS = 30 * 60 * 1000;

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
  if (digits.length === 11 && digits.startsWith('010')) return digits.slice(3);
  if (digits.length === 8) return digits;
  return '';
}

/**
 * Blocker 2 조치: 이용 시작일(start_date)은 KST 00:00:00+09:00 기준으로 저장
 */
function normalizeDateStartOfDayKst(raw: unknown): string | null {
  if (!raw) return null;
  const s = String(raw).trim();
  if (!s) return null;
  if (/^\d{4}-\d{2}-\d{2}$/.test(s)) {
    return `${s}T00:00:00+09:00`;
  }
  const parsed = new Date(s);
  return Number.isNaN(parsed.getTime()) ? null : parsed.toISOString();
}

function normalizeDateEndOfDayKst(raw: unknown): string | null {
  if (!raw) return null;
  const s = String(raw).trim();
  if (!s) return null;
  if (/^\d{4}-\d{2}-\d{2}$/.test(s)) {
    return `${s}T23:59:59+09:00`;
  }
  const parsed = new Date(s);
  return Number.isNaN(parsed.getTime()) ? null : parsed.toISOString();
}

/**
 * 보안 보완: 비상 인증 키 상태는 블랙리스트가 아닌 ACTIVE 화이트리스트만 허용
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

/**
 * Pull-on-Auth: 1차 PASS Code_v110_5H_MAIN.gs의 실제 doPost 액션(pull_subscription) 호출
 */
async function pullSubscriptionFromSheet(repEmail: string): Promise<void> {
  const syncUrl = (process.env.APPS_SCRIPT_SYNC_URL || '').trim();
  const secret = (process.env.APPS_SCRIPT_SECRET || process.env.SYNC_SHARED_SECRET || '').trim();
  if (!syncUrl || !secret) return;

  try {
    const res = await fetch(syncUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-sync-secret': secret,
      },
      body: JSON.stringify({
        action: 'pull_subscription',
        secret,
        rep_email: repEmail,
      }),
      cache: 'no-store',
    });

    if (!res.ok) return;
    const data = await res.json();
    if (!data?.ok || !data?.subscription) return;

    const s = data.subscription;
    const expiresIso = normalizeDateEndOfDayKst(s.expires_at);
    // Blocker 2 조치: start_date는 00:00:00+09:00으로 정규화
    const startIso = normalizeDateStartOfDayKst(s.start_date);
    if (!expiresIso || !s.access_key_hash) return;

    const emergencyKeyHash =
      typeof s.emergency_key_hash === 'string' && s.emergency_key_hash.trim()
        ? s.emergency_key_hash.trim().toLowerCase()
        : null;
    const emergencyExpiresIso = normalizeDateEndOfDayKst(s.emergency_key_expires_at);
    const emergencyStatus =
      typeof s.emergency_key_status === 'string' && s.emergency_key_status.trim()
        ? s.emergency_key_status.trim().toUpperCase()
        : null;

    await query(
      `INSERT INTO public.subscriptions (
        rep_email, company_name, plan_tier, status, max_users,
        quota_total, quota_used, access_key_hash, start_date, expires_at,
        sheet_row_index, sheet_synced_at,
        emergency_key_hash, emergency_key_expires_at, emergency_key_status
      )
      VALUES (
        $1, $2, $3, $4, $5,
        $6, $7, $8, COALESCE($9::timestamptz, NOW()), $10::timestamptz,
        $11, NOW(),
        $12, $13::timestamptz, $14
      )
      ON CONFLICT (rep_email) DO UPDATE SET
        company_name = COALESCE(NULLIF(EXCLUDED.company_name, ''), public.subscriptions.company_name),
        plan_tier = EXCLUDED.plan_tier,
        status = EXCLUDED.status,
        max_users = EXCLUDED.max_users,
        quota_total = EXCLUDED.quota_total,
        quota_used = GREATEST(public.subscriptions.quota_used, EXCLUDED.quota_used),
        access_key_hash = EXCLUDED.access_key_hash,
        start_date = COALESCE(EXCLUDED.start_date, public.subscriptions.start_date),
        expires_at = EXCLUDED.expires_at,
        sheet_row_index = COALESCE(EXCLUDED.sheet_row_index, public.subscriptions.sheet_row_index),
        emergency_key_hash = COALESCE(EXCLUDED.emergency_key_hash, public.subscriptions.emergency_key_hash),
        emergency_key_expires_at = COALESCE(EXCLUDED.emergency_key_expires_at, public.subscriptions.emergency_key_expires_at),
        emergency_key_status = COALESCE(EXCLUDED.emergency_key_status, public.subscriptions.emergency_key_status),
        sheet_synced_at = NOW(),
        updated_at = NOW()`,
      [
        repEmail,
        String(s.company_name || '미입력 사업장').trim(),
        String(s.plan_tier || 'TRIAL').trim().toUpperCase(),
        String(s.status || 'ACTIVE').trim().toUpperCase(),
        Math.max(1, Number(s.max_users ?? 2)),
        Math.max(0, Number(s.quota_total ?? 10)),
        Math.max(0, Number(s.quota_used ?? 0)),
        String(s.access_key_hash).trim().toLowerCase(),
        startIso,
        expiresIso,
        s.row_index !== undefined && s.row_index !== null ? Number(s.row_index) : null,
        emergencyKeyHash,
        emergencyExpiresIso,
        emergencyStatus,
      ]
    );
  } catch (err) {
    console.warn('[SCT-PULL-ON-AUTH] Sheet pull skipped (DB fallback):', err instanceof Error ? err.message : err);
  }
}

export async function POST(req: NextRequest) {
  ensureDbEnv();

  try {
    const body = await req.json();
    const rawMode = String(body?.mode || body?.auth_origin || 'NORMAL').trim().toUpperCase();
    const authOrigin: 'NORMAL' | 'EMERGENCY' = rawMode === 'EMERGENCY' ? 'EMERGENCY' : 'NORMAL';

    const repEmail = String(body?.rep_email ?? body?.email ?? '').trim().toLowerCase();
    const inputKey = String(
      authOrigin === 'EMERGENCY'
        ? body?.emergency_key ?? body?.access_key ?? ''
        : body?.access_key ?? ''
    ).trim();
    const userLabel = String(body?.user_label ?? body?.user_name ?? '').trim();
    const loginPhone8 = normalizePhone8(body?.login_phone8 ?? body?.phone8 ?? body?.phone);
    const rawPassword = String(body?.password ?? body?.pin ?? '').trim();

    if (!inputKey) {
      return NextResponse.json(
        { ok: false, code: 'MISSING_KEY', message: authOrigin === 'EMERGENCY' ? '비상 인증 키를 입력해 주세요.' : '라이선스 키를 입력해 주세요.' },
        { status: 400 }
      );
    }

    // 1. 관리자 마스터 키 최우선 처리 (테스트·긴급 운영 지원)
    const isAdminMasterKey = verifyKeyInPool(inputKey, process.env.ADMIN_MASTER_KEYS);
    if (isAdminMasterKey) {
      const masterPhone8 = loginPhone8 || '00000000';
      const masterLabel = userLabel || 'MASTER_ADMIN';
      const masterPinHash = sha256Hex(rawPassword || 'MASTER_ADMIN_PIN');

      const result = await withTransaction(async (client) => {
        const subRes = await client.query<{
          id: string | number;
          rep_email: string;
          company_name: string;
          plan_tier: string;
          status: string;
          quota_total: number;
          quota_used: number;
          max_users: number;
          expires_at: string;
        }>(
          `INSERT INTO public.subscriptions (
            rep_email, company_name, plan_tier, status, max_users,
            quota_total, quota_used, access_key_hash, start_date, expires_at, sheet_synced_at
          )
          VALUES (
            'admin@sct.local', '안전관제탑 운영본부', 'ADMIN', 'ACTIVE', 999,
            999999, 0, 'MASTER_KEY_POOL', NOW(), NOW() + INTERVAL '10 years', NOW()
          )
          ON CONFLICT (rep_email) DO UPDATE SET
            status = 'ACTIVE',
            sheet_synced_at = NOW(),
            updated_at = NOW()
          RETURNING id, rep_email, company_name, plan_tier, status, quota_total, quota_used, max_users, expires_at`
        );
        const sub = subRes.rows[0];

        const existing = await client.query<{ id: string | number }>(
          'SELECT id FROM public.users WHERE subscription_id = $1 AND login_phone8 = $2 LIMIT 1',
          [sub.id, masterPhone8]
        );
        let userId: string | number;
        if (existing.rows.length > 0) {
          userId = existing.rows[0].id;
          // Blocker 1 조치: 구 비밀번호 컬럼 제거 -> pin_hash 단일화
          await client.query(
            `UPDATE public.users
            SET user_label = $1, pin_hash = $2, auth_origin = $3,
                is_active = true, pin_fail_count = 0, pin_locked_until = NULL, last_active_at = NOW()
            WHERE id = $4`,
            [masterLabel, masterPinHash, authOrigin, userId]
          );
        } else {
          // Blocker 1 조치: 구 비밀번호 컬럼 제거 -> pin_hash 단일화
          const ins = await client.query<{ id: string | number }>(
            `INSERT INTO public.users (
              subscription_id, login_phone8, user_label, pin_hash, auth_origin, is_active
            ) VALUES ($1, $2, $3, $4, $5, true)
            RETURNING id`,
            [sub.id, masterPhone8, masterLabel, masterPinHash, authOrigin]
          );
          userId = ins.rows[0].id;
        }
        return { sub, userId };
      });

      const rawSessionToken = crypto.randomBytes(32).toString('hex');
      const sessionTokenHash = sha256Hex(rawSessionToken);
      const sessionExpiresAt = new Date(Date.now() + SESSION_IDLE_MS);

      await query(
        `INSERT INTO public.sessions (session_token_hash, subscription_id, user_id, user_agent, expires_at)
        VALUES ($1, $2, $3, $4, $5)`,
        [
          sessionTokenHash,
          result.sub.id,
          result.userId,
          (req.headers.get('user-agent') || 'SCT Master Client').slice(0, 250),
          sessionExpiresAt,
        ]
      );

      const response = NextResponse.json({
        ok: true,
        nextRoute: '/',
        user: {
          id: result.userId,
          subscription_id: result.sub.id,
          user_label: masterLabel,
          login_phone8: masterPhone8,
          auth_origin: authOrigin,
        },
        subscription: {
          id: result.sub.id,
          rep_email: result.sub.rep_email,
          company_name: result.sub.company_name,
          plan_tier: result.sub.plan_tier,
          status: result.sub.status,
          expires_at: result.sub.expires_at,
          quota_total: 999999,
          quota_used: 0,
          quota_remaining: 999999,
          max_users: 999,
          is_master: true,
        },
      });
      response.cookies.set(SESSION_COOKIE_NAME, rawSessionToken, buildCookieOptions(req, sessionExpiresAt));
      return response;
    }

    // 2. 일반 구독자·직원 입력 검증
    if (!repEmail) {
      return NextResponse.json(
        { ok: false, code: 'MISSING_REP_EMAIL', message: '회사 구독 대표 이메일을 입력해 주세요.' },
        { status: 400 }
      );
    }
    if (!userLabel) {
      return NextResponse.json(
        { ok: false, code: 'MISSING_USER_LABEL', message: '담당자 성명(또는 직함)을 입력해 주세요.' },
        { status: 400 }
      );
    }
    if (!loginPhone8) {
      return NextResponse.json(
        { ok: false, code: 'INVALID_PHONE8', message: '010을 제외한 휴대폰 뒤 8자리 숫자를 정확히 입력해 주세요.' },
        { status: 400 }
      );
    }
    if (rawPassword.length < 4 || rawPassword.length > 64) {
      return NextResponse.json(
        { ok: false, code: 'INVALID_PASSWORD', message: '개인 비밀번호는 4자 이상 64자 이하로 설정해 주세요.' },
        { status: 400 }
      );
    }

    // Pull-on-Auth: 기초관리대장 최신 상태 동기화
    await pullSubscriptionFromSheet(repEmail);

    const keyHash = sha256Hex(inputKey);
    const pinHash = sha256Hex(rawPassword);

    // 3. 트랜잭션 잠금 하에 구독·키·비상키 만료·T열(max_users) 인원 통제 원자적 검증 및 등록
    const txResult = await withTransaction(async (client) => {
      const subRes = await client.query<{
        id: string | number;
        rep_email: string;
        company_name: string;
        plan_tier: string;
        status: string;
        max_users: number;
        quota_total: number;
        quota_used: number;
        access_key_hash: string;
        start_date: string | null;
        expires_at: string;
        emergency_key_hash: string | null;
        emergency_key_expires_at: string | null;
        emergency_key_status: string | null;
      }>(
        `SELECT
          id, rep_email, company_name, plan_tier, status, max_users,
          quota_total, quota_used, access_key_hash, start_date, expires_at,
          emergency_key_hash, emergency_key_expires_at, emergency_key_status
        FROM public.subscriptions
        WHERE LOWER(rep_email) = $1
        FOR UPDATE`,
        [repEmail]
      );

      if (subRes.rows.length === 0) {
        return { ok: false as const, status: 404, code: 'SUBSCRIPTION_NOT_FOUND', message: '등록된 회사 구독 이메일을 찾을 수 없어요.' };
      }

      const sub = subRes.rows[0];
      const nowMs = Date.now();

      if (sub.status !== 'ACTIVE') {
        return {
          ok: false as const,
          status: 403,
          code: `SUBSCRIPTION_${sub.status}`,
          message: `현재 구독 상태(${sub.status})에서는 등록 및 인증이 불가해요.`,
        };
      }
      if (sub.start_date && new Date(sub.start_date).getTime() > nowMs) {
        return { ok: false as const, status: 403, code: 'SUBSCRIPTION_NOT_STARTED', message: '구독 이용 시작일이 아직 도래하지 않았어요.' };
      }
      if (new Date(sub.expires_at).getTime() <= nowMs) {
        return { ok: false as const, status: 403, code: 'SUBSCRIPTION_EXPIRED', message: '구독 이용 기간이 만료되었어요.' };
      }

      // 모드별 키 검증 (순수 SHA-256)
      if (authOrigin === 'EMERGENCY') {
        // 보안 보완: 비상키 상태는 ACTIVE 화이트리스트만 허용
        if (!isEmergencyStatusActive(sub.emergency_key_status)) {
          return {
            ok: false as const,
            status: 403,
            code: 'EMERGENCY_KEY_INACTIVE',
            message: '활성(ACTIVE) 상태의 비상 인증 키가 아니에요. 정식 키로 일반 로그인하거나 관리자에게 문의해 주세요.',
          };
        }
        if (!sub.emergency_key_hash) {
          return {
            ok: false as const,
            status: 401,
            code: 'EMERGENCY_KEY_NOT_ISSUED',
            message: '현재 이 구독 계정에 불출된 비상 인증 키가 없어요.',
          };
        }
        if (!sub.emergency_key_expires_at || new Date(sub.emergency_key_expires_at).getTime() <= nowMs) {
          return {
            ok: false as const,
            status: 403,
            code: 'EMERGENCY_KEY_EXPIRED',
            message: '비상 인증 키의 유효기간이 만료되었어요. 관리자에게 갱신 또는 정식 전환을 요청해 주세요.',
          };
        }
        const emergencyMatched = timingSafeEqualStr(keyHash, sub.emergency_key_hash.trim().toLowerCase());
        if (!emergencyMatched) {
          return {
            ok: false as const,
            status: 401,
            code: 'INVALID_EMERGENCY_KEY',
            message: '대표 이메일과 비상 인증 키가 일치하지 않아요.',
          };
        }
      } else {
        const normalMatched = timingSafeEqualStr(keyHash, String(sub.access_key_hash || '').trim().toLowerCase());
        if (!normalMatched) {
          return {
            ok: false as const,
            status: 401,
            code: 'INVALID_ACCESS_KEY',
            message: '대표 이메일과 정식 라이선스 키가 일치하지 않아요.',
          };
        }
      }

      // 직원 조회 및 T열(max_users) 인원 통제
      const existingUserRes = await client.query<{ id: string | number; is_active: boolean }>(
        `SELECT id, is_active
        FROM public.users
        WHERE subscription_id = $1 AND login_phone8 = $2
        LIMIT 1`,
        [sub.id, loginPhone8]
      );

      let userId: string | number;
      if (existingUserRes.rows.length > 0) {
        if (!existingUserRes.rows[0].is_active) {
          return {
            ok: false as const,
            status: 403,
            code: 'USER_DEACTIVATED',
            message: '비활성 처리된 직원 계정이에요. 회사 관리자에게 문의해 주세요.',
          };
        }
        userId = existingUserRes.rows[0].id;
        // Blocker 1 조치: 구 비밀번호 컬럼 제거 -> pin_hash 단일화
        await client.query(
          `UPDATE public.users
          SET user_label = $1,
              pin_hash = $2,
              auth_origin = $3,
              pin_fail_count = 0,
              pin_locked_until = NULL,
              last_active_at = NOW()
          WHERE id = $4`,
          [userLabel, pinHash, authOrigin, userId]
        );
      } else {
        const activeCountRes = await client.query<{ cnt: number }>(
          `SELECT COUNT(*)::int AS cnt
          FROM public.users
          WHERE subscription_id = $1 AND is_active = true`,
          [sub.id]
        );
        const currentCount = Number(activeCountRes.rows[0]?.cnt ?? 0);
        const maxUsers = Math.max(1, Number(sub.max_users ?? 2));

        if (currentCount >= maxUsers) {
          return {
            ok: false as const,
            status: 403,
            code: 'MAX_USERS_EXCEEDED',
            message: `구독 허용 인원(최대 ${maxUsers}명)을 초과했어요. 기초관리대장 T열 허용 인원을 확인해 주세요.`,
          };
        }

        // Blocker 1 조치: 구 비밀번호 컬럼 제거 -> pin_hash 단일화
        const insertRes = await client.query<{ id: string | number }>(
          `INSERT INTO public.users (
            subscription_id, login_phone8, user_label,
            pin_hash, auth_origin, is_active, last_active_at
          )
          VALUES ($1, $2, $3, $4, $5, true, NOW())
          RETURNING id`,
          [sub.id, loginPhone8, userLabel, pinHash, authOrigin]
        );
        userId = insertRes.rows[0].id;
      }

      return { ok: true as const, sub, userId };
    });

    if (!txResult.ok) {
      return NextResponse.json(
        { ok: false, code: txResult.code, message: txResult.message },
        { status: txResult.status }
      );
    }

    // 4. 서버 세션 발급 (실제 sessions 컬럼: session_token_hash) + .ijk6036.com 쿠키
    const rawSessionToken = crypto.randomBytes(32).toString('hex');
    const sessionTokenHash = sha256Hex(rawSessionToken);
    const sessionExpiresAt = new Date(Date.now() + SESSION_IDLE_MS);

    await query(
      `INSERT INTO public.sessions (session_token_hash, subscription_id, user_id, user_agent, expires_at)
      VALUES ($1, $2, $3, $4, $5)`,
      [
        sessionTokenHash,
        txResult.sub.id,
        txResult.userId,
        (req.headers.get('user-agent') || 'SCT Register Client').slice(0, 250),
        sessionExpiresAt,
      ]
    );

    const quotaTotal = Number(txResult.sub.quota_total ?? 0);
    const quotaUsed = Number(txResult.sub.quota_used ?? 0);
    const quotaRemaining = Math.max(0, quotaTotal - quotaUsed);

    const response = NextResponse.json({
      ok: true,
      nextRoute: '/',
      user: {
        id: txResult.userId,
        subscription_id: txResult.sub.id,
        user_label: userLabel,
        login_phone8: loginPhone8,
        auth_origin: authOrigin,
      },
      subscription: {
        id: txResult.sub.id,
        rep_email: txResult.sub.rep_email,
        company_name: txResult.sub.company_name,
        plan_tier: txResult.sub.plan_tier,
        status: txResult.sub.status,
        expires_at: txResult.sub.expires_at,
        quota_total: quotaTotal,
        quota_used: quotaUsed,
        quota_remaining: quotaRemaining,
        max_users: Number(txResult.sub.max_users ?? 2),
        is_master: false,
      },
    });

    response.cookies.set(SESSION_COOKIE_NAME, rawSessionToken, buildCookieOptions(req, sessionExpiresAt));
    return response;
  } catch (err) {
    const message = err instanceof Error ? err.message : 'REGISTER_OR_GATE_ERROR';
    console.error('[SCT-REGISTER-OR-GATE]:', message);
    return NextResponse.json({ ok: false, code: 'REGISTER_OR_GATE_ERROR', message }, { status: 500 });
  }
}
