app/api/gate-check/route.ts


import { NextRequest, NextResponse } from 'next/server';
import { query, verifyKeyInPool } from '@/lib/db';
import crypto from 'crypto';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const ALLOWED_TARGET_STEPS = new Set(['STEP_1', 'STEP_2', 'STEP_3', 'STEP_4', 'STEP_5']);

function sanitizeTargetStep(rawStep: unknown): string {
  if (typeof rawStep !== 'string') return 'STEP_1';
  const normalized = rawStep.trim().toUpperCase();
  return ALLOWED_TARGET_STEPS.has(normalized) ? normalized : 'STEP_1';
}

function sanitizePhone8(rawPhone: unknown): string {
  if (typeof rawPhone !== 'string') return '00000000';
  const digits = rawPhone.replace(/\D/g, '');
  if (digits.length >= 8) return digits.slice(-8);
  return '00000000';
}

/**
 * Pull-on-Auth: Apps Script 웹훅을 통해 시트 최신 상태 동기화
 * (PKG 1 public.subscriptions 실존 컬럼만 사용: sheet_row_index, sheet_synced_at 등)
 */
async function pullSheetStateIfNeeded(repEmail: string): Promise<void> {
  const sheetSyncUrl = process.env.APPS_SCRIPT_SYNC_URL;
  const syncSecret = process.env.SYNC_SHARED_SECRET;
  if (!sheetSyncUrl) return;

  try {
    const res = await fetch(sheetSyncUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-sync-secret': syncSecret || '',
      },
      body: JSON.stringify({ action: 'pull_subscription', rep_email: repEmail }),
      cache: 'no-store',
    });

    if (!res.ok) return;
    const data = await res.json();
    if (!data?.ok || !data?.subscription) return;

    const s = data.subscription;
    const sheetRowIndex = s.sheet_row_index !== undefined && s.sheet_row_index !== null
      ? Number(s.sheet_row_index)
      : null;

    await query(
      `INSERT INTO public.subscriptions
         (rep_email, plan_tier, status, quota_total, quota_used, max_users, access_key_hash, start_date, expires_at, sheet_row_index, sheet_synced_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, COALESCE($8::timestamptz, NOW()), $9::timestamptz, $10, NOW())
       ON CONFLICT (rep_email) DO UPDATE SET
         plan_tier = EXCLUDED.plan_tier,
         status = EXCLUDED.status,
         quota_total = EXCLUDED.quota_total,
         quota_used = GREATEST(public.subscriptions.quota_used, EXCLUDED.quota_used),
         max_users = EXCLUDED.max_users,
         access_key_hash = EXCLUDED.access_key_hash,
         start_date = COALESCE(EXCLUDED.start_date, public.subscriptions.start_date),
         expires_at = EXCLUDED.expires_at,
         sheet_row_index = COALESCE(EXCLUDED.sheet_row_index, public.subscriptions.sheet_row_index),
         sheet_synced_at = NOW()`,
      [
        repEmail,
        s.plan_tier || 'TRIAL',
        s.status || 'ACTIVE',
        Number(s.quota_total ?? 10),
        Number(s.quota_used ?? 0),
        Number(s.max_users ?? 2),
        s.access_key_hash,
        s.start_date || null,
        s.expires_at,
        sheetRowIndex,
      ]
    );
  } catch (err) {
    console.warn('[SCT-PULL-ON-AUTH] Sheet sync skipped (fallback to DB):', err instanceof Error ? err.message : err);
  }
}

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();

    // [모드 A] 밀키트 출력 전 7대 섹션 + 26.10.27 기준일 + 구법 0건 서버 검증 게이트
    if (body.action === 'mealkit_gate' || body.htmlBody) {
      const { htmlBody, docType = 'SAFETY_MEALKIT' } = body;
      if (!htmlBody) {
        return NextResponse.json({ ok: false, error: 'INVALID_PAYLOAD' }, { status: 400 });
      }
      if (docType !== 'SAFETY_MEALKIT') {
        return NextResponse.json({ ok: true, bypassed: true });
      }

      const missingSections: string[] = [];
      for (let i = 1; i <= 7; i++) {
        if (!htmlBody.includes(`## ${i}.`)) {
          missingSections.push(`섹션 ${i} (## ${i}.)`);
        }
      }

      const hasValidDateRef = htmlBody.includes('2026.10.27') || htmlBody.includes('법률 제22122호');
      if (!hasValidDateRef) {
        missingSections.push('적용 기준일(2026.10.27 개정 산안법 제22122호) 명시 누락');
      }

      const deprecatedLawFound = htmlBody.includes('2023-19') || htmlBody.includes('제2023-19호');
      const passed = missingSections.length === 0 && !deprecatedLawFound;

      return NextResponse.json({
        ok: true,
        passed,
        missingSections,
        deprecatedLawFound,
        timestamp: new Date().toISOString(),
      });
    }

    // [모드 B] 입국 심사실 인증 및 Handoff 토큰 발급
    const rawEmail = typeof body.rep_email === 'string' ? body.rep_email : '';
    const repEmail = rawEmail.trim().toLowerCase();
    const accessKey = typeof body.access_key === 'string' ? body.access_key.trim() : '';
    const userLabel = typeof body.user_label === 'string' && body.user_label.trim()
      ? body.user_label.trim()
      : (typeof body.user_name === 'string' && body.user_name.trim() ? body.user_name.trim() : 'DEFAULT');
    const loginPhone8 = sanitizePhone8(body.login_phone8 ?? body.phone8 ?? body.phone);
    const pinRaw = typeof body.pin === 'string' && body.pin.trim() ? body.pin.trim() : '0000';
    const pinHash = crypto.createHash('sha256').update(pinRaw).digest('hex');
    const targetStep = sanitizeTargetStep(body.target_step);
    const issueHandoff = Boolean(body.issue_handoff);

    if (!accessKey) {
      return NextResponse.json({ ok: false, error: 'MISSING_ACCESS_KEY' }, { status: 400 });
    }

    // 마스터키 최우선 검증 (PKG 1 public.users 정식 컬럼: user_label, login_phone8, pin_hash 준수)
    const isMasterKey = verifyKeyInPool(accessKey, process.env.ADMIN_MASTER_KEYS);
    if (isMasterKey) {
      const masterSubRes = await query(
        `INSERT INTO public.subscriptions
           (rep_email, plan_tier, status, quota_total, quota_used, max_users, access_key_hash, start_date, expires_at, sheet_synced_at)
         VALUES ('admin@sct.local', 'ULTRA', 'ACTIVE', 999999, 0, 999, 'MASTER_KEY_POOL', NOW(), NOW() + INTERVAL '10 years', NOW())
         ON CONFLICT (rep_email) DO UPDATE SET status = 'ACTIVE', sheet_synced_at = NOW()
         RETURNING id`
      );
      const masterSubId = masterSubRes.rows[0].id;

      const masterPinHash = crypto.createHash('sha256').update('MASTER_ADMIN_PIN').digest('hex');
      const existingMasterUser = await query(
        'SELECT id FROM public.users WHERE subscription_id = $1 AND user_label = $2 LIMIT 1',
        [masterSubId, 'MASTER_ADMIN']
      );

      let masterUserId: string | number;
      if (existingMasterUser.rows.length > 0) {
        masterUserId = existingMasterUser.rows[0].id;
      } else {
        const insertedMasterUser = await query(
          `INSERT INTO public.users (subscription_id, user_label, login_phone8, pin_hash, is_active)
           VALUES ($1, 'MASTER_ADMIN', '00000000', $2, true)
           RETURNING id`,
          [masterSubId, masterPinHash]
        );
        masterUserId = insertedMasterUser.rows[0].id;
      }

      return NextResponse.json({
        ok: true,
        is_master: true,
        subscription_id: masterSubId,
        user_id: masterUserId,
        plan_tier: 'ULTRA',
        quota_remaining: 999999,
        target_step: targetStep,
      });
    }

    if (!repEmail) {
      return NextResponse.json({ ok: false, error: 'MISSING_REP_EMAIL' }, { status: 400 });
    }

    // Pull-on-Auth: 고객 인증 전 시트 최신 상태 동기화
    await pullSheetStateIfNeeded(repEmail);

    const keyHash = crypto.createHash('sha256').update(accessKey).digest('hex');
    const isRescueKey = verifyKeyInPool(accessKey, process.env.RESCUE_KEYS);

    const subRes = await query(
      `SELECT id, plan_tier, status, quota_total, quota_used, max_users, access_key_hash, start_date, expires_at
       FROM public.subscriptions
       WHERE LOWER(rep_email) = $1
       LIMIT 1`,
      [repEmail]
    );

    if (subRes.rows.length === 0) {
      return NextResponse.json({ ok: false, error: 'SUBSCRIPTION_NOT_FOUND' }, { status: 404 });
    }

    const sub = subRes.rows[0];
    const keyMatched = sub.access_key_hash === keyHash || sub.access_key_hash === accessKey || isRescueKey;

    if (!keyMatched) {
      return NextResponse.json({ ok: false, error: 'INVALID_ACCESS_KEY' }, { status: 401 });
    }
    if (sub.status !== 'ACTIVE') {
      return NextResponse.json({ ok: false, error: `SUBSCRIPTION_${sub.status}` }, { status: 403 });
    }
    if (sub.start_date && new Date(sub.start_date) > new Date()) {
      return NextResponse.json({ ok: false, error: 'SUBSCRIPTION_NOT_STARTED' }, { status: 403 });
    }
    if (new Date(sub.expires_at) < new Date()) {
      return NextResponse.json({ ok: false, error: 'SUBSCRIPTION_EXPIRED' }, { status: 403 });
    }

    // 개별 직원 등록/조회 (PKG 1 public.users 정식 컬럼: user_label, login_phone8, pin_hash 준수)
    const userRes = await query(
      'SELECT id, pin_hash, is_active FROM public.users WHERE subscription_id = $1 AND user_label = $2 LIMIT 1',
      [sub.id, userLabel]
    );

    let userId: string | number;
    if (userRes.rows.length > 0) {
      if (!userRes.rows[0].is_active) {
        return NextResponse.json({ ok: false, error: 'USER_DEACTIVATED' }, { status: 403 });
      }
      userId = userRes.rows[0].id;
    } else {
      const countRes = await query(
        'SELECT COUNT(*)::int AS cnt FROM public.users WHERE subscription_id = $1 AND is_active = true',
        [sub.id]
      );
      if (countRes.rows[0].cnt >= (sub.max_users || 2)) {
        return NextResponse.json({ ok: false, error: 'MAX_USERS_EXCEEDED' }, { status: 403 });
      }
      const insertUser = await query(
        'INSERT INTO public.users (subscription_id, user_label, login_phone8, pin_hash, is_active) VALUES ($1, $2, $3, $4, true) RETURNING id',
        [sub.id, userLabel, loginPhone8, pinHash]
      );
      userId = insertUser.rows[0].id;
    }

    // 웨일 -> 크롬 Handoff 1회용 토큰 발급
    let handoffPayload: { handoff_token: string; target_step: string; expires_at: string } | null = null;
    if (issueHandoff) {
      const rawToken = crypto.randomBytes(24).toString('hex');
      const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
      const expiresAt = new Date(Date.now() + 10 * 60 * 1000);

      await query(
        `INSERT INTO public.handoff_tokens (token_hash, subscription_id, user_id, target_step, expires_at)
         VALUES ($1, $2, $3, $4, $5)`,
        [tokenHash, sub.id, userId, targetStep, expiresAt]
      );

      handoffPayload = {
        handoff_token: rawToken,
        target_step: targetStep,
        expires_at: expiresAt.toISOString(),
      };
    }

    const quotaRemaining = Math.max(0, Number(sub.quota_total) - Number(sub.quota_used));

    return NextResponse.json({
      ok: true,
      is_master: false,
      subscription_id: sub.id,
      user_id: userId,
      plan_tier: sub.plan_tier,
      quota_total: sub.quota_total,
      quota_used: sub.quota_used,
      quota_remaining: quotaRemaining,
      target_step: targetStep,
      ...(handoffPayload ? { handoff: handoffPayload } : {}),
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'UNKNOWN_ERROR';
    console.error('[SCT-GATE-CHECK-ERROR]:', message);
    return NextResponse.json({ ok: false, error: 'GATE_CHECK_FAILED', message }, { status: 500 });
  }
}