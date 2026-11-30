app/api/cron/keep-alive/route.ts


import { NextRequest, NextResponse } from 'next/server';
import { query, timingSafeEqualStr } from '@/lib/db';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

async function handleKeepAlive(req: NextRequest) {
  const cronSecret = process.env.CRON_SECRET;

  // Blocker 4 반영: CRON_SECRET 미설정 또는 16자 미만 시 500 즉시 차단
  if (!cronSecret || cronSecret.trim().length < 16) {
    return NextResponse.json(
      { ok: false, error: 'CRON_SECRET_NOT_CONFIGURED_OR_TOO_SHORT' },
      { status: 500 }
    );
  }

  const provided =
    req.headers.get('authorization')?.replace(/^Bearer\s+/i, '').trim() ||
    req.headers.get('x-cron-secret')?.trim() ||
    '';

  if (!timingSafeEqualStr(provided, cronSecret.trim())) {
    return NextResponse.json(
      { ok: false, error: 'UNAUTHORIZED' },
      { status: 401 }
    );
  }

  try {
    // 1. Supabase 무료 티어 휴면 방지 핑 (무명 쿼리)
    const pingRes = await query<{ ok: number }>('SELECT 1 AS ok');

    // 2. 만료 데이터 자동 정리 (Blocker 4 반영: context_summaries 만료 정리 추가)
    const [expiredSessions, expiredHandoff, expiredMealkits, expiredSummaries] =
      await Promise.all([
        query('DELETE FROM public.sessions WHERE expires_at < NOW()'),
        query('DELETE FROM public.handoff_tokens WHERE expires_at < NOW() OR used_at IS NOT NULL'),
        query('DELETE FROM public.mealkit_vault WHERE expires_at < NOW()'),
        query('DELETE FROM public.context_summaries WHERE expires_at < NOW()'),
      ]);

    return NextResponse.json({
      ok: true,
      ping: pingRes.rows[0]?.ok === 1,
      cleaned: {
        sessions: expiredSessions.rowCount ?? 0,
        handoffTokens: expiredHandoff.rowCount ?? 0,
        mealkitVault: expiredMealkits.rowCount ?? 0,
        contextSummaries: expiredSummaries.rowCount ?? 0,
      },
      timestamp: new Date().toISOString(),
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'UNKNOWN_ERROR';
    console.error('[SCT-KEEP-ALIVE] Error:', message);
    return NextResponse.json(
      { ok: false, error: 'KEEP_ALIVE_FAILED', message },
      { status: 500 }
    );
  }
}

export async function GET(req: NextRequest) {
  return handleKeepAlive(req);
}

export async function POST(req: NextRequest) {
  return handleKeepAlive(req);
}