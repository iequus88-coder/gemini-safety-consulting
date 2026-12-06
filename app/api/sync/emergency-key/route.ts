import { NextRequest, NextResponse } from 'next/server';
import crypto from 'crypto';
import { query, withTransaction, timingSafeEqualStr } from '@/lib/db';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

function ensureDbEnv(): void {
  if (!process.env.POSTGRES_URL && process.env.DATABASE_URL) {
    process.env.POSTGRES_URL = process.env.DATABASE_URL;
  }
}

/**
 * 1차 PASS Code_v110_5H_MAIN.gs와 100% 동일한 순수 SHA-256
 */
function sha256Hex(raw: string): string {
  return crypto.createHash('sha256').update(raw.trim(), 'utf8').digest('hex');
}

function getClientIp(req: NextRequest): string {
  const xff = req.headers.get('x-forwarded-for');
  if (xff) return xff.split(',')[0].trim();
  return req.headers.get('x-real-ip') || 'unknown';
}

function verifyWebhookSecret(req: NextRequest, bodySecret?: unknown): { configured: boolean; authorized: boolean } {
  const allowedSecrets = [
    (process.env.SYNC_SHARED_SECRET || '').trim(),
    (process.env.APPS_SCRIPT_SECRET || '').trim(),
  ].filter((s) => s.length > 0);

  if (allowedSecrets.length === 0) {
    return { configured: false, authorized: false };
  }

  const candidates = [
    req.headers.get('x-sync-secret') || '',
    req.headers.get('x-apps-script-secret') || '',
    (req.headers.get('authorization') || '').replace(/^Bearer\s+/i, ''),
    typeof bodySecret === 'string' ? bodySecret : '',
  ]
    .map((v) => v.trim())
    .filter((v) => v.length > 0);

  for (const provided of candidates) {
    for (const secret of allowedSecrets) {
      if (timingSafeEqualStr(provided, secret)) {
        return { configured: true, authorized: true };
      }
    }
  }
  return { configured: true, authorized: false };
}

function parseEmergencyExpiresAt(raw: unknown): Date | null {
  if (!raw) return null;
  const s = String(raw).trim();
  if (!s) return null;
  if (/^\d{4}-\d{2}-\d{2}$/.test(s)) {
    const d = new Date(`${s}T23:59:59+09:00`);
    return Number.isNaN(d.getTime()) ? null : d;
  }
  const d = new Date(s);
  return Number.isNaN(d.getTime()) ? null : d;
}

function isRevokeIntent(action: string, status: string, keyValue: string): boolean {
  const a = action.trim().toUpperCase();
  const s = status.trim().toUpperCase();
  if (a === 'REVOKE' || a === 'RECLAIM' || a === 'CLEAR' || a === 'DELETE') return true;
  if (
    s === 'REVOKED' ||
    s === 'RECLAIMED' ||
    s === 'EXPIRED' ||
    s === 'INACTIVE' ||
    s === '회수' ||
    s === '만료' ||
    s === '해제' ||
    s === '중지'
  ) {
    return true;
  }
  if (!keyValue.trim()) return true;
  return false;
}

export async function POST(req: NextRequest) {
  ensureDbEnv();

  try {
    const body = await req.json();
    const authCheck = verifyWebhookSecret(req, body?.secret);

    if (!authCheck.configured) {
      return NextResponse.json(
        { ok: false, error: 'SERVER_SYNC_SECRET_NOT_CONFIGURED' },
        { status: 500 }
      );
    }
    if (!authCheck.authorized) {
      return NextResponse.json({ ok: false, error: 'UNAUTHORIZED' }, { status: 401 });
    }

    const repEmail = String(body?.rep_email ?? body?.email ?? '').trim().toLowerCase();
    if (!repEmail) {
      return NextResponse.json({ ok: false, error: 'MISSING_REP_EMAIL' }, { status: 400 });
    }

    const action = String(body?.action || '').trim();
    const rawStatus = String(body?.emergency_key_status ?? body?.status ?? '').trim();
    const providedHash = String(body?.emergency_key_hash || '').trim().toLowerCase();
    const providedRawKey = String(body?.emergency_key || '').trim();

    const effectiveKeyHash = /^[a-f0-9]{64}$/.test(providedHash)
      ? providedHash
      : providedRawKey
      ? sha256Hex(providedRawKey)
      : '';

    const shouldRevoke = isRevokeIntent(action, rawStatus, effectiveKeyHash);
    const actorIp = getClientIp(req);

    const txResult = await withTransaction(async (client) => {
      const subRes = await client.query<{ id: string | number }>(
        'SELECT id FROM public.subscriptions WHERE LOWER(rep_email) = $1 FOR UPDATE',
        [repEmail]
      );

      if (subRes.rows.length === 0) {
        return { found: false as const };
      }

      const subscriptionId = subRes.rows[0].id;

      if (shouldRevoke) {
        await client.query(
          `UPDATE public.subscriptions
             SET emergency_key_hash = NULL,
                 emergency_key_expires_at = NULL,
                 emergency_key_status = 'REVOKED',
                 sheet_synced_at = NOW(),
                 updated_at = NOW()
           WHERE id = $1`,
          [subscriptionId]
        );

        // 비상 인증(EMERGENCY)으로 발급된 기존 세션 즉시 무효화
        const revokedSessions = await client.query(
          `DELETE FROM public.sessions se
            USING public.users u
            WHERE se.user_id = u.id
              AND se.subscription_id = $1
              AND u.auth_origin = 'EMERGENCY'`,
          [subscriptionId]
        );

        await client.query(
          `INSERT INTO public.audit_logs (event_code, severity, actor_ip, detail_json)
           VALUES ('EMERGENCY_KEY_REVOKED', 'INFO', $1, $2::jsonb)`,
          [
            actorIp,
            JSON.stringify({
              rep_email: repEmail,
              subscription_id: subscriptionId,
              revoked_sessions: revokedSessions.rowCount ?? 0,
            }),
          ]
        );

        return {
          found: true as const,
          mode: 'REVOKED' as const,
          subscriptionId,
          expiresAt: null,
          revokedSessions: revokedSessions.rowCount ?? 0,
        };
      }

      const parsedExpires =
        parseEmergencyExpiresAt(body?.emergency_key_expires_at ?? body?.expires_at) ||
        new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);

      await client.query(
        `UPDATE public.subscriptions
           SET emergency_key_hash = $1,
               emergency_key_expires_at = $2,
               emergency_key_status = 'ACTIVE',
               sheet_synced_at = NOW(),
               updated_at = NOW()
         WHERE id = $3`,
        [effectiveKeyHash, parsedExpires, subscriptionId]
      );

      await client.query(
        `INSERT INTO public.audit_logs (event_code, severity, actor_ip, detail_json)
         VALUES ('EMERGENCY_KEY_ISSUED', 'INFO', $1, $2::jsonb)`,
        [
          actorIp,
          JSON.stringify({
            rep_email: repEmail,
            subscription_id: subscriptionId,
            emergency_key_expires_at: parsedExpires.toISOString(),
          }),
        ]
      );

      return {
        found: true as const,
        mode: 'ACTIVE' as const,
        subscriptionId,
        expiresAt: parsedExpires.toISOString(),
        revokedSessions: 0,
      };
    });

    if (!txResult.found) {
      return NextResponse.json(
        { ok: false, error: 'SUBSCRIPTION_NOT_FOUND', rep_email: repEmail },
        { status: 404 }
      );
    }

    return NextResponse.json({
      ok: true,
      rep_email: repEmail,
      subscription_id: txResult.subscriptionId,
      emergency_key_status: txResult.mode,
      emergency_key_expires_at: txResult.expiresAt,
      revoked_sessions: txResult.revokedSessions,
      synced_at: new Date().toISOString(),
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'EMERGENCY_SYNC_ERROR';
    console.error('[SCT-SYNC-EMERGENCY-KEY]:', message);
    return NextResponse.json({ ok: false, error: 'EMERGENCY_SYNC_ERROR', message }, { status: 500 });
  }
}