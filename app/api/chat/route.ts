import { NextRequest } from 'next/server';
import { cookies } from 'next/headers';
import crypto from 'crypto';
import { query, withTransaction, verifyKeyInPool } from '@/lib/db';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';
export const maxDuration = 60;

const SESSION_COOKIE_NAME = 'sct_session';
const SESSION_IDLE_MS = 30 * 60 * 1000;

function ensureDbEnv(): void {
  if (!process.env.POSTGRES_URL && process.env.DATABASE_URL) {
    process.env.POSTGRES_URL = process.env.DATABASE_URL;
  }
}

function sha256Hex(raw: string): string {
  return crypto.createHash('sha256').update(raw.trim(), 'utf8').digest('hex');
}

/**
 * 보안 보완: 비상 인증 키 상태는 ACTIVE 화이트리스트만 허용
 */
function isEmergencyStatusActive(status: unknown): boolean {
  return String(status || '').trim().toUpperCase() === 'ACTIVE';
}

interface AuthContext {
  sessionId: string | number | null;
  subscriptionId: string | number;
  userId: string | number;
  repEmail: string;
  userLabel: string;
  planTier: string;
  quotaRemaining: number;
  isMasterKey: boolean;
}

/**
 * HttpOnly 쿠키(sct_session) 기반 정식 세션 인증 + 관리자 마스터키 하위 호환
 */
async function authorizeFromSession(req: NextRequest): Promise<AuthContext> {
  const cookieStore = await cookies();
  const rawCookie = cookieStore.get(SESSION_COOKIE_NAME)?.value?.trim();

  if (rawCookie && /^[a-f0-9]{64}$/i.test(rawCookie)) {
    const tokenHash = sha256Hex(rawCookie);
    const res = await query<{
      session_id: string | number;
      subscription_id: string | number;
      user_id: string | number;
      user_label: string;
      auth_origin: string | null;
      is_active: boolean;
      rep_email: string;
      plan_tier: string;
      sub_status: string;
      quota_total: number;
      quota_used: number;
      start_date: string | null;
      expires_at: string;
      emergency_key_status: string | null;
      emergency_key_expires_at: string | null;
    }>(
      `SELECT
        se.id AS session_id,
        se.subscription_id,
        se.user_id,
        u.user_label,
        u.auth_origin,
        u.is_active,
        s.rep_email,
        s.plan_tier,
        s.status AS sub_status,
        s.quota_total,
        s.quota_used,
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
      [tokenHash]
    );

    if (res.rows.length > 0) {
      const row = res.rows[0];
      const now = new Date();
      if (!row.is_active) throw new Error('FORBIDDEN: 비활성 직원 계정');
      if (row.sub_status !== 'ACTIVE') throw new Error(`FORBIDDEN: 구독 상태(${row.sub_status})`);
      if (row.start_date && new Date(row.start_date) > now) {
        throw new Error('FORBIDDEN: 이용 시작일 미도래');
      }
      if (new Date(row.expires_at) <= now) throw new Error('EXPIRED: 라이선스 만료');

      // 보안 보완: EMERGENCY 세션은 비상키 ACTIVE 화이트리스트 및 만료 시각 재검증
      if (row.auth_origin === 'EMERGENCY') {
        if (!isEmergencyStatusActive(row.emergency_key_status)) {
          throw new Error('FORBIDDEN: 비상 인증 키 비활성(ACTIVE 아님)');
        }
        if (!row.emergency_key_expires_at || new Date(row.emergency_key_expires_at) <= now) {
          throw new Error('EXPIRED: 비상 인증 키 만료');
        }
      }

      const nextExpires = new Date(Date.now() + SESSION_IDLE_MS);
      query('UPDATE public.sessions SET expires_at = $1 WHERE id = $2', [nextExpires, row.session_id]).catch(
        () => null
      );
      query('UPDATE public.users SET last_active_at = NOW() WHERE id = $1', [row.user_id]).catch(() => null);

      const isMaster = row.plan_tier === 'ADMIN' || row.rep_email === 'admin@sct.local';
      return {
        sessionId: row.session_id,
        subscriptionId: row.subscription_id,
        userId: row.user_id,
        repEmail: row.rep_email,
        userLabel: row.user_label,
        planTier: row.plan_tier,
        quotaRemaining: isMaster
          ? 999999
          : Math.max(0, Number(row.quota_total) - Number(row.quota_used)),
        isMasterKey: isMaster,
      };
    }
  }

  // 쿠키가 없을 때만 관리자 마스터키 Bearer 테스트 허용
  const authHeader = req.headers.get('authorization');
  const bearerKey = authHeader ? authHeader.replace(/^Bearer\s+/i, '').trim() : '';
  if (bearerKey && verifyKeyInPool(bearerKey, process.env.ADMIN_MASTER_KEYS)) {
    const subRes = await query<{ id: string | number }>(
      `INSERT INTO public.subscriptions (
        rep_email, company_name, plan_tier, status, quota_total, quota_used, max_users,
        access_key_hash, start_date, expires_at, sheet_synced_at
      )
      VALUES (
        'admin@sct.local', '안전관제탑 운영본부', 'ADMIN', 'ACTIVE', 999999, 0, 999,
        'MASTER_KEY_POOL', NOW(), NOW() + INTERVAL '10 years', NOW()
      )
      ON CONFLICT (rep_email) DO UPDATE SET status = 'ACTIVE', sheet_synced_at = NOW()
      RETURNING id`
    );
    const subId = subRes.rows[0].id;
    const existingUsr = await query<{ id: string | number }>(
      'SELECT id FROM public.users WHERE subscription_id = $1 AND login_phone8 = $2 LIMIT 1',
      [subId, '00000000']
    );
    let usrId: string | number;
    if (existingUsr.rows.length > 0) {
      usrId = existingUsr.rows[0].id;
    } else {
      const masterPinHash = sha256Hex('MASTER_ADMIN_PIN');
      // Blocker 1 조치: 구 비밀번호 컬럼 제거 -> pin_hash 단일화
      const insUsr = await query<{ id: string | number }>(
        `INSERT INTO public.users (subscription_id, user_label, login_phone8, pin_hash, auth_origin, is_active)
        VALUES ($1, 'MASTER_ADMIN', '00000000', $2, 'NORMAL', true)
        RETURNING id`,
        [subId, masterPinHash]
      );
      usrId = insUsr.rows[0].id;
    }

    return {
      sessionId: null,
      subscriptionId: subId,
      userId: usrId,
      repEmail: 'admin@sct.local',
      userLabel: 'MASTER_ADMIN',
      planTier: 'ADMIN',
      quotaRemaining: 999999,
      isMasterKey: true,
    };
  }

  throw new Error('UNAUTHORIZED: 유효한 로그인 세션이 없어요.');
}

function detectClarifyingQuestion(markdown: string, meta: Record<string, unknown>): boolean {
  if (typeof meta.hasClarifyingQuestion === 'boolean') {
    return meta.hasClarifyingQuestion;
  }
  const hasQuestionMark = markdown.includes('?') || markdown.includes('？');
  const hasClarifyCue = /(확인해\s*주세요|알려\s*주세요|여쭙겠습니다|질문\s*\d+|해당\s*여부)/.test(markdown);
  return hasQuestionMark && hasClarifyCue;
}

function evaluateMealkitSpec(contentHtml: string) {
  const missingSections: string[] = [];
  for (let i = 1; i <= 7; i++) {
    if (!contentHtml.includes(`## ${i}.`)) {
      missingSections.push(`섹션 ${i} (## ${i}.)`);
    }
  }
  const hasValidDateRef =
    contentHtml.includes('2026.10.27') || contentHtml.includes('법률 제22122호');
  if (!hasValidDateRef) {
    missingSections.push('적용 기준일(2026.10.27 개정 산안법 제22122호) 명시 누락');
  }
  const deprecatedLawFound =
    contentHtml.includes('2023-19') || contentHtml.includes('제2023-19호');
  const passed = missingSections.length === 0 && !deprecatedLawFound;

  return {
    passed,
    missingSections,
    deprecatedLawFound,
    checkedAt: new Date().toISOString(),
  };
}

/**
 * GET /api/chat
 * - 직원별 비공개 격리(user_id) 최근 6개월 상담 이력 및 밀키트 보관함 조회
 */
export async function GET(req: NextRequest) {
  ensureDbEnv();

  try {
    const session = await authorizeFromSession(req);
    const convIdParam = req.nextUrl.searchParams.get('conversationId');

    if (convIdParam) {
      const convCheck = await query<{
        id: string | number;
        title: string;
        clarify_count: number;
        mealkit_count: number;
        context_json: Record<string, unknown>;
      }>(
        `SELECT id, title, clarify_count, mealkit_count, context_json
        FROM public.conversations
        WHERE id = $1 AND subscription_id = $2 AND user_id = $3
        LIMIT 1`,
        [convIdParam, session.subscriptionId, session.userId]
      );
      if (convCheck.rows.length === 0) {
        return Response.json({ ok: false, error: 'CONVERSATION_NOT_FOUND' }, { status: 404 });
      }
      const msgRes = await query<{
        id: string | number;
        role: string;
        content: string;
        created_at: string;
      }>(
        `SELECT id, role, content, created_at
        FROM public.messages
        WHERE conversation_id = $1
        ORDER BY created_at ASC`,
        [convIdParam]
      );
      return Response.json({
        ok: true,
        conversation: convCheck.rows[0],
        messages: msgRes.rows,
      });
    }

    const [convList, vaultList] = await Promise.all([
      query<{
        id: string | number;
        title: string;
        clarify_count: number;
        mealkit_count: number;
        updated_at: string;
      }>(
        `SELECT id, title, clarify_count, mealkit_count, updated_at
        FROM public.conversations
        WHERE subscription_id = $1
          AND user_id = $2
          AND created_at >= NOW() - INTERVAL '180 days'
        ORDER BY updated_at DESC
        LIMIT 20`,
        [session.subscriptionId, session.userId]
      ),
      query<{
        id: string | number;
        conversation_id: string | number | null;
        title: string;
        content_html: string;
        spec_check_json: Record<string, unknown>;
        expires_at: string;
        created_at: string;
      }>(
        `SELECT id, conversation_id, title, content_html, spec_check_json, expires_at, created_at
        FROM public.mealkit_vault
        WHERE subscription_id = $1
          AND user_id = $2
          AND expires_at > NOW()
        ORDER BY created_at DESC
        LIMIT 20`,
        [session.subscriptionId, session.userId]
      ),
    ]);

    return Response.json({
      ok: true,
      conversations: convList.rows,
      mealkits: vaultList.rows,
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'CHAT_HISTORY_ERROR';
    const status = message.startsWith('UNAUTHORIZED') ? 401 : message.startsWith('FORBIDDEN') || message.startsWith('EXPIRED') ? 403 : 500;
    return Response.json({ ok: false, error: message }, { status });
  }
}

/**
 * POST /api/chat
 * - 2세대 안전관제탑 AI 엔진: SSE 스트리밍 + 대화 History + 6개월 장기 기억 + 6회 송곳 역질문 + A4 7대 규격 밀키트
 */
export async function POST(req: NextRequest) {
  ensureDbEnv();

  try {
    const session = await authorizeFromSession(req);
    const geminiApiKey = (process.env.GEMINI_API_KEY || '').trim();
    if (!geminiApiKey) {
      return Response.json({ ok: false, error: 'SERVER_MISCONFIGURED: GEMINI_API_KEY' }, { status: 500 });
    }

    const body = await req.json();
    const {
      conversationId,
      content,
      isMealkitGeneration = false,
      industry,
      scaleMetric,
      forceStopReverseQ = false,
    } = body;

    if (!content && !isMealkitGeneration) {
      return Response.json({ ok: false, error: 'INVALID_REQUEST' }, { status: 400 });
    }

    let activeConvId: string | number | null = conversationId || null;
    let currentUserQCount = 0;
    let currentReverseQCount = 0;
    let currentMealkitCount = 0;
    let updatedQuotaRemaining = session.quotaRemaining;

    if (activeConvId) {
      const convRes = await query<{
        user_q_count: number;
        clarify_count: number;
        mealkit_count: number;
      }>(
        `SELECT user_q_count, clarify_count, mealkit_count
        FROM public.conversations
        WHERE id = $1 AND subscription_id = $2 AND user_id = $3`,
        [activeConvId, session.subscriptionId, session.userId]
      );
      if (convRes.rows.length > 0) {
        currentUserQCount = Number(convRes.rows[0].user_q_count || 0);
        currentReverseQCount = Number(convRes.rows[0].clarify_count || 0);
        currentMealkitCount = Number(convRes.rows[0].mealkit_count || 0);
      } else {
        activeConvId = null;
      }
    }

    // 신규 상담 시 트랜잭션 행 잠금(FOR UPDATE) 기반 쿼터 1회 원자적 차감
    if (!activeConvId) {
      const idempotencyKey = `sct_deduct_${session.subscriptionId}_${Date.now()}_${crypto
        .randomBytes(4)
        .toString('hex')}`;

      const created = await withTransaction(async (client) => {
        const subLockRes = await client.query<{ quota_total: number; quota_used: number }>(
          'SELECT quota_total, quota_used FROM public.subscriptions WHERE id = $1 FOR UPDATE',
          [session.subscriptionId]
        );
        if (subLockRes.rows.length === 0) {
          throw new Error('FORBIDDEN: 구독 정보를 찾을 수 없어요.');
        }

        const latestRemaining = Math.max(
          0,
          Number(subLockRes.rows[0].quota_total) - Number(subLockRes.rows[0].quota_used)
        );
        if (!session.isMasterKey && latestRemaining <= 0) {
          throw new Error('QUOTA_EXHAUSTED: 구독 사용 한도를 모두 소진했어요.');
        }

        const cRes = await client.query<{ id: string | number }>(
          `INSERT INTO public.conversations (
            subscription_id, user_id, title, user_q_count, clarify_count, mealkit_count, context_json
          )
          VALUES ($1, $2, $3, 0, 0, 0, $4::jsonb)
          RETURNING id`,
          [
            session.subscriptionId,
            session.userId,
            content ? String(content).trim().substring(0, 40) : '새 안전 컨설팅',
            JSON.stringify({ industry: industry || null, scaleMetric: scaleMetric || null }),
          ]
        );
        const cid = cRes.rows[0].id;

        let nextBalance = latestRemaining;
        if (!session.isMasterKey) {
          nextBalance = latestRemaining - 1;
          await client.query(
            `INSERT INTO public.quota_events (
              idempotency_key, subscription_id, user_id, conversation_id, event_type, delta, balance_after
            )
            VALUES ($1, $2, $3, $4, 'SESSION_DEDUCT', -1, $5)`,
            [idempotencyKey, session.subscriptionId, session.userId, cid, nextBalance]
          );
          await client.query(
            'UPDATE public.subscriptions SET quota_used = quota_used + 1, updated_at = NOW() WHERE id = $1',
            [session.subscriptionId]
          );
        }

        return { cid, nextBalance };
      });

      activeConvId = created.cid;
      updatedQuotaRemaining = session.isMasterKey ? 999999 : created.nextBalance;
    }

    // [역마진 방어] 본질문 10회 / 밀키트 2회 / 송곳 역질문 6회 하드 캡
    if (!session.isMasterKey) {
      if (isMealkitGeneration && currentMealkitCount >= 2) {
        return Response.json(
          { ok: false, error: 'LIMIT_REACHED: 밀키트 발행 횟수 초과 (최대 2회)' },
          { status: 403 }
        );
      }
      if (!isMealkitGeneration && currentUserQCount >= 10) {
        return Response.json({
          ok: true,
          forcedStop: true,
          nextAction: 'GENERATE_MEALKIT',
          conversationId: activeConvId,
          clarifyCount: currentReverseQCount,
          message:
            '한 상담당 질문 한도(10회)에 도달했어요. 지금까지 확인된 현장 조건으로 7대 규격 밀키트 보고서를 생성해 주세요.',
        });
      }
      if (!isMealkitGeneration && currentReverseQCount >= 6 && !forceStopReverseQ) {
        return Response.json({
          ok: true,
          forcedStop: true,
          nextAction: 'GENERATE_MEALKIT',
          conversationId: activeConvId,
          clarifyCount: currentReverseQCount,
          message:
            '무료 송곳 역질문 한도(6회)에 도달했어요. 지금까지 확인된 현장 조건으로 7대 규격 밀키트 보고서를 생성해 주세요.',
        });
      }
    }

    if (content) {
      await Promise.all([
        query('INSERT INTO public.messages (conversation_id, role, content) VALUES ($1, $2, $3)', [
          activeConvId,
          'user',
          String(content),
        ]),
        query(
          `UPDATE public.conversations
          SET user_q_count = LEAST(user_q_count + 1, 10), updated_at = NOW()
          WHERE id = $1`,
          [activeConvId]
        ),
      ]);
    }

    // 등록 최신 법령 인덱스 + 직원별 6개월 장기 기억(context_summaries) + 현재 대화 History 로드
    const [lawRes, memoryRes, historyRes] = await Promise.all([
      query<{ law_code: string; law_name: string; article_no: string; effective_date: string }>(
        `SELECT law_code, law_name, article_no, effective_date
        FROM public.law_index
        WHERE is_active = true
        ORDER BY effective_date DESC, law_code ASC
        LIMIT 25`
      ),
      query<{ summary_text: string; facts_json: Record<string, unknown>; updated_at: string }>(
        `SELECT summary_text, facts_json, updated_at
        FROM public.context_summaries
        WHERE subscription_id = $1
          AND user_id = $2
          AND expires_at > NOW()
        ORDER BY updated_at DESC
        LIMIT 5`,
        [session.subscriptionId, session.userId]
      ),
      query<{ role: string; content: string }>(
        `SELECT role, content
        FROM public.messages
        WHERE conversation_id = $1
        ORDER BY created_at ASC
        LIMIT 24`,
        [activeConvId]
      ),
    ]);

    const lawSummary = lawRes.rows
      .map(
        (l) =>
          `- ${l.law_name} ${l.article_no || ''} (${l.law_code}, 시행일: ${l.effective_date || '2026-10-27'})`
      )
      .join('\n');

    const longTermMemoryText =
      memoryRes.rows.length > 0
        ? memoryRes.rows
            .map((m, idx) => `[기억 ${idx + 1}] ${m.summary_text}`)
            .join('\n')
        : '이전 6개월 누적 현장 요약 없음 (신규 세션)';

    const modelToUse = isMealkitGeneration ? 'gemini-2.5-pro' : 'gemini-2.5-flash';
    const systemPrompt = `[안전관제탑 v110-5H 표준 자문 규칙]
1. 최신성: 2026년 10월 27일 시행 개정 산업안전보건법(법률 제22122호) 및 등록 법령 기준 적용. 폐지 구법(제2023-19호) 인용 엄금.
2. 문체: 구어체·감탄사 배제, 법적 근거·책임 주체·의무 이행 기준 중심의 전문 자문 문체.
3. 조문 표기: [법령명 제O조 제O항 / 안전보건규칙 제O조] 형식 명시. 미검증 조문 환각 엄금.
4. 송곳 역질문: 상담 초기에는 현장 조건(공종·설비·근로자 수·기존 조치 등)이 결론이나 법적 의무를 바꾸는 핵심 지점을 최대 6회 범위에서 중복 없이 정밀 역질문. 급박한 위험이 보이면 즉시 조치부터 선제 안내.
5. 밀키트 7대 규격: 밀키트 발행 시 반드시 ## 1. ~ ## 7. 필수 섹션(1. 경영진 핵심 결론, 2. 적용 법령 및 기준일, 3. 현장 유해위험 분석, 4. 단계별 실행 조치표, 5. 현장 점검 체크리스트, 6. 작업자 TBM·교육자료, 7. 처벌 규정 및 방어 증빙) 및 적용 기준일(2026.10.27 / 법률 제22122호) 명시.
6. 출력 프로토콜: 본문 마크다운 출력 완료 후 반드시 <<<SCT_META_JSON>>> 구분자를 출력하고 그 뒤에 JSON 메타데이터를 출력.
 - 예시: {"mode":"consult","hasClarifyingQuestion":true,"facts":{"industry":"...","scale":"..."},"summaryText":"핵심 현장 조건 및 자문 요약 2~3문장","summary7":{"s1":"...","s2":"...","s3":"...","s4":"...","s5":"...","s6":"...","s7":"..."}}

[등록 기준 법령 인덱스]
${lawSummary || '- 산업안전보건법 제36조/제63조 (법률 제22122호, 시행일: 2026-10-27)'}

[직원별 최근 6개월 장기 기억 컨텍스트]
${longTermMemoryText}

[현재 세션 컨텍스트]
- 담당자: ${session.userLabel} / 업종: ${industry || '미지정'} / 규모: ${scaleMetric || '미지정'}
- 누적 역질문: ${currentReverseQCount}/6 / 밀키트 발행: ${currentMealkitCount}/2`;

    const contentsPayload = historyRes.rows.map((r) => ({
      role: r.role === 'assistant' ? 'model' : 'user',
      parts: [{ text: r.content }],
    }));

    if (!content && isMealkitGeneration) {
      contentsPayload.push({
        role: 'user',
        parts: [
          {
            text: '위 상담 내역과 현장 조건을 바탕으로 A4 출력용 7대 규격(## 1. ~ ## 7.) B2B 안전 밀키트 정밀 보고서를 작성해 주세요. 적용 기준일(2026.10.27 개정 산업안전보건법 법률 제22122호)을 반드시 명시하고, 본문 끝에 <<<SCT_META_JSON>>> 및 facts, summaryText, summary7 요약을 포함해 주세요.',
          },
        ],
      });
    }

    const geminiUrl = `https://generativelanguage.googleapis.com/v1beta/models/${modelToUse}:streamGenerateContent?alt=sse&key=${geminiApiKey}`;
    const geminiRes = await fetch(geminiUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        contents: contentsPayload,
        systemInstruction: { parts: [{ text: systemPrompt }] },
        generationConfig: {
          temperature: 0.3,
          maxOutputTokens: isMealkitGeneration ? 8192 : 2500,
        },
      }),
    });

    if (!geminiRes.ok || !geminiRes.body) {
      const errText = await geminiRes.text();
      throw new Error(`GEMINI_API_ERROR: ${geminiRes.status} - ${errText}`);
    }

    const reader = geminiRes.body.getReader();
    const decoder = new TextDecoder();
    const encoder = new TextEncoder();
    let sseLineBuffer = '';
    let textBuffer = '';
    let fullMarkdown = '';
    let parsedMeta: Record<string, unknown> = { mode: isMealkitGeneration ? 'mealkit' : 'consult' };
    let metaMode = false;
    let rawMetaAcc = '';

    const customStream = new ReadableStream({
      async start(controller) {
        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            sseLineBuffer += decoder.decode(value, { stream: true });

            const lines = sseLineBuffer.split('\n');
            sseLineBuffer = lines.pop() || '';

            for (const line of lines) {
              if (!line.startsWith('data:')) continue;
              const jsonStr = line.slice(5).trim();
              if (!jsonStr || jsonStr === '[DONE]') continue;

              let piece = '';
              try {
                const parsed = JSON.parse(jsonStr);
                piece = parsed?.candidates?.[0]?.content?.parts?.[0]?.text || '';
              } catch {
                continue;
              }
              if (!piece) continue;

              if (metaMode) {
                rawMetaAcc += piece;
                continue;
              }

              textBuffer += piece;
              const sepIdx = textBuffer.indexOf('<<<SCT_META_JSON>>>');
              if (sepIdx !== -1) {
                const mdPart = textBuffer.slice(0, sepIdx);
                if (mdPart) {
                  fullMarkdown += mdPart;
                  controller.enqueue(
                    encoder.encode(`event: delta\ndata: ${JSON.stringify({ text: mdPart })}\n\n`)
                  );
                }
                rawMetaAcc += textBuffer.slice(sepIdx + '<<<SCT_META_JSON>>>'.length);
                textBuffer = '';
                metaMode = true;
              } else if (textBuffer.length > 24) {
                const safeEmit = textBuffer.slice(0, textBuffer.length - 24);
                textBuffer = textBuffer.slice(textBuffer.length - 24);
                fullMarkdown += safeEmit;
                controller.enqueue(
                  encoder.encode(`event: delta\ndata: ${JSON.stringify({ text: safeEmit })}\n\n`)
                );
              }
            }
          }

          if (!metaMode && textBuffer.length > 0) {
            fullMarkdown += textBuffer;
            controller.enqueue(
              encoder.encode(`event: delta\ndata: ${JSON.stringify({ text: textBuffer })}\n\n`)
            );
          }

          if (rawMetaAcc.trim()) {
            try {
              const startBrace = rawMetaAcc.indexOf('{');
              const endBrace = rawMetaAcc.lastIndexOf('}');
              if (startBrace !== -1 && endBrace !== -1) {
                parsedMeta = JSON.parse(rawMetaAcc.slice(startBrace, endBrace + 1));
              }
            } catch (e) {
              console.warn('[SCT-SSE-META-FALLBACK]:', e);
            }
          }

          await query(
            `INSERT INTO public.messages (conversation_id, role, content, meta_json, model_used)
            VALUES ($1, 'assistant', $2, $3::jsonb, $4)`,
            [activeConvId, fullMarkdown || '자문 생성 완료', JSON.stringify(parsedMeta), modelToUse]
          );

          let vaultId: string | number | null = null;
          let nextClarifyCount = currentReverseQCount;

          if (isMealkitGeneration) {
            const finalContentHtml = fullMarkdown || '밀키트 보고서 생성 완료';
            const specCheckResult = evaluateMealkitSpec(finalContentHtml);
            const factsPayload = {
              industry: industry || null,
              scaleMetric: scaleMetric || null,
              ...(typeof parsedMeta.facts === 'object' && parsedMeta.facts !== null
                ? parsedMeta.facts
                : {}),
            };

            // public.mealkit_vault 실존 컬럼 준수 (content_html, spec_check_json)
            const vaultRes = await query<{ id: string | number }>(
              `INSERT INTO public.mealkit_vault (
                subscription_id, user_id, conversation_id, title, doc_type, content_html, spec_check_json
              )
              VALUES ($1, $2, $3, $4, 'SAFETY_MEALKIT', $5, $6::jsonb)
              RETURNING id`,
              [
                session.subscriptionId,
                session.userId,
                activeConvId,
                `안전 밀키트 정밀 보고서 #${currentMealkitCount + 1}`,
                finalContentHtml,
                JSON.stringify({ ...specCheckResult, facts: factsPayload }),
              ]
            );
            vaultId = vaultRes.rows[0]?.id ?? null;

            // public.context_summaries 실존 컬럼 준수 (subscription_id, user_id, conversation_id, memory_tier, summary_text, facts_json)
            const summaryText =
              typeof parsedMeta.summaryText === 'string' && parsedMeta.summaryText.trim()
                ? parsedMeta.summaryText.trim()
                : `[밀키트 #${vaultId}] ${industry || ''} ${scaleMetric || ''}: ${finalContentHtml.slice(0, 350)}`;

            const existingSummary = await query<{ id: string | number }>(
              'SELECT id FROM public.context_summaries WHERE conversation_id = $1 AND user_id = $2 LIMIT 1',
              [activeConvId, session.userId]
            );
            if (existingSummary.rows.length > 0) {
              await query(
                `UPDATE public.context_summaries
                SET summary_text = $1, facts_json = $2::jsonb, expires_at = NOW() + INTERVAL '180 days', updated_at = NOW()
                WHERE id = $3`,
                [
                  summaryText,
                  JSON.stringify({ ...factsPayload, vaultId, summary7: parsedMeta.summary7 || null }),
                  existingSummary.rows[0].id,
                ]
              );
            } else {
              await query(
                `INSERT INTO public.context_summaries (
                  subscription_id, user_id, conversation_id, memory_tier, summary_text, facts_json
                )
                VALUES ($1, $2, $3, 'SESSION_SUMMARY', $4, $5::jsonb)`,
                [
                  session.subscriptionId,
                  session.userId,
                  activeConvId,
                  summaryText,
                  JSON.stringify({ ...factsPayload, vaultId, summary7: parsedMeta.summary7 || null }),
                ]
              );
            }

            await query(
              'UPDATE public.conversations SET mealkit_count = LEAST(mealkit_count + 1, 2), updated_at = NOW() WHERE id = $1',
              [activeConvId]
            );
          } else {
            const isClarifying = detectClarifyingQuestion(fullMarkdown, parsedMeta);
            if (isClarifying) {
              nextClarifyCount = Math.min(currentReverseQCount + 1, 6);
              await query(
                'UPDATE public.conversations SET clarify_count = LEAST(clarify_count + 1, 6), updated_at = NOW() WHERE id = $1',
                [activeConvId]
              );
            } else {
              await query('UPDATE public.conversations SET updated_at = NOW() WHERE id = $1', [activeConvId]);
            }

            const consultSummaryText =
              typeof parsedMeta.summaryText === 'string' && parsedMeta.summaryText.trim()
                ? parsedMeta.summaryText.trim()
                : '';

            if (consultSummaryText || parsedMeta.summary7) {
              const factsObj = {
                industry: industry || null,
                scaleMetric: scaleMetric || null,
                summary7: parsedMeta.summary7 || null,
                ...(typeof parsedMeta.facts === 'object' && parsedMeta.facts !== null
                  ? parsedMeta.facts
                  : {}),
              };
              const textToSave =
                consultSummaryText ||
                `${industry || ''} ${scaleMetric || ''} 자문 진행 중: ${fullMarkdown.slice(0, 280)}`;

              const existingSummary = await query<{ id: string | number }>(
                'SELECT id FROM public.context_summaries WHERE conversation_id = $1 AND user_id = $2 LIMIT 1',
                [activeConvId, session.userId]
              );
              if (existingSummary.rows.length > 0) {
                await query(
                  `UPDATE public.context_summaries
                  SET summary_text = $1, facts_json = $2::jsonb, expires_at = NOW() + INTERVAL '180 days', updated_at = NOW()
                  WHERE id = $3`,
                  [textToSave, JSON.stringify(factsObj), existingSummary.rows[0].id]
                );
              } else {
                await query(
                  `INSERT INTO public.context_summaries (
                    subscription_id, user_id, conversation_id, memory_tier, summary_text, facts_json
                  )
                  VALUES ($1, $2, $3, 'SESSION_SUMMARY', $4, $5::jsonb)`,
                  [
                    session.subscriptionId,
                    session.userId,
                    activeConvId,
                    textToSave,
                    JSON.stringify(factsObj),
                  ]
                );
              }
            }
          }

          const finalMeta = {
            ...parsedMeta,
            conversationId: activeConvId,
            clarifyCount: nextClarifyCount,
            quotaRemaining: updatedQuotaRemaining,
            ...(vaultId ? { vaultId } : {}),
          };

          controller.enqueue(encoder.encode(`event: meta\ndata: ${JSON.stringify(finalMeta)}\n\n`));
          controller.enqueue(
            encoder.encode(
              `event: done\ndata: ${JSON.stringify({
                conversationId: activeConvId,
                ...(vaultId ? { vaultId } : {}),
              })}\n\n`
            )
          );
        } catch (err) {
          const errMsg = err instanceof Error ? err.message : 'STREAM_ERROR';
          controller.enqueue(
            encoder.encode(
              `event: error\ndata: ${JSON.stringify({ code: 'STREAM_FAILED', message: errMsg })}\n\n`
            )
          );
        } finally {
          controller.close();
        }
      },
    });

    return new Response(customStream, {
      headers: {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
      },
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'UNKNOWN_ERROR';
    const status = message.startsWith('UNAUTHORIZED')
      ? 401
      : message.startsWith('QUOTA_EXHAUSTED') ||
        message.startsWith('FORBIDDEN') ||
        message.startsWith('EXPIRED')
      ? 403
      : 500;
    console.error('[SCT-CHAT-FATAL]:', message);
    return Response.json({ ok: false, error: 'CHAT_FATAL_ERROR', message }, { status });
  }
}
