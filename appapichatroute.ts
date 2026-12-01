app/api/chat/route.ts

import { NextRequest } from 'next/server';
import { query, withTransaction, verifyKeyInPool } from '@/lib/db';
import crypto from 'crypto';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';
export const maxDuration = 60;

const GEMINI_API_KEY = process.env.GEMINI_API_KEY;
const ADMIN_MASTER_KEYS = process.env.ADMIN_MASTER_KEYS;
const RESCUE_KEYS = process.env.RESCUE_KEYS;

interface AuthContext {
  subscriptionId: string | number;
  userId: string | number;
  planTier: string;
  quotaRemaining: number;
  isMasterKey: boolean;
}

function sanitizePhone8(rawPhone: string | null): string {
  if (!rawPhone) return '00000000';
  const digits = rawPhone.replace(/\D/g, '');
  if (digits.length >= 8) return digits.slice(-8);
  return '00000000';
}

/**
 * 엄격한 구독자 인증 (PKG 1 public.users 정식 컬럼 user_label, login_phone8 준수)
 */
async function authorizeChat(req: NextRequest): Promise<AuthContext> {
  const authHeader = req.headers.get('authorization');
  const inputKey = authHeader ? authHeader.replace(/^Bearer\s+/i, '').trim() : (req.headers.get('x-access-key') || '').trim();
  const repEmail = (req.headers.get('x-rep-email') || '').trim().toLowerCase();
  const userLabel = (req.headers.get('x-user-label') || req.headers.get('x-user-name') || 'DEFAULT').trim();
  const loginPhone8 = sanitizePhone8(req.headers.get('x-login-phone8'));
  const pinHash = crypto.createHash('sha256').update('0000').digest('hex');

  if (!inputKey) throw new Error('UNAUTHORIZED: 인증 키 누락');

  // 1. 마스터키 최우선 검증
  if (verifyKeyInPool(inputKey, ADMIN_MASTER_KEYS)) {
    const subRes = await query(
      `INSERT INTO public.subscriptions
         (rep_email, plan_tier, status, quota_total, quota_used, max_users, access_key_hash, start_date, expires_at, sheet_synced_at)
       VALUES ('admin@sct.local', 'ULTRA', 'ACTIVE', 999999, 0, 999, 'MASTER_KEY_POOL', NOW(), NOW() + INTERVAL '10 years', NOW())
       ON CONFLICT (rep_email) DO UPDATE SET status = 'ACTIVE', sheet_synced_at = NOW()
       RETURNING id`
    );
    const subId = subRes.rows[0].id;

    const existingUsr = await query(
      'SELECT id FROM public.users WHERE subscription_id = $1 AND user_label = $2 LIMIT 1',
      [subId, 'MASTER_ADMIN']
    );
    let usrId: string | number;
    if (existingUsr.rows.length > 0) {
      usrId = existingUsr.rows[0].id;
    } else {
      const masterPinHash = crypto.createHash('sha256').update('MASTER_ADMIN_PIN').digest('hex');
      const insUsr = await query(
        'INSERT INTO public.users (subscription_id, user_label, login_phone8, pin_hash, is_active) VALUES ($1, $2, $3, $4, true) RETURNING id',
        [subId, 'MASTER_ADMIN', '00000000', masterPinHash]
      );
      usrId = insUsr.rows[0].id;
    }

    return {
      subscriptionId: subId,
      userId: usrId,
      planTier: 'ULTRA',
      quotaRemaining: 999999,
      isMasterKey: true,
    };
  }

  // 2. 일반 구독자 엄격 검증
  if (!repEmail) throw new Error('UNAUTHORIZED: 대표 이메일(x-rep-email) 누락');

  const keyHash = crypto.createHash('sha256').update(inputKey).digest('hex');
  const isRescue = verifyKeyInPool(inputKey, RESCUE_KEYS);

  const subRes = await query(
    `SELECT id, plan_tier, status, quota_total, quota_used, start_date, expires_at, access_key_hash
     FROM public.subscriptions
     WHERE LOWER(rep_email) = $1
     LIMIT 1`,
    [repEmail]
  );

  if (subRes.rows.length === 0) throw new Error('FORBIDDEN: 유효하지 않은 구독 이메일');
  const sub = subRes.rows[0];

  if (sub.access_key_hash !== keyHash && sub.access_key_hash !== inputKey && !isRescue) {
    throw new Error('FORBIDDEN: 구독 이메일과 인증 키 불일치');
  }
  if (sub.status !== 'ACTIVE') throw new Error(`FORBIDDEN: 구독 상태(${sub.status})`);
  if (sub.start_date && new Date(sub.start_date) > new Date()) throw new Error('FORBIDDEN: 이용 시작일 미도래');
  if (new Date(sub.expires_at) < new Date()) throw new Error('EXPIRED: 라이선스 만료');

  const existingUsr = await query(
    'SELECT id, is_active FROM public.users WHERE subscription_id = $1 AND user_label = $2 LIMIT 1',
    [sub.id, userLabel]
  );

  let usrId: string | number;
  if (existingUsr.rows.length > 0) {
    if (!existingUsr.rows[0].is_active) throw new Error('FORBIDDEN: 비활성 직원 계정');
    usrId = existingUsr.rows[0].id;
  } else {
    const insUsr = await query(
      'INSERT INTO public.users (subscription_id, user_label, login_phone8, pin_hash, is_active) VALUES ($1, $2, $3, $4, true) RETURNING id',
      [sub.id, userLabel, loginPhone8, pinHash]
    );
    usrId = insUsr.rows[0].id;
  }

  return {
    subscriptionId: sub.id,
    userId: usrId,
    planTier: sub.plan_tier,
    quotaRemaining: Math.max(0, Number(sub.quota_total) - Number(sub.quota_used)),
    isMasterKey: false,
  };
}

/**
 * AI 응답 텍스트에서 실제 역질문 포함 여부 판별
 */
function detectClarifyingQuestion(markdown: string, meta: Record<string, unknown>): boolean {
  if (typeof meta.hasClarifyingQuestion === 'boolean') {
    return meta.hasClarifyingQuestion;
  }
  const hasQuestionMark = markdown.includes('?') || markdown.includes('？');
  const hasClarifyCue = /(확인해\s*주세요|알려\s*주세요|여쭙겠습니다|질문\s*\d+|해당\s*여부)/.test(markdown);
  return hasQuestionMark && hasClarifyCue;
}

/**
 * 밀키트 본문 서버 자체 7대 규격 + 26.10.27 기준일 + 구법 0건 검증 (spec_check_json 생성용)
 */
function evaluateMealkitSpec(contentHtml: string) {
  const missingSections: string[] = [];
  for (let i = 1; i <= 7; i++) {
    if (!contentHtml.includes(`## ${i}.`)) {
      missingSections.push(`섹션 ${i} (## ${i}.)`);
    }
  }
  const hasValidDateRef = contentHtml.includes('2026.10.27') || contentHtml.includes('법률 제22122호');
  if (!hasValidDateRef) {
    missingSections.push('적용 기준일(2026.10.27 개정 산안법 제22122호) 명시 누락');
  }
  const deprecatedLawFound = contentHtml.includes('2023-19') || contentHtml.includes('제2023-19호');
  const passed = missingSections.length === 0 && !deprecatedLawFound;

  return {
    passed,
    missingSections,
    deprecatedLawFound,
    checkedAt: new Date().toISOString(),
  };
}

export async function POST(req: NextRequest) {
  try {
    const session = await authorizeChat(req);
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
    if (!GEMINI_API_KEY) {
      return Response.json({ ok: false, error: 'SERVER_MISCONFIGURED: GEMINI_API_KEY' }, { status: 500 });
    }

    let activeConvId: string | number | null = conversationId || null;
    let currentReverseQCount = 0;
    let currentMealkitCount = 0;

    if (activeConvId) {
      const convRes = await query(
        'SELECT clarify_count, mealkit_count FROM public.conversations WHERE id = $1 AND subscription_id = $2',
        [activeConvId, session.subscriptionId]
      );
      if (convRes.rows.length > 0) {
        currentReverseQCount = Number(convRes.rows[0].clarify_count || 0);
        currentMealkitCount = Number(convRes.rows[0].mealkit_count || 0);
      } else {
        activeConvId = null;
      }
    }

    // 신규 상담 시 트랜잭션 내 SELECT ... FOR UPDATE 행 잠금으로 최신 quota_remaining 원자적 검증·차감
    if (!activeConvId) {
      const idempotencyKey = `sct_deduct_${session.subscriptionId}_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
      activeConvId = await withTransaction(async (client) => {
        const subLockRes = await client.query(
          'SELECT quota_total, quota_used FROM public.subscriptions WHERE id = $1 FOR UPDATE',
          [session.subscriptionId]
        );
        if (subLockRes.rows.length === 0) {
          throw new Error('FORBIDDEN: 구독 정보를 찾을 수 없습니다.');
        }

        const latestRemaining = Math.max(
          0,
          Number(subLockRes.rows[0].quota_total) - Number(subLockRes.rows[0].quota_used)
        );

        if (!session.isMasterKey && latestRemaining <= 0) {
          throw new Error('QUOTA_EXHAUSTED: 사용 한도 초과');
        }

        const cRes = await client.query(
          `INSERT INTO public.conversations (subscription_id, user_id, title, clarify_count, mealkit_count, context_json)
           VALUES ($1, $2, $3, 0, 0, $4::jsonb) RETURNING id`,
          [
            session.subscriptionId,
            session.userId,
            content ? String(content).substring(0, 30) : '새 안전 상담',
            JSON.stringify({ industry: industry || null, scaleMetric: scaleMetric || null }),
          ]
        );
        const cid = cRes.rows[0].id;

        if (!session.isMasterKey) {
          const newBalance = latestRemaining - 1;
          await client.query(
            `INSERT INTO public.quota_events (idempotency_key, subscription_id, conversation_id, event_type, delta, balance_after)
             VALUES ($1, $2, $3, 'SESSION_DEDUCT', -1, $4)`,
            [idempotencyKey, session.subscriptionId, cid, newBalance]
          );
          await client.query(
            'UPDATE public.subscriptions SET quota_used = quota_used + 1, sheet_synced_at = NOW() WHERE id = $1',
            [session.subscriptionId]
          );
        }
        return cid;
      });
    }

    // [역마진 방어] 밀키트 2회 하드 캡 / 무료 역질문 6회 도달 시 안내 전환
    if (!session.isMasterKey) {
      if (isMealkitGeneration && currentMealkitCount >= 2) {
        return Response.json({ ok: false, error: 'LIMIT_REACHED: 밀키트 발행 횟수 초과 (최대 2회)' }, { status: 403 });
      }
      if (!isMealkitGeneration && currentReverseQCount >= 6 && !forceStopReverseQ) {
        return Response.json({
          ok: true,
          forcedStop: true,
          nextAction: 'GENERATE_MEALKIT',
          conversationId: activeConvId,
          clarifyCount: currentReverseQCount,
          message: '무료 송곳 역질문 한도(6회)에 도달했습니다. 지금까지 확인된 현장 조건으로 7대 규격 밀키트 보고서를 생성해 주세요.',
        });
      }
    }

    if (content) {
      await query(
        'INSERT INTO public.messages (conversation_id, role, content) VALUES ($1, $2, $3)',
        [activeConvId, 'user', content]
      );
    }

    const lawRes = await query(
      'SELECT law_code, law_name, effective_date FROM public.law_index ORDER BY law_code ASC LIMIT 25'
    );
    const lawSummary = lawRes.rows
      .map((l) => `- ${l.law_name} (${l.law_code}, 시행일: ${l.effective_date || '2026-10-27'})`)
      .join('\n');

    const modelToUse = isMealkitGeneration ? 'gemini-2.5-pro' : 'gemini-2.5-flash';
    const systemPrompt = `[안전관제탑 v110-4c 표준 자문 규칙]
1. 최신성: 2026년 10월 27일 시행 개정 산업안전보건법(법률 제22122호) 및 등록 법령 기준 적용. 폐지 구법(제2023-19호) 인용 엄금.
2. 문체: 구어체·감탄사 배제, 법적 근거·책임 주체·의무 이행 기준 중심의 전문 자문 문체.
3. 조문 표기: [법령명 제O조 제O항 / 안전보건규칙 제O조] 형식 명시. 미검증 조문 환각 엄금.
4. 밀키트 7대 규격: 밀키트 발행 시 ## 1.~## 7. 필수 섹션 및 적용 기준일(2026.10.27) 명시.
5. 출력 프로토콜: 본문 마크다운 출력 완료 후 반드시 <<<SCT_META_JSON>>> 구분자를 출력하고 그 뒤에 JSON 메타데이터를 출력.
   - JSON 필드 예시: {"mode":"consult","hasClarifyingQuestion":true,"facts":{"industry":"...","scale":"..."},"summary7":{"s1":"...","s2":"...","s3":"...","s4":"...","s5":"...","s6":"...","s7":"..."}}

[등록 기준 법령 인덱스]
${lawSummary || '- 산업안전보건법 (법률 제22122호, 시행일: 2026-10-27)'}

[현재 세션 컨텍스트]
- 업종: ${industry || '미지정'} / 규모: ${scaleMetric || '미지정'}
- 누적 역질문: ${currentReverseQCount}/6 / 밀키트 발행: ${currentMealkitCount}/2`;

    const historyRes = await query(
      'SELECT role, content FROM public.messages WHERE conversation_id = $1 ORDER BY created_at ASC LIMIT 12',
      [activeConvId]
    );

    const contentsPayload = historyRes.rows.map((r) => ({
      role: r.role === 'assistant' ? 'model' : 'user',
      parts: [{ text: r.content }],
    }));

    if (!content && isMealkitGeneration) {
      contentsPayload.push({
        role: 'user',
        parts: [{ text: '위 상담 내용과 현장 조건을 바탕으로 7대 규격(## 1.~## 7.) B2B 밀키트 정밀 보고서를 작성해 주세요. 본문 끝에 <<<SCT_META_JSON>>> 및 facts, summary7 요약을 포함해 주세요.' }],
      });
    }

    const geminiUrl = `https://generativelanguage.googleapis.com/v1beta/models/${modelToUse}:streamGenerateContent?alt=sse&key=${GEMINI_API_KEY}`;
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
                  controller.enqueue(encoder.encode(`event: delta\ndata: ${JSON.stringify({ text: mdPart })}\n\n`));
                }
                rawMetaAcc += textBuffer.slice(sepIdx + '<<<SCT_META_JSON>>>'.length);
                textBuffer = '';
                metaMode = true;
              } else if (textBuffer.length > 24) {
                const safeEmit = textBuffer.slice(0, textBuffer.length - 24);
                textBuffer = textBuffer.slice(textBuffer.length - 24);
                fullMarkdown += safeEmit;
                controller.enqueue(encoder.encode(`event: delta\ndata: ${JSON.stringify({ text: safeEmit })}\n\n`));
              }
            }
          }

          if (!metaMode && textBuffer.length > 0) {
            fullMarkdown += textBuffer;
            controller.enqueue(encoder.encode(`event: delta\ndata: ${JSON.stringify({ text: textBuffer })}\n\n`));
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
            'INSERT INTO public.messages (conversation_id, role, content, meta_json) VALUES ($1, $2, $3, $4::jsonb)',
            [activeConvId, 'assistant', fullMarkdown || '자문 생성 완료', JSON.stringify(parsedMeta)]
          );

          // [Blocker 3 & 4 해결]
          // 1) public.mealkit_vault 정식 컬럼(content_html, spec_check_json, facts_json)에 저장
          // 2) public.context_summaries: UNIQUE 제약이 없으므로 SELECT 후 UPDATE / INSERT 안전 분기
          let vaultId: string | number | null = null;
          if (isMealkitGeneration) {
            const finalContentHtml = fullMarkdown || '밀키트 보고서 생성 완료';
            const specCheckResult = evaluateMealkitSpec(finalContentHtml);
            const factsPayload = {
              industry: industry || null,
              scaleMetric: scaleMetric || null,
              ...(typeof parsedMeta.facts === 'object' && parsedMeta.facts !== null ? parsedMeta.facts : {}),
            };

            const vaultRes = await query(
              `INSERT INTO public.mealkit_vault
                 (conversation_id, subscription_id, user_id, doc_type, title, content_html, spec_check_json, facts_json)
               VALUES ($1, $2, $3, 'SAFETY_MEALKIT', $4, $5, $6::jsonb, $7::jsonb)
               RETURNING id`,
              [
                activeConvId,
                session.subscriptionId,
                session.userId,
                `안전 밀키트 정밀 보고서 #${currentMealkitCount + 1}`,
                finalContentHtml,
                JSON.stringify(specCheckResult),
                JSON.stringify(factsPayload),
              ]
            );
            vaultId = vaultRes.rows[0]?.id ?? null;

            const summaryPayload = JSON.stringify({
              industry: industry || null,
              scaleMetric: scaleMetric || null,
              vaultId,
              specCheck: specCheckResult,
              summary7: parsedMeta.summary7 || null,
              excerpt: finalContentHtml.slice(0, 600),
            });

            const existingSummary = await query(
              'SELECT id FROM public.context_summaries WHERE conversation_id = $1 LIMIT 1',
              [activeConvId]
            );
            if (existingSummary.rows.length > 0) {
              await query(
                'UPDATE public.context_summaries SET summary_json = $1::jsonb, updated_at = NOW() WHERE id = $2',
                [summaryPayload, existingSummary.rows[0].id]
              );
            } else {
              await query(
                `INSERT INTO public.context_summaries (conversation_id, subscription_id, summary_json, updated_at)
                 VALUES ($1, $2, $3::jsonb, NOW())`,
                [activeConvId, session.subscriptionId, summaryPayload]
              );
            }

            await query(
              'UPDATE public.conversations SET mealkit_count = mealkit_count + 1, updated_at = NOW() WHERE id = $1',
              [activeConvId]
            );
          } else {
            const isClarifying = detectClarifyingQuestion(fullMarkdown, parsedMeta);
            if (isClarifying) {
              await query(
                'UPDATE public.conversations SET clarify_count = clarify_count + 1, updated_at = NOW() WHERE id = $1',
                [activeConvId]
              );
            } else {
              await query(
                'UPDATE public.conversations SET updated_at = NOW() WHERE id = $1',
                [activeConvId]
              );
            }

            if (parsedMeta.summary7) {
              const consultSummaryPayload = JSON.stringify({
                industry: industry || null,
                scaleMetric: scaleMetric || null,
                summary7: parsedMeta.summary7,
              });
              const existingSummary = await query(
                'SELECT id FROM public.context_summaries WHERE conversation_id = $1 LIMIT 1',
                [activeConvId]
              );
              if (existingSummary.rows.length > 0) {
                await query(
                  'UPDATE public.context_summaries SET summary_json = $1::jsonb, updated_at = NOW() WHERE id = $2',
                  [consultSummaryPayload, existingSummary.rows[0].id]
                );
              } else {
                await query(
                  `INSERT INTO public.context_summaries (conversation_id, subscription_id, summary_json, updated_at)
                   VALUES ($1, $2, $3::jsonb, NOW())`,
                  [activeConvId, session.subscriptionId, consultSummaryPayload]
                );
              }
            }
          }

          const finalMeta = {
            ...parsedMeta,
            conversationId: activeConvId,
            ...(vaultId ? { vaultId } : {}),
          };

          controller.enqueue(encoder.encode(`event: meta\ndata: ${JSON.stringify(finalMeta)}\n\n`));
          controller.enqueue(
            encoder.encode(
              `event: done\ndata: ${JSON.stringify({ conversationId: activeConvId, ...(vaultId ? { vaultId } : {}) })}\n\n`
            )
          );
        } catch (err) {
          const errMsg = err instanceof Error ? err.message : 'STREAM_ERROR';
          controller.enqueue(encoder.encode(`event: error\ndata: ${JSON.stringify({ code: 'STREAM_FAILED', message: errMsg })}\n\n`));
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
    const status = message.startsWith('QUOTA_EXHAUSTED') || message.startsWith('FORBIDDEN') ? 403 : 500;
    console.error('[SCT-CHAT-FATAL]:', message);
    return Response.json({ ok: false, error: 'CHAT_FATAL_ERROR', message }, { status });
  }
}
```[cite: 2]

---

7번~9번 파일 커밋을 마치시면 **"다음 (pkg3)"**이라고 입력해 주세요. 마지막 10번(`app/page.tsx`)과 11번(`public/index.html`) 파일도 바로 전체 코드블록으로 올려드릴게요.