app/page.tsx  

'use client';

import React, { useState, useEffect, useRef, useCallback } from 'react';

type StepType = 'STEP_1' | 'STEP_2' | 'STEP_3' | 'STEP_4' | 'STEP_5';

interface AuthSession {
  repEmail: string;
  accessKey: string;
  userLabel: string;
  loginPhone8: string;
  subscriptionId?: string | number;
  userId?: string | number;
  planTier: string;
  quotaRemaining: number;
  isMaster: boolean;
}

interface ChatMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  meta?: Record<string, unknown>;
}

const INDUSTRY_OPTIONS = [
  '건설업 (종합·전문건설)',
  '제조업 (기계·금속·화학·전자)',
  '물류·운수·창고업',
  '서비스·시설관리·유통업',
  '기타 사업장',
];

const SCALE_OPTIONS = [
  '5인 미만',
  '5인 이상 ~ 50인 미만',
  '50인 이상 ~ 300인 미만',
  '300인 이상',
];

export default function SafetyControlTowerPage() {
  const [step, setStep] = useState<StepType>('STEP_1');
  const [auth, setAuth] = useState<AuthSession | null>(null);
  const [sessionSyncing, setSessionSyncing] = useState<boolean>(false);

  // 입국 심사실 입력 상태 (PKG 2 gate-check 명세 100% 일치)
  const [repEmailInput, setRepEmailInput] = useState('');
  const [accessKeyInput, setAccessKeyInput] = useState('');
  const [userLabelInput, setUserLabelInput] = useState('');
  const [loginPhone8Input, setLoginPhone8Input] = useState('');
  const [gateLoading, setGateLoading] = useState(false);
  const [gateError, setGateError] = useState<string | null>(null);
  const [handoffUrl, setHandoffUrl] = useState<string | null>(null);

  // 현장 조건 & 상담 상태
  const [industry, setIndustry] = useState<string>(INDUSTRY_OPTIONS[0]);
  const [scaleMetric, setScaleMetric] = useState<string>(SCALE_OPTIONS[1]);
  const [conversationId, setConversationId] = useState<string | number | null>(null);
  const [clarifyCount, setClarifyCount] = useState<number>(0);
  const [mealkitCount, setMealkitCount] = useState<number>(0);
  const [forcedStop, setForcedStop] = useState<boolean>(false);

  // 채팅 & 스트리밍 상태
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [chatInput, setChatInput] = useState('');
  const [isStreaming, setIsStreaming] = useState(false);
  const [streamError, setStreamError] = useState<string | null>(null);

  // 밀키트 & A4 출력 iframe 참조
  const [mealkitMarkdown, setMealkitMarkdown] = useState<string>('');
  const [mealkitVaultId, setMealkitVaultId] = useState<string | number | null>(null);
  const iframeRef = useRef<HTMLIFrameElement | null>(null);
  const chatBottomRef = useRef<HTMLDivElement | null>(null);

  // 브라우저 환경 감지 (웨일 브라우저 안내용)
  const [isWhaleBrowser, setIsWhaleBrowser] = useState(false);

  // [Blocker 1 완벽 해결] Handoff 리다이렉트 진입 시 GET /api/gate-check로 쿠키 세션 복원 및 유효 인증 정보 동기화
  useEffect(() => {
    if (typeof window === 'undefined') return;

    const ua = navigator.userAgent.toLowerCase();
    setIsWhaleBrowser(ua.includes('whale'));

    const url = new URL(window.location.href);
    const stepParam = url.searchParams.get('step');
    const normalizedStep = stepParam ? stepParam.trim().toUpperCase() : null;

    if (url.searchParams.has('handoff')) {
      url.searchParams.delete('handoff');
      window.history.replaceState({}, '', url.pathname + (url.search ? url.search : ''));
    }

    if (normalizedStep && ['STEP_2', 'STEP_3', 'STEP_4', 'STEP_5'].includes(normalizedStep)) {
      const targetStep = normalizedStep as StepType;
      setSessionSyncing(true);

      fetch('/api/gate-check', {
        method: 'GET',
        credentials: 'include',
      })
        .then(async (res) => {
          const data = await res.json().catch(() => ({}));
          if (res.ok && data.ok) {
            setAuth({
              repEmail: String(data.rep_email || data.repEmail || ''),
              accessKey: String(data.access_key || data.accessKey || ''),
              userLabel: String(data.user_label || data.userLabel || '현장담당자'),
              loginPhone8: String(data.login_phone8 || data.loginPhone8 || '00000000'),
              subscriptionId: data.subscription_id,
              userId: data.user_id,
              planTier: String(data.plan_tier || 'PRO'),
              quotaRemaining: Number(data.quota_remaining ?? 1),
              isMaster: Boolean(data.is_master),
            });
            setStep(targetStep);
          } else {
            // 서버 쿠키 세션이 만료되었거나 무효한 경우 입국 심사실로 안전 복귀
            setStep('STEP_1');
            setGateError('이관된 세션이 만료되었거나 유효하지 않습니다. 다시 입국 심사를 진행해 주세요.');
          }
        })
        .catch(() => {
          setStep('STEP_1');
          setGateError('세션 확인 중 네트워크 오류가 발생했습니다. 다시 입국 심사를 진행해 주세요.');
        })
        .finally(() => {
          setSessionSyncing(false);
        });
    } else if (normalizedStep === 'STEP_1') {
      setStep('STEP_1');
    }
  }, []);

  useEffect(() => {
    chatBottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, isStreaming]);

  // 입국 심사실 인증 및 선택적 Handoff 토큰 발급
  const handleGateSubmit = async (e: React.FormEvent, issueHandoff = false) => {
    e.preventDefault();
    setGateError(null);
    setHandoffUrl(null);

    const trimmedKey = accessKeyInput.trim();
    const trimmedEmail = repEmailInput.trim().toLowerCase();
    const trimmedLabel = userLabelInput.trim() || '현장담당자';
    const digitsPhone = loginPhone8Input.replace(/\D/g, '').slice(-8);
    const validPhone8 = digitsPhone.length === 8 ? digitsPhone : '00000000';

    if (!trimmedKey) {
      setGateError('액세스 키(또는 마스터 키)를 입력해 주세요.');
      return;
    }

    setGateLoading(true);
    try {
      const res = await fetch('/api/gate-check', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({
          rep_email: trimmedEmail,
          access_key: trimmedKey,
          user_label: trimmedLabel,
          login_phone8: validPhone8,
          target_step: 'STEP_2',
          issue_handoff: issueHandoff,
        }),
      });

      const data = await res.json();
      if (!res.ok || !data.ok) {
        const errCode = data.error || 'AUTH_FAILED';
        const errorMap: Record<string, string> = {
          MISSING_ACCESS_KEY: '액세스 키가 누락되었습니다.',
          MISSING_REP_EMAIL: '구독 대표 이메일을 입력해 주세요.',
          SUBSCRIPTION_NOT_FOUND: '등록된 구독 이메일을 찾을 수 없습니다.',
          INVALID_ACCESS_KEY: '이메일과 액세스 키가 일치하지 않습니다.',
          SUBSCRIPTION_EXPIRED: '라이선스 이용 기간이 만료되었습니다.',
          MAX_USERS_EXCEEDED: '최대 등록 인원 한도를 초과했습니다.',
        };
        setGateError(errorMap[errCode] || `인증 실패 (${errCode})`);
        return;
      }

      // 메모리에만 세션 유지 (localStorage/sessionStorage 평문 저장 금지)
      setAuth({
        repEmail: trimmedEmail || (data.is_master ? 'admin@sct.local' : ''),
        accessKey: trimmedKey,
        userLabel: trimmedLabel,
        loginPhone8: validPhone8,
        subscriptionId: data.subscription_id,
        userId: data.user_id,
        planTier: data.plan_tier || 'TRIAL',
        quotaRemaining: Number(data.quota_remaining ?? 0),
        isMaster: Boolean(data.is_master),
      });

      if (issueHandoff && data.handoff?.handoff_token) {
        const origin = window.location.origin;
        const generatedUrl = `${origin}/?handoff=${encodeURIComponent(data.handoff.handoff_token)}`;
        setHandoffUrl(generatedUrl);
      } else {
        setStep('STEP_2');
      }
    } catch (err) {
      setGateError(err instanceof Error ? err.message : '네트워크 오류가 발생했습니다.');
    } finally {
      setGateLoading(false);
    }
  };

  // [Blocker 1, 2, 4 완벽 해결] SSE-JSON 표준 이벤트 파서 & /api/chat 호출 엔진
  const executeChatRequest = useCallback(
    async (options: { content?: string; isMealkitGeneration?: boolean; forceStopReverseQ?: boolean }) => {
      if (!auth) {
        setStreamError('인증 세션이 만료되었습니다. 다시 입국 심사를 진행해 주세요.');
        setStep('STEP_1');
        return;
      }

      const { content = '', isMealkitGeneration = false, forceStopReverseQ = false } = options;
      const isNewConversation = conversationId === null;
      setIsStreaming(true);
      setStreamError(null);

      if (content) {
        const userMsg: ChatMessage = {
          id: `usr_${Date.now()}`,
          role: 'user',
          content,
        };
        setMessages((prev) => [...prev, userMsg]);
      }

      const assistantMsgId = `ast_${Date.now() + 1}`;
      if (!isMealkitGeneration) {
        setMessages((prev) => [...prev, { id: assistantMsgId, role: 'assistant', content: '' }]);
      }

      try {
        // PKG 2 /api/chat 인증 헤더 규격 100% 일치 (쿠키 + Authorization Bearer + x-* 헤더 일관 전송)
        const requestHeaders: Record<string, string> = {
          'Content-Type': 'application/json',
          'x-user-label': auth.userLabel || '현장담당자',
          'x-login-phone8': auth.loginPhone8 || '00000000',
        };

        if (auth.accessKey) {
          requestHeaders['Authorization'] = `Bearer ${auth.accessKey}`;
          requestHeaders['x-access-key'] = auth.accessKey;
        }
        if (auth.repEmail) {
          requestHeaders['x-rep-email'] = auth.repEmail;
        }

        // [Blocker 4 해결] 첫 턴을 포함한 모든 요청에 industry, scaleMetric 최상위 필드 보장
        const requestBody = {
          conversationId,
          content: content || undefined,
          isMealkitGeneration,
          industry,
          scaleMetric,
          forceStopReverseQ,
        };

        const res = await fetch('/api/chat', {
          method: 'POST',
          headers: requestHeaders,
          credentials: 'include',
          body: JSON.stringify(requestBody),
        });

        const contentType = res.headers.get('content-type') || '';

        // 1. JSON 단건 응답 처리 (역질문 6회 도달 forcedStop 안내 또는 인증/요청 에러)
        if (contentType.includes('application/json')) {
          const jsonData = await res.json();
          if (!res.ok || !jsonData.ok) {
            throw new Error(jsonData.message || jsonData.error || `요청 처리 오류 (HTTP ${res.status})`);
          }

          if (jsonData.conversationId !== undefined && jsonData.conversationId !== null) {
            setConversationId(jsonData.conversationId);
          }

          if (jsonData.forcedStop) {
            setForcedStop(true);
            setClarifyCount(Number(jsonData.clarifyCount ?? 6));
            setMessages((prev) =>
              prev.map((m) =>
                m.id === assistantMsgId
                  ? {
                      ...m,
                      content:
                        jsonData.message ||
                        '무료 송곳 역질문 한도(6회)에 도달했습니다. 이제 7대 규격 밀키트 보고서를 생성해 주세요.',
                    }
                  : m
              )
            );
          }
          return;
        }

        if (!res.ok) {
          throw new Error(`서버 응답 오류 (HTTP ${res.status})`);
        }

        // 2. [Blocker 2 해결] 표준 SSE 블록(\n\n) 기반 event: / data: 명확한 매칭 파서
        if (!res.body) throw new Error('응답 스트림이 비어 있습니다.');
        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        let sseBuffer = '';
        let accumulatedText = '';
        let metaClarifyRecorded = false;
        let quotaDeductedInTurn = false;

        const processSseEventBlock = (rawBlock: string) => {
          const lines = rawBlock.split(/\r?\n/);
          let eventName = 'delta';
          const dataLines: string[] = [];

          for (const line of lines) {
            if (!line || line.startsWith(':')) continue;
            if (line.startsWith('event:')) {
              eventName = line.slice(6).trim();
            } else if (line.startsWith('data:')) {
              dataLines.push(line.slice(5).trim());
            }
          }

          if (dataLines.length === 0) return;
          const payloadStr = dataLines.join('\n');
          if (!payloadStr || payloadStr === '[DONE]') return;

          let payload: Record<string, unknown>;
          try {
            payload = JSON.parse(payloadStr);
          } catch {
            return;
          }

          if (eventName === 'delta') {
            const chunk = typeof payload.text === 'string' ? payload.text : '';
            if (chunk) {
              accumulatedText += chunk;
              if (isMealkitGeneration) {
                setMealkitMarkdown(accumulatedText);
              } else {
                setMessages((prev) =>
                  prev.map((m) => (m.id === assistantMsgId ? { ...m, content: accumulatedText } : m))
                );
              }
            }
          } else if (eventName === 'meta') {
            if (payload.conversationId !== undefined && payload.conversationId !== null) {
              setConversationId(payload.conversationId as string | number);
            }
            if (payload.vaultId !== undefined && payload.vaultId !== null) {
              setMealkitVaultId(payload.vaultId as string | number);
            }
            if (typeof payload.clarifyCount === 'number') {
              setClarifyCount(payload.clarifyCount);
              if (payload.clarifyCount >= 6) setForcedStop(true);
            } else if (!isMealkitGeneration && payload.hasClarifyingQuestion === true && !metaClarifyRecorded) {
              metaClarifyRecorded = true;
              setClarifyCount((prev) => {
                const next = prev + 1;
                if (next >= 6) setForcedStop(true);
                return next;
              });
            }
            if (typeof payload.quotaRemaining === 'number' && !auth.isMaster) {
              quotaDeductedInTurn = true;
              setAuth((prev) =>
                prev ? { ...prev, quotaRemaining: Math.max(0, Number(payload.quotaRemaining)) } : prev
              );
            }
          } else if (eventName === 'done') {
            if (payload.conversationId !== undefined && payload.conversationId !== null) {
              setConversationId(payload.conversationId as string | number);
            }
            if (payload.vaultId !== undefined && payload.vaultId !== null) {
              setMealkitVaultId(payload.vaultId as string | number);
            }
            if (isMealkitGeneration) {
              setMealkitCount((prev) => prev + 1);
              setStep('STEP_5');
            } else if (isNewConversation && !auth.isMaster && !quotaDeductedInTurn) {
              quotaDeductedInTurn = true;
              setAuth((prev) =>
                prev ? { ...prev, quotaRemaining: Math.max(0, prev.quotaRemaining - 1) } : prev
              );
            }
          } else if (eventName === 'error') {
            throw new Error(String(payload.message || payload.code || 'SSE 스트림 오류'));
          }
        };

        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          sseBuffer += decoder.decode(value, { stream: true });

          const blocks = sseBuffer.split(/\r?\n\r?\n/);
          sseBuffer = blocks.pop() || '';
          for (const block of blocks) {
            if (block.trim()) {
              processSseEventBlock(block);
            }
          }
        }

        if (sseBuffer.trim()) {
          processSseEventBlock(sseBuffer);
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : '자문 생성 중 오류가 발생했습니다.';
        setStreamError(msg);
        if (!isMealkitGeneration) {
          setMessages((prev) => prev.filter((m) => m.id !== assistantMsgId || m.content.length > 0));
        }
      } finally {
        setIsStreaming(false);
      }
    },
    [auth, conversationId, industry, scaleMetric]
  );

  // STEP_5 진입 시 iframe(public/index.html)에 밀키트 데이터 주입
  const syncMealkitToIframe = useCallback(() => {
    const win = iframeRef.current?.contentWindow as
      | (Window & {
          set_printable_mealkit?: (payload: {
            markdown: string;
            industry: string;
            scaleMetric: string;
            vaultId: string | number | null;
            repEmail: string;
            userLabel: string;
          }) => void;
        })
      | null;

    if (win && typeof win.set_printable_mealkit === 'function' && mealkitMarkdown) {
      win.set_printable_mealkit({
        markdown: mealkitMarkdown,
        industry,
        scaleMetric,
        vaultId: mealkitVaultId,
        repEmail: auth?.repEmail || '',
        userLabel: auth?.userLabel || '',
      });
    }
  }, [mealkitMarkdown, industry, scaleMetric, mealkitVaultId, auth]);

  useEffect(() => {
    if (step === 'STEP_5' && mealkitMarkdown) {
      const timer = setTimeout(syncMealkitToIframe, 200);
      return () => clearTimeout(timer);
    }
  }, [step, mealkitMarkdown, syncMealkitToIframe]);

  const handleSendChat = (e: React.FormEvent) => {
    e.preventDefault();
    if (!chatInput.trim() || isStreaming) return;
    const text = chatInput.trim();
    setChatInput('');
    executeChatRequest({ content: text, isMealkitGeneration: false });
  };

  const handleGenerateMealkit = () => {
    if (isStreaming) return;
    setMealkitMarkdown('');
    setStep('STEP_4');
    executeChatRequest({ isMealkitGeneration: true, forceStopReverseQ: true });
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col font-sans">
      {/* 상단 관제 헤더 */}
      <header className="border-b border-slate-800 bg-slate-900/90 backdrop-blur px-6 py-4 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <span className="inline-flex h-9 w-9 items-center justify-center rounded-lg bg-amber-500 text-slate-950 font-black text-lg">
            SCT
          </span>
          <div>
            <h1 className="text-lg font-bold tracking-tight text-white">
              안전관제탑 <span className="text-amber-400 text-xs font-mono ml-1">v110-4c (2026.10.27 개정법 기준)</span>
            </h1>
            <p className="text-xs text-slate-400">B2B 산업안전보건법 정밀 자문 및 7대 규격 밀키트 관제 시스템</p>
          </div>
        </div>

        {/* 단계 표시기 */}
        <nav className="flex items-center gap-1.5 text-xs">
          {[
            { id: 'STEP_1', label: '1. 입국심사' },
            { id: 'STEP_2', label: '2. 현장설정' },
            { id: 'STEP_3', label: '3. 송곳자문' },
            { id: 'STEP_4', label: '4. 밀키트생성' },
            { id: 'STEP_5', label: '5. A4출력' },
          ].map((item) => (
            <span
              key={item.id}
              className={`px-2.5 py-1 rounded font-medium ${
                step === item.id
                  ? 'bg-amber-500 text-slate-950 font-bold'
                  : 'bg-slate-800 text-slate-400'
              }`}
            >
              {item.label}
            </span>
          ))}
        </nav>

        {auth && (
          <div className="flex items-center gap-3 text-xs bg-slate-800/80 border border-slate-700 px-3 py-1.5 rounded-lg">
            <span className="text-amber-400 font-semibold">{auth.planTier}</span>
            <span className="text-slate-300">{auth.userLabel}</span>
            <span className="text-slate-400">|</span>
            <span className="text-emerald-400 font-mono">
              잔여 한도: {auth.isMaster ? '무제한' : `${auth.quotaRemaining}건`}
            </span>
          </div>
        )}
      </header>

      {/* 메인 워크스페이스 */}
      <main className="flex-1 max-w-5xl w-full mx-auto p-6 flex flex-col">
        {sessionSyncing && (
          <div className="my-auto text-center text-sm text-amber-300 animate-pulse">
            크롬 Handoff 보안 세션과 서버 자격 정보를 동기화하고 있습니다...
          </div>
        )}

        {/* STEP 1: 입국 심사실 */}
        {!sessionSyncing && step === 'STEP_1' && (
          <section className="max-w-lg mx-auto w-full my-auto bg-slate-900 border border-slate-800 rounded-2xl p-8 shadow-2xl">
            <div className="mb-6">
              <span className="text-xs font-semibold uppercase tracking-wider text-amber-400">GATE CONTROL</span>
              <h2 className="text-2xl font-bold text-white mt-1">안전관제탑 입국 심사실</h2>
              <p className="text-sm text-slate-400 mt-1">
                구독 대표 이메일과 발급받은 액세스 키, 담당자 식별 정보를 입력해 주세요.
              </p>
            </div>

            {isWhaleBrowser && (
              <div className="mb-5 p-3.5 rounded-xl bg-amber-500/10 border border-amber-500/40 text-xs text-amber-200 leading-relaxed">
                <strong>네이버 웨일 브라우저 감지:</strong> A4 정밀 인쇄 및 PDF 출력은 Chrome 브라우저에 최적화되어 있습니다.
                아래 <strong>[크롬 안전 이관(Handoff) 링크 발급]</strong>을 누르면 1회용 보안 토큰으로 즉시 전환할 수 있습니다.
              </div>
            )}

            <form onSubmit={(e) => handleGateSubmit(e, false)} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">구독 대표 이메일 (rep_email)</label>
                <input
                  type="email"
                  value={repEmailInput}
                  onChange={(e) => setRepEmailInput(e.target.value)}
                  placeholder="safety@company.co.kr (마스터키 사용 시 생략 가능)"
                  className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3.5 py-2.5 text-sm text-white focus:border-amber-500 focus:outline-none"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">액세스 키 (access_key) *</label>
                <input
                  type="password"
                  required
                  value={accessKeyInput}
                  onChange={(e) => setAccessKeyInput(e.target.value)}
                  placeholder="발급받은 라이선스 키 입력"
                  className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3.5 py-2.5 text-sm text-white focus:border-amber-500 focus:outline-none"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">담당자 라벨 (user_label)</label>
                  <input
                    type="text"
                    value={userLabelInput}
                    onChange={(e) => setUserLabelInput(e.target.value)}
                    placeholder="예: 안전팀_김과장"
                    className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3.5 py-2.5 text-sm text-white focus:border-amber-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">휴대폰 뒤 8자리 (login_phone8)</label>
                  <input
                    type="text"
                    maxLength={11}
                    value={loginPhone8Input}
                    onChange={(e) => setLoginPhone8Input(e.target.value)}
                    placeholder="예: 12345678"
                    className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3.5 py-2.5 text-sm text-white focus:border-amber-500 focus:outline-none"
                  />
                </div>
              </div>

              {gateError && (
                <div className="p-3 rounded-lg bg-rose-500/15 border border-rose-500/40 text-xs text-rose-300">
                  {gateError}
                </div>
              )}

              {handoffUrl && (
                <div className="p-3.5 rounded-lg bg-emerald-500/15 border border-emerald-500/40 text-xs text-emerald-200 space-y-2">
                  <p className="font-semibold">1회용 크롬 Handoff 보안 링크가 발급되었습니다 (10분 유효):</p>
                  <input
                    type="text"
                    readOnly
                    value={handoffUrl}
                    onClick={(e) => (e.target as HTMLInputElement).select()}
                    className="w-full bg-slate-950 border border-emerald-500/40 rounded px-2.5 py-1.5 text-emerald-300 font-mono text-[11px]"
                  />
                </div>
              )}

              <div className="pt-2 flex flex-col gap-2.5">
                <button
                  type="submit"
                  disabled={gateLoading}
                  className="w-full py-3 rounded-lg bg-amber-500 hover:bg-amber-400 disabled:opacity-50 text-slate-950 font-bold text-sm transition"
                >
                  {gateLoading ? '자격 검증 중...' : '입국 심사 통과 및 관제실 입장'}
                </button>

                <button
                  type="button"
                  disabled={gateLoading}
                  onClick={(e) => handleGateSubmit(e, true)}
                  className="w-full py-2.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 font-medium text-xs transition"
                >
                  크롬 안전 이관(Handoff) 1회용 토큰 발급
                </button>
              </div>
            </form>
          </section>
        )}

        {/* STEP 2: 현장 기본 조건 설정 */}
        {!sessionSyncing && step === 'STEP_2' && auth && (
          <section className="max-w-xl mx-auto w-full my-auto bg-slate-900 border border-slate-800 rounded-2xl p-8 shadow-xl space-y-6">
            <div>
              <span className="text-xs font-semibold text-amber-400">STEP 2 · FIELD CONTEXT</span>
              <h2 className="text-xl font-bold text-white mt-1">사업장 업종 및 상시 근로자 규모 설정</h2>
              <p className="text-xs text-slate-400 mt-1">
                2026.10.27 시행 개정 산업안전보건법(법률 제22122호) 적용 기준 판별을 위해 사업장 조건을 선택하세요.
              </p>
            </div>

            <div className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">표준 업종 분류</label>
                <select
                  value={industry}
                  onChange={(e) => setIndustry(e.target.value)}
                  className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3.5 py-2.5 text-sm text-white focus:border-amber-500 focus:outline-none"
                >
                  {INDUSTRY_OPTIONS.map((opt) => (
                    <option key={opt} value={opt}>
                      {opt}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">상시 근로자 수 (또는 공사금액 규모)</label>
                <select
                  value={scaleMetric}
                  onChange={(e) => setScaleMetric(e.target.value)}
                  className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3.5 py-2.5 text-sm text-white focus:border-amber-500 focus:outline-none"
                >
                  {SCALE_OPTIONS.map((opt) => (
                    <option key={opt} value={opt}>
                      {opt}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="flex items-center justify-between gap-3 pt-2">
              <button
                type="button"
                onClick={() => setStep('STEP_1')}
                className="px-4 py-2.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 font-medium text-xs transition"
              >
                ← 이전 단계로 돌아가기
              </button>

              <button
                type="button"
                onClick={() => setStep('STEP_3')}
                className="px-6 py-2.5 rounded-lg bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold text-sm transition"
              >
                정밀 자문실 입장 →
              </button>
            </div>
          </section>
        )}

        {/* STEP 3: 송곳 역질문 및 정밀 자문실 */}
        {!sessionSyncing && step === 'STEP_3' && auth && (
          <section className="flex-1 flex flex-col bg-slate-900 border border-slate-800 rounded-2xl overflow-hidden shadow-xl">
            {/* 상단 컨텍스트 바 */}
            <div className="bg-slate-800/70 border-b border-slate-700 px-5 py-3 flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="flex flex-wrap items-center gap-2.5">
                <button
                  type="button"
                  disabled={isStreaming}
                  onClick={() => setStep('STEP_2')}
                  className="px-2.5 py-1 rounded bg-slate-700 hover:bg-slate-600 disabled:opacity-40 text-slate-200 font-medium transition"
                >
                  ← 이전 단계로 돌아가기
                </button>
                <span className="px-2 py-0.5 rounded bg-slate-700 text-amber-300 font-medium">{industry}</span>
                <span className="px-2 py-0.5 rounded bg-slate-700 text-sky-300 font-medium">{scaleMetric}</span>
                <span className="text-slate-300 font-mono">
                  송곳 역질문: <strong>{clarifyCount}/6회</strong>
                </span>
              </div>

              <div className="flex items-center gap-2">
                <span className="text-slate-400">밀키트 발행: {mealkitCount}/2회</span>
                <button
                  type="button"
                  disabled={isStreaming || messages.length === 0 || (!auth.isMaster && mealkitCount >= 2)}
                  onClick={handleGenerateMealkit}
                  className="px-3.5 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 disabled:opacity-40 text-slate-950 font-bold text-xs transition"
                >
                  7대 규격 밀키트 보고서 생성
                </button>
              </div>
            </div>

            {/* 메시지 타임라인 */}
            <div className="flex-1 overflow-y-auto p-5 space-y-4 max-h-[58vh]">
              {messages.length === 0 && (
                <div className="text-center py-12 text-slate-400 text-sm space-y-2">
                  <p className="text-slate-200 font-semibold">현장 안전보건 이슈 또는 점검 질의를 입력해 주세요.</p>
                  <p className="text-xs">
                    최대 6회의 송곳 역질문을 통해 현장 조건을 정밀 확정한 뒤, 7대 규격 B2B 밀키트 보고서를 발행합니다.
                  </p>
                </div>
              )}

              {messages.map((m) => (
                <div
                  key={m.id}
                  className={`flex ${m.role === 'user' ? 'justify-end' : 'justify-start'}`}
                >
                  <div
                    className={`max-w-[82%] rounded-2xl px-4 py-3 text-sm whitespace-pre-wrap leading-relaxed ${
                      m.role === 'user'
                        ? 'bg-amber-500 text-slate-950 font-medium'
                        : 'bg-slate-800 text-slate-100 border border-slate-700'
                    }`}
                  >
                    {m.content || (isStreaming ? '법령 인덱스 대조 및 자문 생성 중...' : '')}
                  </div>
                </div>
              ))}
              <div ref={chatBottomRef} />
            </div>

            {streamError && (
              <div className="mx-5 mb-3 p-3 rounded-lg bg-rose-500/15 border border-rose-500/40 text-xs text-rose-300">
                {streamError}
              </div>
            )}

            {/* 하단 입력창 또는 역질문 6회 도달 시 밀키트 강제 전환 배너 */}
            <div className="border-t border-slate-800 p-4 bg-slate-950/60">
              {forcedStop || clarifyCount >= 6 ? (
                <div className="flex flex-wrap items-center justify-between gap-3 p-3.5 rounded-xl bg-amber-500/15 border border-amber-500/50">
                  <div className="text-xs text-amber-200">
                    <strong>무료 송곳 역질문 한도(6회)에 도달했습니다.</strong> 확정된 현장 조건으로 7대 규격 밀키트 보고서를 생성해 주세요.
                  </div>
                  <button
                    type="button"
                    disabled={isStreaming || (!auth.isMaster && mealkitCount >= 2)}
                    onClick={handleGenerateMealkit}
                    className="px-4 py-2 rounded-lg bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold text-xs transition"
                  >
                    7대 규격 밀키트 즉시 생성 →
                  </button>
                </div>
              ) : (
                <form onSubmit={handleSendChat} className="flex gap-2.5">
                  <input
                    type="text"
                    value={chatInput}
                    onChange={(e) => setChatInput(e.target.value)}
                    disabled={isStreaming}
                    placeholder="질의 내용을 입력하세요 (예: 상시근로자 35명 제조업에서 안전보건관리담당자 선임 의무 및 법적 근거)"
                    className="flex-1 rounded-xl bg-slate-900 border border-slate-700 px-4 py-2.5 text-sm text-white focus:border-amber-500 focus:outline-none"
                  />
                  <button
                    type="submit"
                    disabled={isStreaming || !chatInput.trim()}
                    className="px-5 py-2.5 rounded-xl bg-amber-500 hover:bg-amber-400 disabled:opacity-40 text-slate-950 font-bold text-sm transition"
                  >
                    {isStreaming ? '전송 중...' : '질의 전송'}
                  </button>
                </form>
              )}
            </div>
          </section>
        )}

        {/* STEP 4: 7대 규격 밀키트 실시간 생성 화면 */}
        {!sessionSyncing && step === 'STEP_4' && (
          <section className="flex-1 bg-slate-900 border border-slate-800 rounded-2xl p-6 flex flex-col justify-between space-y-4">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div>
                <span className="text-xs font-semibold text-emerald-400">STEP 4 · MEALKIT ENGINE (GEMINI 2.5 PRO)</span>
                <h2 className="text-lg font-bold text-white">7대 규격 B2B 안전 밀키트 보고서 생성 중</h2>
              </div>
              <span className="text-xs font-mono text-amber-400 animate-pulse">
                {isStreaming ? '스트리밍 조판 중...' : '생성 완료'}
              </span>
            </div>

            <div className="flex-1 bg-slate-950 border border-slate-800 rounded-xl p-5 overflow-y-auto max-h-[55vh] text-xs font-mono text-slate-300 whitespace-pre-wrap leading-relaxed">
              {mealkitMarkdown || '2026.10.27 개정 산업안전보건법(법률 제22122호) 조문 및 7대 규격 섹션을 조판하고 있습니다...'}
            </div>

            <div className="flex items-center justify-between pt-1">
              <button
                type="button"
                disabled={isStreaming}
                onClick={() => setStep('STEP_3')}
                className="px-4 py-2.5 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 border border-slate-700 text-slate-200 font-medium text-xs transition"
              >
                ← 이전 단계로 돌아가기
              </button>

              {!isStreaming && mealkitMarkdown && (
                <button
                  type="button"
                  onClick={() => setStep('STEP_5')}
                  className="px-5 py-2.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-sm"
                >
                  A4 정밀 출력 및 서버 검증 게이트 이동 →
                </button>
              )}
            </div>
          </section>
        )}

        {/* STEP 5: A4 출력 & 서버 7대 규격 게이트 검증 뷰어 */}
        {!sessionSyncing && step === 'STEP_5' && (
          <section className="flex-1 flex flex-col space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 bg-slate-900 border border-slate-800 rounded-xl px-4 py-3">
              <div className="flex items-center gap-3 text-xs">
                <button
                  type="button"
                  onClick={() => setStep('STEP_3')}
                  className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 font-medium"
                >
                  ← 이전 단계로 돌아가기
                </button>
                <span className="text-slate-400">
                  문서 보관 ID: <strong className="text-amber-400 font-mono">{mealkitVaultId ?? 'PENDING'}</strong>
                </span>
              </div>

              <button
                type="button"
                onClick={syncMealkitToIframe}
                className="px-3.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200"
              >
                보고서 재동기화
              </button>
            </div>

            <div className="flex-1 bg-white rounded-xl overflow-hidden border border-slate-700 min-h-[72vh]">
              <iframe
                ref={iframeRef}
                src="/index.html"
                onLoad={syncMealkitToIframe}
                title="안전관제탑 B2B A4 밀키트 출력 뷰어"
                className="w-full h-[74vh] border-0"
              />
            </div>
          </section>
        )}
      </main>
    </div>
  );
}