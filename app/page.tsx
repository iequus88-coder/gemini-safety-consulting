'use client';

import React, { useCallback, useEffect, useRef, useState } from 'react';
import { useRouter } from 'next/navigation';

interface SessionData {
  user: {
    id: string | number;
    subscription_id: string | number;
    user_label: string;
    login_phone8: string;
    auth_origin: 'NORMAL' | 'EMERGENCY';
  };
  subscription: {
    id: string | number;
    rep_email: string;
    company_name: string;
    plan_tier: string;
    status: string;
    expires_at: string;
    quota_total: number;
    quota_used: number;
    quota_remaining: number;
    max_users: number;
    is_master: boolean;
  };
}

interface ConversationSummary {
  id: string | number;
  title: string;
  clarify_count: number;
  mealkit_count: number;
  updated_at: string;
}

interface MealkitItem {
  id: string | number;
  conversation_id: string | number | null;
  title: string;
  content_html: string;
  spec_check_json?: {
    passed?: boolean;
    missingSections?: string[];
    deprecatedLawFound?: boolean;
  };
  expires_at: string;
  created_at: string;
}

interface ChatMessage {
  role: 'user' | 'assistant';
  content: string;
}

const INITIAL_WELCOME: ChatMessage = {
  role: 'assistant',
  content:
    '안녕하십니까. 회사의 법적 리스크를 통제·지원하는 안전관제탑(v110-5H)입니다.\n현장 공종, 설비, 근로자 수, 법규 질의를 입력해 주시면 핵심 쟁점을 정밀 역질문(최대 6회)으로 진단한 뒤 A4 7대 규격 맞춤형 안전 밀키트를 생성해 드립니다.',
};

export default function SafetyControlTowerHome() {
  const router = useRouter();
  const [session, setSession] = useState<SessionData | null>(null);
  const [loading, setLoading] = useState(true);

  const [conversations, setConversations] = useState<ConversationSummary[]>([]);
  const [mealkits, setMealkits] = useState<MealkitItem[]>([]);
  const [sidebarOpen, setSidebarOpen] = useState(false);

  const [conversationId, setConversationId] = useState<string | number | null>(null);
  const [messages, setMessages] = useState<ChatMessage[]>([INITIAL_WELCOME]);
  const [clarifyCount, setClarifyCount] = useState(0);
  const [mealkitCount, setMealkitCount] = useState(0);
  const [forcedStop, setForcedStop] = useState(false);

  const [industry, setIndustry] = useState('');
  const [scaleMetric, setScaleMetric] = useState('');
  const [input, setInput] = useState('');
  const [sending, setSending] = useState(false);
  const [generatingMealkit, setGeneratingMealkit] = useState(false);
  const [statusError, setStatusError] = useState<string | null>(null);

  const [activeMealkit, setActiveMealkit] = useState<MealkitItem | null>(null);
  const [copiedNotice, setCopiedNotice] = useState(false);
  const chatEndRef = useRef<HTMLDivElement | null>(null);

  const loadHistoryAndVault = useCallback(async () => {
    try {
      const res = await fetch('/api/chat', { cache: 'no-store' });
      if (!res.ok) return;
      const data = await res.json();
      if (data?.ok) {
        setConversations(Array.isArray(data.conversations) ? data.conversations : []);
        setMealkits(Array.isArray(data.mealkits) ? data.mealkits : []);
      }
    } catch {
      // 이력 로드 실패 시 본 채팅 동작은 유지
    }
  }, []);

  useEffect(() => {
    let mounted = true;
    const params =
      typeof window !== 'undefined' ? new URLSearchParams(window.location.search) : null;
    const keyParam = params?.get('key')?.trim() || '';

    fetch('/api/auth/login', { cache: 'no-store' })
      .then(async (res) => {
        if (!res.ok) {
          if (keyParam) {
            router.replace(`/login?key=${encodeURIComponent(keyParam)}&mode=register`);
          } else {
            router.replace('/login');
          }
          return null;
        }
        return res.json();
      })
      .then((data) => {
        if (mounted && data?.ok) {
          setSession(data);
          loadHistoryAndVault();
        }
      })
      .finally(() => {
        if (mounted) setLoading(false);
      });

    return () => {
      mounted = false;
    };
  }, [router, loadHistoryAndVault]);

  useEffect(() => {
    chatEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, sending, generatingMealkit]);

  function handleNewConsultation() {
    setConversationId(null);
    setMessages([INITIAL_WELCOME]);
    setClarifyCount(0);
    setMealkitCount(0);
    setForcedStop(false);
    setStatusError(null);
    setSidebarOpen(false);
  }

  async function handleSelectConversation(id: string | number) {
    setStatusError(null);
    try {
      const res = await fetch(`/api/chat?conversationId=${encodeURIComponent(String(id))}`, {
        cache: 'no-store',
      });
      const data = await res.json();
      if (!res.ok || !data?.ok) {
        setStatusError(data?.error || '이전 상담 내역을 불러오지 못했어요.');
        return;
      }
      setConversationId(data.conversation.id);
      setClarifyCount(Number(data.conversation.clarify_count || 0));
      setMealkitCount(Number(data.conversation.mealkit_count || 0));
      setForcedStop(false);
      const loadedMsgs: ChatMessage[] = Array.isArray(data.messages)
        ? data.messages.map((m: { role: string; content: string }) => ({
            role: m.role === 'user' ? 'user' : 'assistant',
            content: m.content,
          }))
        : [];
      setMessages(loadedMsgs.length > 0 ? loadedMsgs : [INITIAL_WELCOME]);
      setSidebarOpen(false);
    } catch {
      setStatusError('상담 이력 조회 중 네트워크 오류가 발생했어요.');
    }
  }

  async function streamChatRequest(payload: {
    conversationId: string | number | null;
    content: string;
    isMealkitGeneration: boolean;
    forceStopReverseQ?: boolean;
  }) {
    setStatusError(null);
    if (payload.isMealkitGeneration) {
      setGeneratingMealkit(true);
    } else {
      setSending(true);
    }

    const assistantLabel = payload.isMealkitGeneration
      ? '[A4 7대 규격 안전 밀키트 생성 중...]\n\n'
      : '';

    setMessages((prev) => [...prev, { role: 'assistant', content: assistantLabel }]);

    try {
      const res = await fetch('/api/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          conversationId: payload.conversationId,
          content: payload.content,
          isMealkitGeneration: payload.isMealkitGeneration,
          industry: industry.trim() || undefined,
          scaleMetric: scaleMetric.trim() || undefined,
          forceStopReverseQ: Boolean(payload.forceStopReverseQ),
        }),
      });

      const contentType = res.headers.get('content-type') || '';

      if (!contentType.includes('text/event-stream')) {
        const data = await res.json().catch(() => ({ ok: false, message: '응답을 읽지 못했어요.' }));
        if (res.status === 401) {
          router.replace('/login');
          return;
        }
        if (data?.forcedStop) {
          setForcedStop(true);
          if (data.conversationId) setConversationId(data.conversationId);
          if (typeof data.clarifyCount === 'number') setClarifyCount(data.clarifyCount);
          setMessages((prev) => {
            const next = [...prev];
            next[next.length - 1] = {
              role: 'assistant',
              content:
                data.message ||
                '역질문 한도에 도달했어요. 아래 [안전 밀키트 생성] 버튼을 눌러 A4 7대 규격 보고서를 발행해 주세요.',
            };
            return next;
          });
          return;
        }

        const errMsg = data?.message || data?.error || '요청 처리 중 오류가 발생했어요.';
        setStatusError(errMsg);
        setMessages((prev) => {
          const next = [...prev];
          next[next.length - 1] = { role: 'assistant', content: `오류 안내: ${errMsg}` };
          return next;
        });
        return;
      }

      if (!res.body) {
        throw new Error('스트림 본문이 비어 있어요.');
      }

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let sseBuffer = '';
      let accumulatedText = '';
      let receivedVaultId: string | number | null = null;

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        sseBuffer += decoder.decode(value, { stream: true });

        const blocks = sseBuffer.split('\n\n');
        sseBuffer = blocks.pop() || '';

        for (const block of blocks) {
          const lines = block.split('\n');
          let eventName = 'message';
          const dataLines: string[] = [];

          for (const line of lines) {
            if (line.startsWith('event:')) {
              eventName = line.slice(6).trim();
            } else if (line.startsWith('data:')) {
              dataLines.push(line.slice(5).trim());
            }
          }

          if (dataLines.length === 0) continue;
          const rawJson = dataLines.join('\n');
          let parsed: Record<string, unknown>;
          try {
            parsed = JSON.parse(rawJson);
          } catch {
            continue;
          }

          if (eventName === 'delta' && typeof parsed.text === 'string') {
            accumulatedText += parsed.text;
            setMessages((prev) => {
              const next = [...prev];
              next[next.length - 1] = { role: 'assistant', content: accumulatedText };
              return next;
            });
          } else if (eventName === 'meta') {
            if (parsed.conversationId !== undefined && parsed.conversationId !== null) {
              setConversationId(parsed.conversationId as string | number);
            }
            if (typeof parsed.clarifyCount === 'number') {
              setClarifyCount(parsed.clarifyCount);
            }
            if (typeof parsed.quotaRemaining === 'number') {
              setSession((prev) =>
                prev
                  ? {
                      ...prev,
                      subscription: {
                        ...prev.subscription,
                        quota_remaining: parsed.quotaRemaining as number,
                        quota_used: Math.max(
                          0,
                          prev.subscription.quota_total - (parsed.quotaRemaining as number)
                        ),
                      },
                    }
                  : prev
              );
            }
            if (parsed.vaultId !== undefined && parsed.vaultId !== null) {
              receivedVaultId = parsed.vaultId as string | number;
              setMealkitCount((c) => Math.min(2, c + 1));
            }
          } else if (eventName === 'error') {
            const msg = String(parsed.message || '스트리밍 중 오류가 발생했어요.');
            setStatusError(msg);
          }
        }
      }

      await loadHistoryAndVault();

      if (payload.isMealkitGeneration && accumulatedText.trim()) {
        setActiveMealkit({
          id: receivedVaultId ?? Date.now(),
          conversation_id: conversationId,
          title: `안전 밀키트 정밀 보고서 #${mealkitCount + 1}`,
          content_html: accumulatedText,
          spec_check_json: {
            passed:
              accumulatedText.includes('## 1.') &&
              accumulatedText.includes('## 7.') &&
              (accumulatedText.includes('2026.10.27') || accumulatedText.includes('법률 제22122호')),
          },
          expires_at: new Date(Date.now() + 180 * 24 * 60 * 60 * 1000).toISOString(),
          created_at: new Date().toISOString(),
        });
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : '네트워크 연결 상태를 확인해 주세요.';
      setStatusError(msg);
      setMessages((prev) => {
        const next = [...prev];
        next[next.length - 1] = { role: 'assistant', content: `오류 안내: ${msg}` };
        return next;
      });
    } finally {
      setSending(false);
      setGeneratingMealkit(false);
    }
  }

  async function handleSend(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = input.trim();
    if (!trimmed || sending || generatingMealkit) return;

    setInput('');
    setMessages((prev) => [...prev, { role: 'user', content: trimmed }]);

    await streamChatRequest({
      conversationId,
      content: trimmed,
      isMealkitGeneration: false,
    });
  }

  async function handleGenerateMealkit() {
    if (sending || generatingMealkit) return;
    if (!conversationId && messages.length <= 1) {
      setStatusError('먼저 현장 상황이나 안전 법규 질의를 1회 이상 입력해 주세요.');
      return;
    }
    await streamChatRequest({
      conversationId,
      content: '',
      isMealkitGeneration: true,
      forceStopReverseQ: true,
    });
  }

  async function handleLogout() {
    await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'LOGOUT' }),
    }).catch(() => null);
    router.replace('/login');
  }

  async function handleCopyMealkit(text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedNotice(true);
      setTimeout(() => setCopiedNotice(false), 2000);
    } catch {
      // 클립보드 권한 불가 환경 무시
    }
  }

  if (loading) {
    return (
      <main className="min-h-screen flex items-center justify-center bg-slate-950 text-slate-200">
        <p className="text-sm">안전관제탑 보안 세션과 6개월 기억을 불러오는 중이에요...</p>
      </main>
    );
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      <style>{`
        @media print {
          body * { visibility: hidden !important; }
          #sct-print-area, #sct-print-area * { visibility: visible !important; }
          #sct-print-area {
            position: absolute !important;
            left: 0 !important;
            top: 0 !important;
            width: 100% !important;
            background: #ffffff !important;
            color: #0f172a !important;
            padding: 16mm !important;
            box-shadow: none !important;
          }
          .no-print { display: none !important; }
        }
      `}</style>

      <header className="border-b border-slate-800 bg-slate-900/95 px-4 sm:px-6 py-3.5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={() => setSidebarOpen((v) => !v)}
            className="lg:hidden px-2.5 py-1.5 rounded-lg bg-slate-800 border border-slate-700 text-xs font-semibold"
          >
            이력·보관함
          </button>
          <div>
            <h1 className="text-base sm:text-lg font-bold tracking-tight text-amber-400">
              안전관제탑 v110-5H
            </h1>
            <p className="text-[11px] text-slate-400">
              회사의 법적 리스크를 통제·지원하는 안전 관제탑
            </p>
          </div>
        </div>

        {session && (
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="px-2.5 py-1 rounded bg-slate-800 border border-slate-700 text-slate-200 font-medium">
              {session.subscription.company_name} · {session.user.user_label}
            </span>
            <span className="px-2.5 py-1 rounded bg-amber-500/15 border border-amber-500/30 text-amber-300 font-semibold">
              {session.subscription.plan_tier}
              {session.user.auth_origin === 'EMERGENCY' ? ' (비상)' : ''}
            </span>
            <span className="px-2.5 py-1 rounded bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 font-semibold">
              잔여 {session.subscription.quota_remaining} / {session.subscription.quota_total}회
            </span>
            <button
              type="button"
              onClick={handleLogout}
              className="px-3 py-1 rounded bg-rose-950/70 hover:bg-rose-900 text-rose-200 border border-rose-800 font-medium"
            >
              로그아웃
            </button>
          </div>
        )}
      </header>

      <div className="flex-1 flex overflow-hidden max-w-7xl w-full mx-auto">
        <aside
          className={`${
            sidebarOpen ? 'fixed inset-y-0 left-0 z-40 block' : 'hidden'
          } lg:static lg:block w-72 shrink-0 border-r border-slate-800 bg-slate-900/95 p-4 overflow-y-auto space-y-5`}
        >
          <div className="flex items-center justify-between gap-2">
            <button
              type="button"
              onClick={handleNewConsultation}
              className="flex-1 py-2.5 px-3 rounded-lg bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold text-xs transition"
            >
              + 새 안전 컨설팅 시작
            </button>
            <button
              type="button"
              onClick={() => setSidebarOpen(false)}
              className="lg:hidden px-2.5 py-2 rounded-lg bg-slate-800 text-xs text-slate-300"
            >
              닫기
            </button>
          </div>

          <section className="space-y-2">
            <h2 className="text-xs font-bold text-slate-400 uppercase tracking-wider">
              최근 6개월 상담 이력 ({conversations.length})
            </h2>
            {conversations.length === 0 ? (
              <p className="text-xs text-slate-500 py-2">저장된 상담 이력이 아직 없어요.</p>
            ) : (
              <ul className="space-y-1.5">
                {conversations.map((c) => (
                  <li key={String(c.id)}>
                    <button
                      type="button"
                      onClick={() => handleSelectConversation(c.id)}
                      className={`w-full text-left p-2.5 rounded-lg border text-xs transition ${
                        String(conversationId) === String(c.id)
                          ? 'bg-amber-500/15 border-amber-500/40 text-amber-200'
                          : 'bg-slate-950/60 border-slate-800 text-slate-300 hover:border-slate-700'
                      }`}
                    >
                      <div className="font-semibold truncate">{c.title || '안전 컨설팅'}</div>
                      <div className="text-[11px] text-slate-500 mt-0.5">
                        역질문 {c.clarify_count}/6 · 밀키트 {c.mealkit_count}/2
                      </div>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section className="space-y-2 pt-3 border-t border-slate-800">
            <h2 className="text-xs font-bold text-slate-400 uppercase tracking-wider">
              안전 밀키트 보관함 ({mealkits.length})
            </h2>
            {mealkits.length === 0 ? (
              <p className="text-xs text-slate-500 py-2">발행된 A4 밀키트가 아직 없어요.</p>
            ) : (
              <ul className="space-y-1.5">
                {mealkits.map((mk) => (
                  <li key={String(mk.id)}>
                    <button
                      type="button"
                      onClick={() => {
                        setActiveMealkit(mk);
                        setSidebarOpen(false);
                      }}
                      className="w-full text-left p-2.5 rounded-lg bg-slate-950/60 border border-slate-800 hover:border-emerald-500/40 text-xs transition"
                    >
                      <div className="font-semibold text-emerald-300 truncate">{mk.title}</div>
                      <div className="text-[11px] text-slate-500 mt-0.5">
                        {new Date(mk.created_at).toLocaleDateString('ko-KR')} · A4 출력 가능
                      </div>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </aside>

        <main className="flex-1 flex flex-col p-4 sm:p-5 gap-3 overflow-hidden">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            <input
              type="text"
              value={industry}
              onChange={(e) => setIndustry(e.target.value)}
              placeholder="업종·공종 (예: 제조업 프레스 공정, 건설업 철골 작업)"
              className="rounded-lg bg-slate-900 border border-slate-800 px-3 py-2 text-xs text-white focus:outline-none focus:border-amber-400"
            />
            <input
              type="text"
              value={scaleMetric}
              onChange={(e) => setScaleMetric(e.target.value)}
              placeholder="사업장 규모·공사금액 (예: 상시근로자 45명, 공사금액 60억)"
              className="rounded-lg bg-slate-900 border border-slate-800 px-3 py-2 text-xs text-white focus:outline-none focus:border-amber-400"
            />
          </div>

          <div className="flex-1 overflow-y-auto rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-4">
            {messages.map((m, idx) => (
              <div
                key={idx}
                className={`p-4 rounded-xl whitespace-pre-wrap text-sm leading-relaxed ${
                  m.role === 'user'
                    ? 'bg-amber-500/15 border border-amber-500/30 text-amber-100 ml-6 sm:ml-12'
                    : 'bg-slate-800/90 border border-slate-700 text-slate-100 mr-6 sm:mr-12'
                }`}
              >
                {m.content}
              </div>
            ))}
            <div ref={chatEndRef} />
          </div>

          {statusError && (
            <div className="rounded-lg bg-rose-950/60 border border-rose-800 px-3.5 py-2 text-xs text-rose-200">
              {statusError}
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2 px-1 text-xs">
            <div className="flex items-center gap-3 text-slate-400">
              <span>송곳 역질문: <strong className="text-amber-300">{clarifyCount} / 6회</strong></span>
              <span>밀키트 발행: <strong className="text-emerald-300">{mealkitCount} / 2회</strong></span>
            </div>
            <button
              type="button"
              onClick={handleGenerateMealkit}
              disabled={sending || generatingMealkit || mealkitCount >= 2}
              className={`px-3.5 py-1.5 rounded-lg font-bold text-xs transition disabled:opacity-40 ${
                forcedStop
                  ? 'bg-emerald-500 hover:bg-emerald-400 text-slate-950 animate-pulse'
                  : 'bg-emerald-600/90 hover:bg-emerald-500 text-white'
              }`}
            >
              {generatingMealkit
                ? 'A4 7대 규격 밀키트 작성 중...'
                : 'A4 7대 규격 안전 밀키트 생성'}
            </button>
          </div>

          <form onSubmit={handleSend} className="flex gap-2">
            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              disabled={sending || generatingMealkit}
              placeholder="현장 상황, 중대재해처벌법·산안법·KOSHA GUIDE 질의를 입력해 주세요..."
              className="flex-1 rounded-lg bg-slate-900 border border-slate-700 px-4 py-3 text-sm text-white focus:outline-none focus:border-amber-400 disabled:opacity-60"
            />
            <button
              type="submit"
              disabled={sending || generatingMealkit}
              className="px-5 py-3 rounded-lg bg-amber-500 hover:bg-amber-400 disabled:opacity-50 text-slate-950 font-bold text-sm transition"
            >
              {sending ? '분석 중...' : '질의 전송'}
            </button>
          </form>
        </main>
      </div>

      {activeMealkit && (
        <div className="fixed inset-0 z-50 bg-black/80 flex items-center justify-center p-4">
          <div className="w-full max-w-4xl max-h-[90vh] flex flex-col rounded-2xl bg-white text-slate-900 overflow-hidden shadow-2xl">
            <div className="no-print flex flex-wrap items-center justify-between gap-2 px-5 py-3.5 bg-slate-900 text-white border-b border-slate-700">
              <div className="flex items-center gap-2">
                <span className="font-bold text-sm">{activeMealkit.title}</span>
                {activeMealkit.spec_check_json?.passed ? (
                  <span className="px-2 py-0.5 rounded text-[11px] font-bold bg-emerald-500/20 text-emerald-300 border border-emerald-500/40">
                    7대 규격 PASS
                  </span>
                ) : (
                  <span className="px-2 py-0.5 rounded text-[11px] font-bold bg-amber-500/20 text-amber-300 border border-amber-500/40">
                    검토 확인
                  </span>
                )}
              </div>
              <div className="flex items-center gap-2 text-xs">
                <button
                  type="button"
                  onClick={() => handleCopyMealkit(activeMealkit.content_html)}
                  className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 border border-slate-600"
                >
                  {copiedNotice ? '복사 완료!' : '본문 복사'}
                </button>
                <button
                  type="button"
                  onClick={() => window.print()}
                  className="px-3.5 py-1.5 rounded bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold"
                >
                  A4 인쇄 / PDF 저장
                </button>
                <button
                  type="button"
                  onClick={() => setActiveMealkit(null)}
                  className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700"
                >
                  닫기
                </button>
              </div>
            </div>

            <div
              id="sct-print-area"
              className="flex-1 overflow-y-auto p-6 sm:p-10 text-sm leading-7 whitespace-pre-wrap font-sans"
            >
              <div className="border-b-2 border-slate-900 pb-3 mb-6">
                <div className="text-xs font-semibold text-slate-500">
                  안전관제탑 (Safety Consulting) · B2B 현장 공식 보고서
                </div>
                <h2 className="text-xl font-bold text-slate-900 mt-1">{activeMealkit.title}</h2>
                <div className="text-xs text-slate-500 mt-1">
                  사업장: {session?.subscription.company_name || '-'} · 담당자:{' '}
                  {session?.user.user_label || '-'} · 발행일:{' '}
                  {new Date(activeMealkit.created_at).toLocaleDateString('ko-KR')}
                </div>
              </div>
              {activeMealkit.content_html}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
