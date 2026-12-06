'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';

type TabMode = 'LOGIN' | 'REGISTER';

function extractPhone8(raw: string): string {
  const digits = raw.replace(/\D/g, '');
  if (digits.length >= 11 && digits.startsWith('010')) {
    return digits.slice(3, 11);
  }
  return digits.slice(0, 8);
}

export default function SafetyLoginPage() {
  const router = useRouter();
  const [tab, setTab] = useState<TabMode>('LOGIN');

  const [phone8, setPhone8] = useState('');
  const [password, setPassword] = useState('');

  const [repEmail, setRepEmail] = useState('');
  const [accessKey, setAccessKey] = useState('');
  const [userLabel, setUserLabel] = useState('');
  const [passwordConfirm, setPasswordConfirm] = useState('');

  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  function handleTabChange(nextTab: TabMode) {
    setTab(nextTab);
    setErrorMsg(null);
  }

  async function handleQuickLogin(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg(null);

    if (phone8.length !== 8) {
      setErrorMsg('010을 제외한 휴대폰 뒤 8자리 숫자를 정확히 입력해 주세요.');
      return;
    }
    if (password.trim().length < 4) {
      setErrorMsg('비밀번호는 4자 이상 입력해 주세요.');
      return;
    }

    setSubmitting(true);
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mode: 'LOGIN',
          login_phone8: phone8,
          password: password.trim(),
        }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        setErrorMsg(data.message || '로그인에 실패했어요. 입력 정보를 확인해 주세요.');
        return;
      }
      router.replace(data.nextRoute || '/');
    } catch {
      setErrorMsg('서버 연결에 실패했어요. 잠시 후 다시 시도해 주세요.');
    } finally {
      setSubmitting(false);
    }
  }

  async function handleFirstRegister(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg(null);

    if (!repEmail.trim()) {
      setErrorMsg('회사 구독 대표 이메일을 입력해 주세요.');
      return;
    }
    if (!accessKey.trim()) {
      setErrorMsg('승인 메일로 발급받은 정식 라이선스 키를 입력해 주세요.');
      return;
    }
    if (!userLabel.trim()) {
      setErrorMsg('담당자 성명(또는 직함)을 입력해 주세요.');
      return;
    }
    if (phone8.length !== 8) {
      setErrorMsg('010을 제외한 휴대폰 뒤 8자리 숫자를 정확히 입력해 주세요.');
      return;
    }
    if (password.trim().length < 4) {
      setErrorMsg('자율 비밀번호는 4자 이상으로 설정해 주세요.');
      return;
    }
    if (password.trim() !== passwordConfirm.trim()) {
      setErrorMsg('비밀번호와 비밀번호 확인이 일치하지 않아요.');
      return;
    }

    setSubmitting(true);
    try {
      const res = await fetch('/api/auth/register-or-gate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mode: 'NORMAL',
          rep_email: repEmail.trim().toLowerCase(),
          access_key: accessKey.trim(),
          user_label: userLabel.trim(),
          login_phone8: phone8,
          password: password.trim(),
        }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        setErrorMsg(data.message || '최초 등록에 실패했어요. 입력 정보를 확인해 주세요.');
        return;
      }
      router.replace(data.nextRoute || '/');
    } catch {
      setErrorMsg('서버 연결에 실패했어요. 잠시 후 다시 시도해 주세요.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="min-h-screen bg-slate-950 text-slate-100 flex items-center justify-center p-4">
      <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900 p-6 sm:p-8 shadow-2xl space-y-6">
        <div className="space-y-1">
          <span className="inline-block text-xs font-semibold px-2.5 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">
            안전관제탑 v110-5H
          </span>
          <h1 className="text-2xl font-bold text-white pt-1">안전관제탑 로그인</h1>
          <p className="text-xs text-slate-400">
            회사의 법적 리스크를 통제·지원하는 안전 관제탑
          </p>
        </div>

        <div className="grid grid-cols-2 gap-2 p-1 rounded-lg bg-slate-950 border border-slate-800 text-xs">
          <button
            type="button"
            onClick={() => handleTabChange('LOGIN')}
            className={`py-2.5 rounded-md font-semibold transition ${
              tab === 'LOGIN'
                ? 'bg-amber-500 text-slate-950'
                : 'text-slate-400 hover:text-white'
            }`}
          >
            재방문 간편 로그인
          </button>
          <button
            type="button"
            onClick={() => handleTabChange('REGISTER')}
            className={`py-2.5 rounded-md font-semibold transition ${
              tab === 'REGISTER'
                ? 'bg-amber-500 text-slate-950'
                : 'text-slate-400 hover:text-white'
            }`}
          >
            최초 1회 직원 등록
          </button>
        </div>

        {tab === 'LOGIN' ? (
          <form onSubmit={handleQuickLogin} className="space-y-4">
            <div>
              <label className="block text-xs text-slate-300 mb-1.5">
                휴대폰 번호 (010 제외 뒤 8자리)
              </label>
              <div className="flex items-center rounded-lg bg-slate-950 border border-slate-700 focus-within:border-amber-400 overflow-hidden">
                <span className="px-3 py-2.5 text-sm font-semibold text-amber-300 bg-slate-900 border-r border-slate-700 select-none">
                  010 -
                </span>
                <input
                  type="tel"
                  inputMode="numeric"
                  required
                  maxLength={13}
                  value={phone8}
                  onChange={(e) => setPhone8(extractPhone8(e.target.value))}
                  placeholder="12345678 (8자리 숫자)"
                  className="flex-1 bg-transparent px-3.5 py-2.5 text-sm text-white focus:outline-none"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs text-slate-300 mb-1.5">
                개인 설정 비밀번호 (4자 이상)
              </label>
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="최초 등록 시 설정한 비밀번호"
                className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-amber-400"
              />
            </div>

            {errorMsg && (
              <div className="rounded-lg bg-rose-950/60 border border-rose-800 px-3.5 py-2.5 text-xs text-rose-200">
                {errorMsg}
              </div>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="w-full py-3 rounded-lg bg-amber-500 hover:bg-amber-400 disabled:opacity-50 text-slate-950 font-bold text-sm transition"
            >
              {submitting ? '보안 세션 확인 중...' : '3초 간편 로그인'}
            </button>
          </form>
        ) : (
          <form onSubmit={handleFirstRegister} className="space-y-3.5">
            <div>
              <label className="block text-xs text-slate-300 mb-1">회사 구독 대표 이메일</label>
              <input
                type="email"
                required
                value={repEmail}
                onChange={(e) => setRepEmail(e.target.value)}
                placeholder="example@company.co.kr"
                className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3.5 py-2 text-sm text-white focus:outline-none focus:border-amber-400"
              />
            </div>

            <div>
              <label className="block text-xs text-slate-300 mb-1">정식 라이선스 키 (L열)</label>
              <input
                type="password"
                required
                value={accessKey}
                onChange={(e) => setAccessKey(e.target.value)}
                placeholder="3차 승인 메일로 받은 라이선스 키"
                className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3.5 py-2 text-sm text-white focus:outline-none focus:border-amber-400"
              />
            </div>

            <div>
              <label className="block text-xs text-slate-300 mb-1">담당자 성명 / 직함</label>
              <input
                type="text"
                required
                value={userLabel}
                onChange={(e) => setUserLabel(e.target.value)}
                placeholder="예: 홍길동 안전관리자"
                className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3.5 py-2 text-sm text-white focus:outline-none focus:border-amber-400"
              />
            </div>

            <div>
              <label className="block text-xs text-slate-300 mb-1">
                본인 휴대폰 번호 (010 제외 뒤 8자리)
              </label>
              <div className="flex items-center rounded-lg bg-slate-950 border border-slate-700 focus-within:border-amber-400 overflow-hidden">
                <span className="px-3 py-2 text-sm font-semibold text-amber-300 bg-slate-900 border-r border-slate-700 select-none">
                  010 -
                </span>
                <input
                  type="tel"
                  inputMode="numeric"
                  required
                  maxLength={13}
                  value={phone8}
                  onChange={(e) => setPhone8(extractPhone8(e.target.value))}
                  placeholder="12345678"
                  className="flex-1 bg-transparent px-3.5 py-2 text-sm text-white focus:outline-none"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <div>
                <label className="block text-xs text-slate-300 mb-1">자율 비밀번호 (4자+)</label>
                <input
                  type="password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="4자 이상"
                  className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-sm text-white focus:outline-none focus:border-amber-400"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-300 mb-1">비밀번호 확인</label>
                <input
                  type="password"
                  required
                  value={passwordConfirm}
                  onChange={(e) => setPasswordConfirm(e.target.value)}
                  placeholder="재입력"
                  className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-sm text-white focus:outline-none focus:border-amber-400"
                />
              </div>
            </div>

            {errorMsg && (
              <div className="rounded-lg bg-rose-950/60 border border-rose-800 px-3.5 py-2.5 text-xs text-rose-200">
                {errorMsg}
              </div>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="w-full py-3 rounded-lg bg-amber-500 hover:bg-amber-400 disabled:opacity-50 text-slate-950 font-bold text-sm transition"
            >
              {submitting ? '직원 등록 및 인증 중...' : '최초 1회 등록 후 본 앱 입장'}
            </button>
          </form>
        )}

        <div className="pt-3 border-t border-slate-800 space-y-2 text-center">
          <Link
            href="/gate"
            className="inline-block text-xs text-amber-300 hover:text-amber-200 underline underline-offset-4"
          >
            PC 교체 · 쿠키 삭제 시? 안전관제탑 구독자 인증 (비상)으로 이동
          </Link>
          <p className="text-[11px] text-slate-500 leading-relaxed">
            보안 정책에 따라 비밀번호 5회 연속 오류 시 30분간 자동 잠금 처리됩니다.
          </p>
        </div>
      </div>
    </main>
  );
}