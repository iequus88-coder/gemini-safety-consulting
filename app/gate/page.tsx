'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';

function extractPhone8(raw: string): string {
  const digits = raw.replace(/\D/g, '');
  if (digits.length >= 11 && digits.startsWith('010')) {
    return digits.slice(3, 11);
  }
  return digits.slice(0, 8);
}

export default function SafetyEmergencyGatePage() {
  const router = useRouter();
  const [repEmail, setRepEmail] = useState('');
  const [emergencyKey, setEmergencyKey] = useState('');
  const [userLabel, setUserLabel] = useState('');
  const [phone8, setPhone8] = useState('');
  const [password, setPassword] = useState('');
  const [passwordConfirm, setPasswordConfirm] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  async function handleEmergencyAuth(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg(null);

    if (!repEmail.trim()) {
      setErrorMsg('회사 구독 대표 이메일을 입력해 주세요.');
      return;
    }
    if (!emergencyKey.trim()) {
      setErrorMsg('관리자로부터 불출받은 비상 인증 키를 입력해 주세요.');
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
          mode: 'EMERGENCY',
          rep_email: repEmail.trim().toLowerCase(),
          emergency_key: emergencyKey.trim(),
          user_label: userLabel.trim(),
          login_phone8: phone8,
          password: password.trim(),
        }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        setErrorMsg(data.message || '비상 인증에 실패했어요. 비상 키 상태와 만료일을 확인해 주세요.');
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
      <div className="w-full max-w-md rounded-2xl border border-amber-500/30 bg-slate-900 p-6 sm:p-8 shadow-2xl space-y-5">
        <div className="space-y-1.5">
          <span className="inline-block text-xs font-semibold px-2.5 py-0.5 rounded bg-rose-500/15 text-rose-300 border border-rose-500/30">
            PC 교체 · 쿠키 삭제 긴급 복구
          </span>
          <h1 className="text-xl font-bold text-white pt-1">
            안전관제탑 구독자 인증 (비상)
          </h1>
          <p className="text-xs text-slate-400 leading-relaxed">
            관리자에게 불출받은 비상 키(유효기간 내)로 1회 인증·복구를 완료하면, 다음 날부터는 일반 로그인 화면에서 휴대폰 뒤 8자리와 비밀번호만으로 간편 접속할 수 있어요.
          </p>
        </div>

        <form onSubmit={handleEmergencyAuth} className="space-y-3.5">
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
            <label className="block text-xs text-slate-300 mb-1">비상 라이선스 키 (U열)</label>
            <input
              type="password"
              required
              value={emergencyKey}
              onChange={(e) => setEmergencyKey(e.target.value)}
              placeholder="관리자 불출 비상 키 입력"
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
            {submitting ? '비상 키 유효성 검증 중...' : '비상 인증 완료 및 본 앱 입장'}
          </button>
        </form>

        <div className="pt-3 border-t border-slate-800 text-center">
          <Link
            href="/login"
            className="text-xs text-slate-400 hover:text-amber-300 underline underline-offset-4"
          >
            일반 재방문 로그인 (/login)으로 돌아가기
          </Link>
        </div>
      </div>
    </main>
  );
}