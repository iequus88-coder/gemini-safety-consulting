app/api/admin/init-db/route.ts


import { NextRequest, NextResponse } from 'next/server';
import { createDirectPool, verifyKeyInPool } from '@/lib/db';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const INIT_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS public.subscriptions (
  id BIGSERIAL PRIMARY KEY,
  rep_email TEXT UNIQUE NOT NULL,
  access_key_hash TEXT NOT NULL,
  company_name TEXT NOT NULL,
  plan_tier TEXT NOT NULL CHECK (plan_tier IN ('TRIAL', 'STANDARD', 'PRO', 'ULTRA', 'ADMIN')),
  status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED', 'EXPIRED', 'REVOKED')),
  max_users INTEGER NOT NULL DEFAULT 2,
  quota_total INTEGER NOT NULL DEFAULT 10,
  quota_used INTEGER NOT NULL DEFAULT 0,
  start_date TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL,
  sheet_row_index INTEGER,
  sheet_synced_at TIMESTAMPTZ DEFAULT NOW(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.users (
  id BIGSERIAL PRIMARY KEY,
  subscription_id BIGINT NOT NULL REFERENCES public.subscriptions(id) ON DELETE CASCADE,
  login_phone8 TEXT NOT NULL,
  user_label TEXT NOT NULL,
  pin_hash TEXT NOT NULL,
  is_active BOOLEAN NOT NULL DEFAULT true,
  pin_fail_count INTEGER NOT NULL DEFAULT 0,
  pin_locked_until TIMESTAMPTZ,
  last_active_at TIMESTAMPTZ DEFAULT NOW(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (subscription_id, login_phone8)
);

CREATE TABLE IF NOT EXISTS public.sessions (
  id BIGSERIAL PRIMARY KEY,
  session_token_hash TEXT UNIQUE NOT NULL,
  subscription_id BIGINT NOT NULL REFERENCES public.subscriptions(id) ON DELETE CASCADE,
  user_id BIGINT REFERENCES public.users(id) ON DELETE CASCADE,
  user_agent TEXT,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.handoff_tokens (
  id BIGSERIAL PRIMARY KEY,
  token_hash TEXT UNIQUE NOT NULL,
  subscription_id BIGINT NOT NULL REFERENCES public.subscriptions(id) ON DELETE CASCADE,
  user_id BIGINT REFERENCES public.users(id) ON DELETE CASCADE,
  target_step INTEGER NOT NULL DEFAULT 4,
  used_at TIMESTAMPTZ,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.conversations (
  id BIGSERIAL PRIMARY KEY,
  subscription_id BIGINT NOT NULL REFERENCES public.subscriptions(id) ON DELETE CASCADE,
  user_id BIGINT REFERENCES public.users(id) ON DELETE SET NULL,
  title TEXT NOT NULL DEFAULT '새 안전 컨설팅',
  user_q_count INTEGER NOT NULL DEFAULT 0 CHECK (user_q_count >= 0 AND user_q_count <= 10),
  clarify_count INTEGER NOT NULL DEFAULT 0 CHECK (clarify_count >= 0 AND clarify_count <= 6),
  mealkit_count INTEGER NOT NULL DEFAULT 0 CHECK (mealkit_count >= 0 AND mealkit_count <= 2),
  context_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.messages (
  id BIGSERIAL PRIMARY KEY,
  conversation_id BIGINT NOT NULL REFERENCES public.conversations(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('user', 'assistant', 'system')),
  content TEXT NOT NULL,
  meta_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  model_used TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.mealkit_vault (
  id BIGSERIAL PRIMARY KEY,
  subscription_id BIGINT NOT NULL REFERENCES public.subscriptions(id) ON DELETE CASCADE,
  user_id BIGINT NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  conversation_id BIGINT REFERENCES public.conversations(id) ON DELETE SET NULL,
  title TEXT NOT NULL,
  doc_type TEXT NOT NULL DEFAULT 'SAFETY_MEALKIT',
  content_html TEXT NOT NULL,
  spec_check_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  expires_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() + INTERVAL '180 days'),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.quota_events (
  id BIGSERIAL PRIMARY KEY,
  idempotency_key TEXT UNIQUE NOT NULL,
  subscription_id BIGINT NOT NULL REFERENCES public.subscriptions(id) ON DELETE CASCADE,
  user_id BIGINT REFERENCES public.users(id) ON DELETE SET NULL,
  conversation_id BIGINT REFERENCES public.conversations(id) ON DELETE SET NULL,
  event_type TEXT NOT NULL CHECK (event_type IN ('SESSION_DEDUCT', 'ADMIN_ADJUST', 'REFUND')),
  delta INTEGER NOT NULL,
  balance_after INTEGER NOT NULL,
  sheet_synced BOOLEAN NOT NULL DEFAULT false,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.audit_logs (
  id BIGSERIAL PRIMARY KEY,
  event_code TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'INFO' CHECK (severity IN ('INFO', 'WARN', 'CRITICAL')),
  actor_ip TEXT,
  detail_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.law_index (
  id BIGSERIAL PRIMARY KEY,
  law_code TEXT UNIQUE NOT NULL,
  law_name TEXT NOT NULL,
  amendment_no TEXT NOT NULL,
  article_no TEXT NOT NULL,
  article_title TEXT NOT NULL,
  effective_date DATE NOT NULL,
  summary_text TEXT NOT NULL,
  full_text TEXT NOT NULL,
  keywords TEXT[] NOT NULL DEFAULT '{}',
  is_active BOOLEAN NOT NULL DEFAULT true,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.context_summaries (
  id BIGSERIAL PRIMARY KEY,
  subscription_id BIGINT NOT NULL REFERENCES public.subscriptions(id) ON DELETE CASCADE,
  user_id BIGINT NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  conversation_id BIGINT REFERENCES public.conversations(id) ON DELETE SET NULL,
  memory_tier TEXT NOT NULL DEFAULT 'SESSION_SUMMARY' CHECK (memory_tier IN ('SESSION_SUMMARY', 'LONG_TERM_PROFILE')),
  summary_text TEXT NOT NULL,
  facts_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  expires_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() + INTERVAL '180 days'),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_subscriptions_access_key_hash ON public.subscriptions(access_key_hash);
CREATE INDEX IF NOT EXISTS idx_subscriptions_email_key ON public.subscriptions(rep_email, access_key_hash);
CREATE INDEX IF NOT EXISTS idx_users_sub_active ON public.users(subscription_id, is_active);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON public.sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_handoff_expires ON public.handoff_tokens(expires_at);
CREATE INDEX IF NOT EXISTS idx_conversations_sub_user ON public.conversations(subscription_id, user_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_messages_conv ON public.messages(conversation_id, created_at ASC);
CREATE INDEX IF NOT EXISTS idx_mealkit_sub_user_exp ON public.mealkit_vault(subscription_id, user_id, expires_at);
CREATE INDEX IF NOT EXISTS idx_quota_events_sub ON public.quota_events(subscription_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_quota_events_unsynced ON public.quota_events(sheet_synced) WHERE sheet_synced = false;
CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON public.audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_law_index_active_date ON public.law_index(is_active, effective_date DESC);
CREATE INDEX IF NOT EXISTS idx_context_summaries_user_exp ON public.context_summaries(subscription_id, user_id, expires_at);

DO $$
DECLARE
  tbl TEXT;
  tables TEXT[] := ARRAY[
    'subscriptions', 'users', 'sessions', 'handoff_tokens',
    'conversations', 'messages', 'mealkit_vault', 'quota_events',
    'audit_logs', 'law_index', 'context_summaries'
  ];
BEGIN
  FOREACH tbl IN ARRAY tables LOOP
    EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY;', tbl);
    EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY;', tbl);
    EXECUTE format('REVOKE ALL ON TABLE public.%I FROM PUBLIC;', tbl);
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
      EXECUTE format('REVOKE ALL ON TABLE public.%I FROM anon;', tbl);
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
      EXECUTE format('REVOKE ALL ON TABLE public.%I FROM authenticated;', tbl);
    END IF;
  END LOOP;

  REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM anon;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM authenticated;
  END IF;
END $$;
`;

const LAW_SEED_SQL = `
INSERT INTO public.law_index (
  law_code, law_name, amendment_no, article_no, article_title,
  effective_date, summary_text, full_text, keywords
) VALUES
(
  'OSH_ACT_22122_ART36',
  '산업안전보건법',
  '법률 제22122호',
  '제36조',
  '위험성평가의 실시',
  '2026-10-27',
  '사업주는 건설물·기계·기구·설비·원재료·가스·증기·분진·근로자의 작업행동 또는 그 밖의 업무로 인한 유해·위험요인을 찾아내어 부상 및 질병으로 이어질 수 있는 위험성의 크기를 추정·결정하고 감소대책을 수립·실시하여야 하며, 그 결과와 조치사항을 기록·보존하여야 함.',
  '산업안전보건법(법률 제22122호, 2026.10.27. 시행 기준) 제36조: 사업주는 유해·위험요인 파악, 위험성 추정·결정, 감소대책 수립·실행 및 근로자 참여·공유·기록 보존 의무를 이행하여야 함.',
  ARRAY['위험성평가', '유해위험요인', '제22122호', '산안법', '감소대책', '근로자참여']
),
(
  'OSH_ACT_22122_ART63',
  '산업안전보건법',
  '법률 제22122호',
  '제63조',
  '도급인의 안전조치 및 보건조치',
  '2026-10-27',
  '도급인은 관계수급인 근로자가 도급인의 사업장에서 작업을 하는 경우에 자신의 근로자와 관계수급인 근로자의 산업재해를 예방하기 위하여 안전 및 보건 시설의 설치 등 필요한 안전조치 및 보건조치를 하여야 함.',
  '산업안전보건법(법률 제22122호, 2026.10.27. 시행 기준) 제63조: 도급인은 관계수급인 근로자의 산업재해 예방을 위해 안전보건총괄책임자 지정, 협의체 구성·운영, 합동안전보건점검 및 위험장소 안전·보건조치를 이행하여야 함.',
  ARRAY['도급인', '관계수급인', '안전조치', '보건조치', '제22122호', '산안법']
),
(
  'OSH_RULE_ART42_FALL',
  '산업안전보건기준에 관한 규칙',
  '고용노동부령 현행 기준',
  '제42조',
  '추락의 방지',
  '2026-10-27',
  '사업주는 근로자가 추락하거나 넘어질 위험이 있는 장소에서 작업을 할 때 비계를 조립하는 등의 방법으로 작업발판을 설치하여야 하며, 작업발판 설치가 곤란한 경우 추락방호망 설치 또는 안전대 착용 등 추락방지조치를 하여야 함.',
  '산업안전보건기준에 관한 규칙 제42조(추락의 방지) 및 제43조(개구부 등의 방호조치): 높이 2m 이상 추락 위험 장소에 안전난간·울타리·수직형 추락방망 또는 덮개를 설치하고, 안전대 부착설비 및 개인보호구 착용을 의무화함.',
  ARRAY['추락방지', '작업발판', '안전난간', '추락방호망', '안전대', '개구부', '안전보건규칙']
),
(
  'OSH_RULE_ART619_CONFINED',
  '산업안전보건기준에 관한 규칙',
  '고용노동부령 현행 기준',
  '제619조',
  '밀폐공간 작업 프로그램의 수립·시행',
  '2026-10-27',
  '사업주는 근로자가 밀폐공간에서 작업을 하는 경우 작업 시작 전 산소 및 유해가스 농도 측정, 적정공기 상태 유지 환기, 감시인 배치, 송기마스크 등 보호구 지급 및 긴급구조훈련을 포함한 밀폐공간 작업 프로그램을 수립·시행하여야 함.',
  '산업안전보건기준에 관한 규칙 제619조 및 제619조의2: 밀폐공간 출입 전 산소농도(18% 이상 23.5% 미만)·황화수소(10ppm 미만)·일산화탄소(30ppm 미만) 측정, 환기 실시, 감시인 상시 배치 및 출입금지 표지 부착 의무.',
  ARRAY['밀폐공간', '산소농도', '유해가스', '환기', '감시인', '질식재해', '안전보건규칙']
),
(
  'SAPA_ART4_OBLIGATION',
  '중대재해 처벌 등에 관한 법률',
  '법률 현행 기준',
  '제4조',
  '사업주와 경영책임자등의 안전 및 보건 확보의무',
  '2026-10-27',
  '사업주 또는 경영책임자등은 실질적으로 지배·운영·관리하는 사업 또는 사업장에서 종사자의 안전·보건상 유해 또는 위험을 방지하기 위하여 재해예방에 필요한 인력 및 예산 등 안전보건관리체계 구축 및 이행조치를 하여야 함.',
  '중대재해 처벌 등에 관한 법률 제4조 및 제5조(도급·용역·위탁 등 관계에서의 안전 및 보건 확보의무): 안전보건 목표·경영방침 수립, 전담조직·인력·예산 편성, 반기 1회 이상 유해·위험요인 확인·개선 점검, 종사자 의견 청취 및 비상대응 매뉴얼 점검 의무.',
  ARRAY['중처법', '중대재해처벌법', '경영책임자', '안전보건확보의무', '안전보건관리체계', '반기점검']
),
(
  'CTPA_ART62_SAFETY',
  '건설기술 진흥법',
  '법률 현행 기준',
  '제62조',
  '건설공사의 안전관리',
  '2026-10-27',
  '건설사업자와 주택건설등록업자는 안전점검 및 안전관리조직 등 건설공사의 안전관리계획을 수립하고 착공 전에 발주청 또는 인허가기관의 승인을 받아야 하며, 정기안전점검 및 정밀안전점검을 실시하여야 함.',
  '건설기술 진흥법 제62조 및 시행령 제98조: 시설물 1·2종, 지하 10m 이상 굴착, 10층 이상 건축물 등 대상 공사는 안전관리계획서 작성·승인, 설계안전성검토(DFS), 정기안전점검 및 위험공종 작업허가제(PTW)를 이행하여야 함.',
  ARRAY['건진법', '건설기술진흥법', '안전관리계획서', '정기안전점검', '설계안전성검토', '건설안전']
)
ON CONFLICT (law_code) DO NOTHING;
`;

export async function GET() {
  return NextResponse.json(
    { ok: false, error: 'METHOD_NOT_ALLOWED', message: 'POST 전용 엔드포인트' },
    { status: 405, headers: { Allow: 'POST' } }
  );
}

export async function POST(req: NextRequest) {
  // 1차 잠금: ENABLE_DB_INIT 환경변수 확인
  if (process.env.ENABLE_DB_INIT !== 'true') {
    return NextResponse.json(
      {
        ok: false,
        error: 'DB_INIT_DISABLED',
        message: '초기화 잠금 상태. 실행 시 ENABLE_DB_INIT=true 등록 후 완료 즉시 삭제·Redeploy 필요.',
      },
      { status: 403 }
    );
  }

  // 2차 잠금: ADMIN_MASTER_KEYS 상수 시간 검증 (Blocker 4: x-admin-master-key 우선 수용)
  const adminPool = process.env.ADMIN_MASTER_KEYS;
  if (!adminPool) {
    return NextResponse.json(
      { ok: false, error: 'SERVER_MISCONFIGURED', message: 'ADMIN_MASTER_KEYS 미설정' },
      { status: 500 }
    );
  }

  const headerKey =
    req.headers.get('x-admin-master-key') ||
    req.headers.get('x-admin-key') ||
    req.headers.get('authorization')?.replace(/^Bearer\s+/i, '') ||
    null;

  if (!verifyKeyInPool(headerKey, adminPool)) {
    return NextResponse.json(
      { ok: false, error: 'UNAUTHORIZED', message: '관리자 마스터 키 불일치' },
      { status: 401 }
    );
  }

  // 3차 잠금: Direct 5432 단일 트랜잭션 실행 (11개 테이블 + 시퀀스 봉쇄 + 4대 법령 1차 시드)
  const directPool = createDirectPool();
  const client = await directPool.connect();

  try {
    await client.query('BEGIN');
    await client.query(INIT_SCHEMA_SQL);
    const seedResult = await client.query(LAW_SEED_SQL);
    await client.query(
      `INSERT INTO public.audit_logs (event_code, severity, detail_json)
       VALUES ($1, $2, $3::jsonb)`,
      [
        'DB_INIT_SUCCESS',
        'INFO',
        JSON.stringify({
          version: 'v110-4c',
          tables: 11,
          lawSeedsInserted: seedResult.rowCount ?? 0,
        }),
      ]
    );
    await client.query('COMMIT');

    return NextResponse.json({
      ok: true,
      version: 'v110-4c',
      tablesInitialized: 11,
      lawSeedsInserted: seedResult.rowCount ?? 0,
      security: 'FORCE_RLS + TABLE_AND_SEQUENCE_REVOKE_ALL_APPLIED',
      nextAction: 'Vercel ENV에서 ENABLE_DB_INIT 삭제 후 즉시 Redeploy 진행',
    });
  } catch (err) {
    await client.query('ROLLBACK');
    const message = err instanceof Error ? err.message : 'UNKNOWN_ERROR';
    console.error('[SCT-INIT-DB] Failed:', message);
    return NextResponse.json(
      { ok: false, error: 'DB_INIT_FAILED', message },
      { status: 500 }
    );
  } finally {
    client.release();
    await directPool.end();
  }
}