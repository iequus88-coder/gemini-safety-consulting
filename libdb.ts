lib/db.ts


import { Pool, PoolClient, QueryResult, QueryResultRow } from 'pg';
import crypto from 'crypto';

declare global {
  // eslint-disable-next-line no-var
  var __sctRuntimePool: Pool | undefined;
}

/**
 * Supabase 연결 문자열 정리
 * - Pooler(6543) 및 Direct(5432) 환경에서 SSL 모드 충돌 방지
 */
function sanitizeConnectionString(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    // pg 라이브러리 ssl 옵션과 중복 충돌 방지
    parsed.searchParams.delete('sslmode');
    return parsed.toString();
  } catch {
    return rawUrl;
  }
}

/**
 * [Blocker 4 반영] TLS 루트 CA 인증서 분기
 * - SUPABASE_DB_CA_CERT 환경변수가 설정된 경우 엄격 검증(rejectUnauthorized: true)
 */
function getSslConfig(): { rejectUnauthorized: boolean; ca?: string } {
  const caCert = process.env.SUPABASE_DB_CA_CERT;
  if (caCert && caCert.trim().length > 0) {
    return {
      rejectUnauthorized: true,
      ca: caCert.replace(/\\n/g, '\n'),
    };
  }
  return { rejectUnauthorized: false };
}

/**
 * [런타임 전용] Supabase Transaction Pooler (Port 6543)
 * 주의: Transaction Pooler 모드에서는 Named Prepared Statement 절대 금지
 */
export function getRuntimePool(): Pool {
  if (!global.__sctRuntimePool) {
    const connStr = process.env.POSTGRES_URL;
    if (!connStr) {
      throw new Error('ENV_MISSING: POSTGRES_URL is not configured.');
    }

    global.__sctRuntimePool = new Pool({
      connectionString: sanitizeConnectionString(connStr),
      ssl: getSslConfig(),
      max: 5,
      idleTimeoutMillis: 15000,
      connectionTimeoutMillis: 10000,
      allowExitOnIdle: true,
    });

    global.__sctRuntimePool.on('error', (err) => {
      console.error('[SCT-DB] Unexpected runtime pool error:', err.message);
    });
  }
  return global.__sctRuntimePool;
}

/**
 * [초기화/DDL 전용] Supabase Direct Connection (Port 5432)
 * 호출 후 반드시 pool.end()로 즉시 종료할 것
 */
export function createDirectPool(): Pool {
  const directStr = process.env.POSTGRES_URL_NON_POOLING;
  if (!directStr) {
    throw new Error('ENV_MISSING: POSTGRES_URL_NON_POOLING is not configured.');
  }

  return new Pool({
    connectionString: sanitizeConnectionString(directStr),
    ssl: getSslConfig(),
    max: 1,
    idleTimeoutMillis: 5000,
    connectionTimeoutMillis: 15000,
  });
}

/**
 * [강제 규격] 6543 Pooler 안전 쿼리 래퍼
 * - name 속성을 원천 차단하여 Named Prepared Statement 생성 불가
 */
export async function query<T extends QueryResultRow = QueryResultRow>(
  text: string,
  params: unknown[] = []
): Promise<QueryResult<T>> {
  const pool = getRuntimePool();
  return pool.query<T>({
    text,
    values: params,
  });
}

/**
 * [트랜잭션 래퍼] quota_events 차감 등 원자적 처리 전용
 */
export async function withTransaction<T>(
  fn: (client: PoolClient) => Promise<T>
): Promise<T> {
  const pool = getRuntimePool();
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

/**
 * [보안 유틸] 상수 시간 문자열 비교 (타이밍 공격 방어)
 */
export function timingSafeEqualStr(a: string, b: string): boolean {
  if (!a || !b) return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    // 길이가 달라도 상수 시간 유지
    crypto.timingSafeEqual(bufA, bufA);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * [보안 유틸] 쉼표 구분 키 풀 검증 (ADMIN_MASTER_KEYS / RESCUE_KEYS)
 */
export function verifyKeyInPool(inputKey: string | null, envPoolValue: string | undefined): boolean {
  if (!inputKey || !envPoolValue) return false;
  const trimmedInput = inputKey.trim();
  const keys = envPoolValue
    .split(',')
    .map((k) => k.trim())
    .filter((k) => k.length > 0);

  let matched = false;
  for (const key of keys) {
    if (timingSafeEqualStr(trimmedInput, key)) {
      matched = true;
    }
  }
  return matched;
}