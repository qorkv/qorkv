import type { ConnectionOptions } from 'node:tls';

export interface QorkvClientOptions {
  host?: string;
  port?: number;
  tenantUser?: string | null;
  token?: string | null;
  tls?: boolean;
  tlsOptions?: ConnectionOptions;
}

export interface SetOptions {
  ttlSeconds?: number | null;
  nx?: boolean;
}

export class QorkvClient {
  constructor(options?: QorkvClientOptions);
  connect(): Promise<this>;
  auth(tenantUser: string | null, token: string): Promise<string>;
  ping(msg?: string): Promise<string>;
  get(key: string): Promise<string | null>;
  set(key: string, value: string | number, options?: SetOptions): Promise<boolean>;
  del(...keys: string[]): Promise<number>;
  incr(key: string, by?: number): Promise<number>;
  epochBump(scope: string): Promise<number>;
  idempotentClaim(key: string, value: string, ttlSeconds?: number): Promise<{ claimed: boolean; value: string }>;
  bfAdd(key: string, item: string): Promise<boolean>;
  bfExists(key: string, item: string): Promise<boolean>;
  auditVerify(): Promise<{ valid: boolean; entries: number }>;
  sweep(): Promise<number>;
  docPut(collection: string, id: string | number, doc: Record<string, unknown>): Promise<boolean>;
  docDel(collection: string, id: string | number): Promise<boolean>;
  indexCreate(collection: string, field: string): Promise<number>;
  query<T = unknown>(sql: string): Promise<T>;
  rateLimit(key: string, limit: number, windowMs: number): Promise<{ allowed: boolean; remaining: number; resetMs: number }>;
  vecSet(index: string, id: string | number, vector: number[], meta?: Record<string, unknown> | null): Promise<boolean>;
  vecDel(index: string, id: string | number): Promise<boolean>;
  vecSearch(index: string, queryVector: number[], topK?: number): Promise<Array<{ id: string; score: number; meta?: Record<string, unknown> }>>;
  vecInfo(index: string): Promise<{ count: number; dim: number }>;
  pipeline(commands: Array<Array<string | number>>): Promise<unknown[]>;
  command(args: Array<string | number>): Promise<unknown>;
  close(): void;
}
