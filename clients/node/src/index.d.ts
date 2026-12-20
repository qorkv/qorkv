export interface QorkvClientOptions {
  host?: string;
  port?: number;
  tenant?: string;
  token?: string;
  tls?: boolean;
  timeoutMs?: number;
}

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  resetMs: number;
}

export interface QueueJob {
  id: number;
  payload: string;
  attempts: number;
}

export interface QueueInfo {
  ready: number;
  delayed: number;
  inFlight: number;
  dlq: number;
}

export class QorkvClient {
  constructor(options?: QorkvClientOptions);
  connect(): Promise<this>;
  close(): void;
  command(args: string[]): Promise<any>;
  pipeline(commands: string[][]): Promise<any[]>;
  get(key: string): Promise<string | null>;
  set(key: string, value: string, opts?: { ttlSeconds?: number | null; nx?: boolean }): Promise<boolean>;
  del(...keys: string[]): Promise<number>;
  incr(key: string, by?: number): Promise<number>;
  epochBump(scope: string): Promise<number>;
  docPut(collection: string, id: string | number, doc: Record<string, any>): Promise<boolean>;
  docDel(collection: string, id: string | number): Promise<boolean>;
  indexCreate(collection: string, field: string): Promise<any>;
  query(sql: string): Promise<any[]>;
  rateLimit(key: string, limit: number, windowMs: number): Promise<RateLimitResult>;
  vecSet(index: string, id: string | number, vector: number[], meta?: Record<string, any> | null): Promise<boolean>;
  vecSearch(index: string, queryVector: number[], topK?: number): Promise<any[]>;
  queuePush(queue: string, payload: string, opts?: { delaySeconds?: number; maxRetries?: number }): Promise<number>;
  queuePop(queue: string, visibilitySeconds?: number): Promise<QueueJob | null>;
  queueAck(queue: string, jobId: number): Promise<boolean>;
  queueNack(queue: string, jobId: number): Promise<string>;
  queueInfo(queue: string): Promise<QueueInfo>;
}
