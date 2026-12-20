import net from 'node:net';
import tls from 'node:tls';

/**
 * Zero-dependency async Node.js client for QorKV over TCP or TLS 1.3 / mTLS.
 */
export class QorkvClient {
  constructor(options = {}) {
    this.host = options.host ?? '127.0.0.1';
    this.port = options.port ?? 6381;
    this.tenantUser = options.tenantUser ?? null;
    this.token = options.token ?? null;
    this.tls = options.tls ?? false;
    this.tlsOptions = options.tlsOptions ?? {};
    this.socket = null;
    this._connecting = null;
    this.buffer = Buffer.alloc(0);
    this.waiters = [];
  }

  async connect() {
    if (this.socket && !this.socket.destroyed && !this._connecting) return this;
    if (this._connecting) {
      await this._connecting;
      return this;
    }

    this._connecting = (async () => {
      await new Promise((resolve, reject) => {
        const onConnect = () => {
          this.socket.setNoDelay(true);
          resolve();
        };
        this.socket = this.tls
          ? tls.connect({ host: this.host, port: this.port, ...this.tlsOptions }, onConnect)
          : net.createConnection({ host: this.host, port: this.port }, onConnect);

        this.socket.on('error', (err) => {
          reject(err);
          while (this.waiters.length > 0) {
            this.waiters.shift().reject(err);
          }
        });
        this.socket.on('data', (chunk) => this._onData(chunk));
        this.socket.on('close', () => {
          while (this.waiters.length > 0) {
            this.waiters.shift().reject(new Error('QorKV connection closed'));
          }
        });
      });

      if (this.token) {
        try {
          await this._sendCommand(this.tenantUser ? ['AUTH', this.tenantUser, this.token] : ['AUTH', this.token]);
        } catch (err) {
          this.close();
          throw err;
        }
      }
    })();

    try {
      await this._connecting;
    } finally {
      this._connecting = null;
    }
    return this;
  }

  _sendCommand(args) {
    return new Promise((resolve, reject) => {
      this.waiters.push({ resolve, reject });
      this.socket.write(encodeResp(args));
    });
  }

  async auth(tenantUser, token) {
    const args = tenantUser ? ['AUTH', tenantUser, token] : ['AUTH', token];
    return this.command(args);
  }

  async ping(msg) {
    return this.command(msg ? ['PING', msg] : ['PING']);
  }

  async get(key) {
    return this.command(['GET', key]);
  }

  async set(key, value, { ttlSeconds = null, nx = false } = {}) {
    const args = ['SET', key, String(value)];
    if (ttlSeconds && ttlSeconds > 0) args.push('EX', String(ttlSeconds));
    if (nx) args.push('NX');
    return (await this.command(args)) === 'OK';
  }

  async del(...keys) {
    if (keys.length === 0) return 0;
    return this.command(['DEL', ...keys]);
  }

  async incr(key, by = 1) {
    return by === 1 ? this.command(['INCR', key]) : this.command(['INCRBY', key, String(by)]);
  }

  async epochBump(scope) {
    return this.command(['QOR.EPOCH.BUMP', scope]);
  }

  async idempotentClaim(key, value, ttlSeconds = 300) {
    const [claimed, val] = await this.command(['QOR.IDEMPOTENT', key, String(value), String(ttlSeconds)]);
    return { claimed: Number(claimed) === 1, value: val };
  }

  async bfAdd(key, item) {
    return (await this.command(['BF.ADD', key, String(item)])) === 1;
  }

  async bfExists(key, item) {
    return (await this.command(['BF.EXISTS', key, String(item)])) === 1;
  }

  async auditVerify() {
    const [status, entries] = await this.command(['QOR.AUDIT.VERIFY']);
    return { valid: status === 'VALID', entries: Number(entries) };
  }

  async sweep() {
    return this.command(['QOR.SWEEP']);
  }

  async docPut(collection, id, doc) {
    return (await this.command(['QOR.DOC.PUT', collection, String(id), JSON.stringify(doc)])) === 1;
  }

  async docDel(collection, id) {
    return (await this.command(['QOR.DOC.DEL', collection, String(id)])) === 1;
  }

  async indexCreate(collection, field) {
    return this.command(['QOR.INDEX.CREATE', collection, field]);
  }

  async query(sql) {
    const raw = await this.command(['QOR.QUERY', sql]);
    return JSON.parse(raw);
  }

  async rateLimit(key, limit, windowMs) {
    const [allowed, remaining, resetMs] = await this.command([
      'QOR.RATELIMIT',
      key,
      String(limit),
      String(windowMs),
    ]);
    return { allowed: Number(allowed) === 1, remaining: Number(remaining), resetMs: Number(resetMs) };
  }

  async queuePush(queue, payload, { delaySeconds = 0, maxRetries = 3 } = {}) {
    const args = ['QOR.QUEUE.PUSH', queue, String(payload)];
    if (delaySeconds > 0) args.push('DELAY', String(delaySeconds));
    if (maxRetries >= 0) args.push('RETRIES', String(maxRetries));
    return Number(await this.command(args));
  }

  async queuePop(queue, visibilitySeconds = 30) {
    const res = await this.command(['QOR.QUEUE.POP', queue, String(visibilitySeconds)]);
    if (!Array.isArray(res) || res.length < 3) return null;
    return { id: Number(res[0]), payload: String(res[1]), attempts: Number(res[2]) };
  }

  async queueAck(queue, jobId) {
    return Number(await this.command(['QOR.QUEUE.ACK', queue, String(jobId)])) === 1;
  }

  async queueNack(queue, jobId) {
    return String(await this.command(['QOR.QUEUE.NACK', queue, String(jobId)]));
  }

  async queueInfo(queue) {
    const res = await this.command(['QOR.QUEUE.INFO', queue]);
    return {
      ready: Number(res[0] || 0),
      delayed: Number(res[1] || 0),
      inFlight: Number(res[2] || 0),
      dlq: Number(res[3] || 0),
    };
  }

  async vecSet(index, id, vector, meta = null) {
    const args = ['VEC.SET', index, String(id), JSON.stringify(vector)];
    if (meta !== null) args.push(JSON.stringify(meta));
    return (await this.command(args)) === 1;
  }

  async vecDel(index, id) {
    return (await this.command(['VEC.DEL', index, String(id)])) === 1;
  }

  async vecSearch(index, queryVector, topK = 10) {
    const raw = await this.command(['VEC.SEARCH', index, JSON.stringify(queryVector), String(topK)]);
    return JSON.parse(raw);
  }

  async vecInfo(index) {
    const [count, dim] = await this.command(['VEC.INFO', index]);
    return { count: Number(count), dim: Number(dim) };
  }

  async pipeline(commands) {
    if (!commands.length) return [];
    await this.connect();
    const payload = commands.map((args) => encodeResp(args)).join('');
    const promises = commands.map(
      () => new Promise((resolve, reject) => this.waiters.push({ resolve, reject }))
    );
    this.socket.write(payload);
    return Promise.all(promises);
  }

  async command(args) {
    await this.connect();
    return new Promise((resolve, reject) => {
      this.waiters.push({ resolve, reject });
      this.socket.write(encodeResp(args));
    });
  }

  close() {
    if (this.socket && !this.socket.destroyed) {
      this.socket.end();
      this.socket.destroy();
    }
    this.socket = null;
  }

  _onData(chunk) {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    while (this.waiters.length > 0) {
      const parsed = tryDecodeResp(this.buffer, 0);
      if (!parsed) break;
      this.buffer = this.buffer.subarray(parsed.nextOffset);
      const waiter = this.waiters.shift();
      if (parsed.isError) {
        waiter.reject(new Error(parsed.value));
      } else {
        waiter.resolve(parsed.value);
      }
    }
  }
}

function encodeResp(args) {
  let out = `*${args.length}\r\n`;
  for (const a of args) {
    const s = String(a);
    out += `$${Buffer.byteLength(s)}\r\n${s}\r\n`;
  }
  return out;
}

function tryDecodeResp(buf, offset) {
  if (offset >= buf.length) return null;
  const crlf = buf.indexOf('\r\n', offset);
  if (crlf === -1) return null;
  const prefix = String.fromCharCode(buf[offset]);
  const line = buf.subarray(offset + 1, crlf).toString('utf8');
  let cursor = crlf + 2;

  if (prefix === '+') return { value: line, nextOffset: cursor, isError: false };
  if (prefix === '-') return { value: line, nextOffset: cursor, isError: true };
  if (prefix === ':') return { value: Number(line), nextOffset: cursor, isError: false };
  if (prefix === '$') {
    const len = Number(line);
    if (len < 0) return { value: null, nextOffset: cursor, isError: false };
    if (buf.length < cursor + len + 2) return null;
    const val = buf.subarray(cursor, cursor + len).toString('utf8');
    return { value: val, nextOffset: cursor + len + 2, isError: false };
  }
  if (prefix === '*') {
    const count = Number(line);
    if (count < 0) return { value: null, nextOffset: cursor, isError: false };
    const arr = [];
    for (let i = 0; i < count; i++) {
      const item = tryDecodeResp(buf, cursor);
      if (!item) return null;
      arr.push(item.value);
      cursor = item.nextOffset;
    }
    return { value: arr, nextOffset: cursor, isError: false };
  }
  return { value: `Unknown RESP prefix: ${prefix}`, nextOffset: cursor, isError: true };
}
