# QorKV Node.js / TypeScript Client (`@qorkv/client`)

Zero-dependency Node.js 18+ & TypeScript RESP2/3 client for **QorKV** (*Core Key-Value Engine*).

```bash
npm install @qorkv/client
```

```ts
import { QorkvClient } from '@qorkv/client';

const qor = new QorkvClient({ host: '127.0.0.1', port: 6381, tenant: 'acme:app', token: process.env.QORKV_TOKEN });
await qor.connect();
await qor.set('hello', 'world', { ttlSeconds: 300 });
```

Documentation: https://qorkv.com/docs#sdk-node
