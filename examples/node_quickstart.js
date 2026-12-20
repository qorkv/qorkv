/**
 * Minimal zero-dependency Node.js RESP client example for QorKV.
 * Run: node examples/node_quickstart.js
 */
const net = require('net');

function resp(...args) {
  return `*${args.length}\r\n` + args.map(a => {
    const s = String(a);
    return `$${Buffer.byteLength(s)}\r\n${s}\r\n`;
  }).join('');
}

const client = net.createConnection({ host: '127.0.0.1', port: 6381 }, () => {
  client.write(resp('AUTH', 'tenant_a:app_worker', 'change-me-tenant-a-app-token'));
  client.write(resp('SET', 'cache:hello', 'from-nodejs', 'EX', 60));
  client.write(resp('GET', 'cache:hello'));
  client.write(resp('QOR.EPOCH.BUMP', 'config'));
});

client.on('data', (chunk) => {
  process.stdout.write(chunk.toString());
  if (chunk.toString().includes(':')) client.end();
});
