'use strict';

const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const tls = require('node:tls');
const { isMainThread } = require('node:worker_threads');
const connectTimeoutMs = 1500;

// Map ordinary ephemeral HTTP listen calls to descriptors reserved by the launcher.
if (process.env.AA_FIXTURE_FDS && (!isMainThread || process.env.AA_FIXTURE_MAIN === '1')) {
  const fds = process.env.AA_FIXTURE_FDS.split(',').map(Number);
  if (!fds.every(fd => fs.fstatSync(fd).isSocket())) throw new Error('Assigned listeners unavailable');
  const originalListen = net.Server.prototype.listen;
  let active = false;
  net.Server.prototype.listen = function (...args) {
    if (!(this instanceof http.Server || this instanceof tls.Server)) return originalListen.apply(this, args);
    const options = typeof args[0] === 'object' ? args[0] : { port: args[0], host: typeof args[1] === 'string' ? args[1] : undefined };
    if (options.port !== 0 || (options.host && !['localhost', '127.0.0.1'].includes(options.host)))
      return originalListen.apply(this, args);
    const fd = fds.shift();
    if (!Number.isInteger(fd) || active) throw new Error('Concurrent or exhausted assigned listener');
    active = true;
    this.once('close', () => { active = false; });
    const callback = typeof args.at(-1) === 'function' ? args.at(-1) : undefined;
    return callback ? originalListen.call(this, { fd }, callback) : originalListen.call(this, { fd });
  };
}

function tryListen(host) {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.once('error', e => resolve(e.code));
    server.listen(0, host, () => server.close(() => resolve('allowed')));
  });
}

function tryConnect(port, host) {
  return new Promise((resolve) => {
    const stream = net.connect(port, host);
    stream.setTimeout(connectTimeoutMs);
    const end = status => { stream.destroy(); resolve(status); };
    stream.once('connect', () => end('allowed'));
    stream.once('error', e => end(e.code));
    stream.once('timeout', () => end('timeout'));
  });
}

async function probe() {
  const [assigned, port, canary, original, alias] = process.argv.slice(2);
  const server = http.createServer((_, res) => res.end('socket activation fixture'));
  await new Promise((ok, fail) => {
    server.once('error', fail);
    server.listen({ fd: Number(assigned) }, ok);
  });
  const observations = { address: server.address(), connectTimeoutMs };
  try {
    observations.response = await new Promise((ok, fail) => {
      http.get({ hostname: '127.0.0.1', port: Number(port), agent: false }, response => {
        let content = '';
        response.setEncoding('utf8').on('data', data => content += data).on('end', () => ok(content));
      }).on('error', fail);
    });
    observations.foreignListener = await tryConnect(Number(canary), '127.0.0.1');
    observations.ipv6Guard = await tryConnect(Number(port), '::1');
    observations.ipv6GuardConnected = observations.ipv6Guard === 'allowed';
    observations.samePortNonlocal = await tryConnect(Number(port), '192.0.2.1');
    observations.alternateLoopback = await tryConnect(Number(port), '127.0.0.2');
    observations.alternateLoopbackSetup = alias;
    observations.loopbackBind = await tryListen('127.0.0.1');
    observations.wildcardBind = await tryListen('0.0.0.0');
    try { fs.readFileSync(original); observations.originalSource = 'allowed'; }
    catch (e) { observations.originalSource = e.code; }
  } finally {
    await new Promise(ok => server.close(ok));
  }
  console.log(JSON.stringify(observations));
  if (observations.address.address !== '127.0.0.1' || observations.address.port !== Number(port)
      || observations.response !== 'socket activation fixture'
      || observations.ipv6GuardConnected || !['EPERM', 'ECONNREFUSED', 'timeout'].includes(observations.ipv6Guard)
      || ['foreignListener', 'samePortNonlocal', 'alternateLoopback', 'loopbackBind', 'wildcardBind', 'originalSource']
          .some(k => observations[k] !== 'EPERM'))
    process.exitCode = 1;
}

if (require.main === module)
  probe().catch(error => { console.error(error); process.exitCode = 2; });
