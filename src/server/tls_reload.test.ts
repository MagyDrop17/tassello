import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, createPrivateKey, generateKeyPairSync, X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, readdir, readFile, rename, rm, symlink, writeFile } from 'node:fs/promises';
import { createServer } from 'node:https';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test, type TestContext } from 'node:test';
import { connect } from 'node:tls';

import { CertificateWatch, checkPair, fingerprintOfPem, type Pair } from './tls_reload.ts';
import { makeCertificate, ownCertificate } from './tls_self_signed.ts';
import { hasOpenssl } from './test_authority.ts';

const DAY = 86_400_000;

function makePair(made = new Date()): Pair {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  return {
    cert: makeCertificate(privateKey, { dns: ['localhost'], ips: ['127.0.0.1'] }, made),
    key: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  };
}

function recorder() {
  const info: string[] = [];
  const warn: string[] = [];
  return {
    info: (message: string) => info.push(message),
    warn: (message: string) => warn.push(message),
    debug: () => {},
    error: () => {},
    logged: { info, warn },
  };
}

async function temporaryDirectory(t: TestContext): Promise<string> {
  const dir = await mkdtemp(path.join(tmpdir(), 'tls-reload-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

// As certbot & co. do: a whole new file in the old one's place
async function replace(file: string, content: string): Promise<void> {
  await writeFile(`${file}.new`, content);
  await rename(`${file}.new`, file);
}

// A watch on cert.pem and key.pem, which hold the initial pair
async function watchFiles(t: TestContext, initial = makePair()) {
  const dir = await temporaryDirectory(t);
  const cert = path.join(dir, 'cert.pem');
  const key = path.join(dir, 'key.pem');
  await writeFile(cert, initial.cert);
  await writeFile(key, initial.key);
  const applied: Pair[] = [];
  const logger = recorder();
  const watch = new CertificateWatch({
    source: { kind: 'files', cert, key },
    initial,
    apply: (pair) => applied.push(pair),
    logger,
  });
  t.after(() => watch.stop());
  return { dir, cert, key, initial, applied, logger, watch };
}

test('an unchanged pair is not applied again', async (t) => {
  const { cert, initial, applied, logger, watch } = await watchFiles(t);

  assert.equal(await watch.check(), false);
  assert.equal(await watch.check(), false);
  // Written again with what it held
  await replace(cert, initial.cert);
  assert.equal(await watch.check(), false);

  assert.deepEqual(applied, []);
  assert.deepEqual(logger.logged, { info: [], warn: [] });
});

test('a new pair is applied and logged with its fingerprint', async (t) => {
  const { cert, key, applied, logger, watch } = await watchFiles(t);
  await watch.check();
  const next = makePair();
  await replace(cert, next.cert);
  await replace(key, next.key);

  assert.equal(await watch.check(), true);
  assert.equal(await watch.check(), false);

  assert.deepEqual(applied, [next]);
  assert.deepEqual(watch.current, next);
  assert.deepEqual(logger.logged, {
    info: [`New certificate from ${cert}, SHA-256 ${new X509Certificate(next.cert).fingerprint256}`],
    warn: [],
  });
});

test('a symlink swapped to a new pair is applied', async (t) => {
  const dir = await temporaryDirectory(t);
  const [first, next] = [makePair(), makePair()];
  for (const [n, pair] of [first, next].entries()) {
    await writeFile(path.join(dir, `cert${n}.pem`), pair.cert);
    await writeFile(path.join(dir, `key${n}.pem`), pair.key);
  }
  const cert = path.join(dir, 'fullchain.pem');
  const key = path.join(dir, 'privkey.pem');
  await symlink('cert0.pem', cert);
  await symlink('key0.pem', key);
  const applied: Pair[] = [];
  const watch = new CertificateWatch({
    source: { kind: 'files', cert, key },
    initial: first,
    apply: (pair) => applied.push(pair),
    logger: recorder(),
  });
  assert.equal(await watch.check(), false);

  for (const [link, target] of [[cert, 'cert1.pem'], [key, 'key1.pem']]) {
    await symlink(target, `${link}.new`);
    await rename(`${link}.new`, link);
  }

  assert.equal(await watch.check(), true);
  assert.deepEqual(applied, [next]);
});

test('a new certificate with the old key is kept out, warned once, then applied when the key follows', async (t) => {
  const { cert, key, initial, applied, logger, watch } = await watchFiles(t);
  await watch.check();
  const next = makePair();
  await replace(cert, next.cert);

  assert.equal(await watch.check(), false);
  assert.equal(await watch.check(), false);
  assert.deepEqual(applied, []);
  assert.deepEqual(watch.current, initial);
  assert.deepEqual(logger.logged.warn, [
    `${cert} and ${key} changed but cannot be used (the key is not the certificate's): still serving the previous certificate`,
  ]);

  await replace(key, next.key);
  assert.equal(await watch.check(), true);
  assert.deepEqual(applied, [next]);
  assert.equal(logger.logged.warn.length, 1);
});

test('an unreadable or broken certificate file is kept out, warned of when the next check finds it too', async (t) => {
  const { cert, key, initial, applied, logger, watch } = await watchFiles(t);
  await watch.check();

  await replace(cert, 'not a certificate');
  assert.equal(await watch.check(), false);
  assert.deepEqual(logger.logged.warn, []);
  assert.equal(await watch.check(), false);
  await rm(cert);
  assert.equal(await watch.check(), false);
  assert.equal(await watch.check(), false);
  assert.equal(await watch.check(), false);

  assert.deepEqual(applied, []);
  assert.deepEqual(watch.current, initial);
  assert.equal(logger.logged.warn.length, 2);
  for (const warning of logger.logged.warn) {
    assert.match(warning, /changed but cannot be used \(.+\): still serving the previous certificate$/);
  }

  const next = makePair();
  await writeFile(cert, next.cert);
  await replace(key, next.key);
  assert.equal(await watch.check(), true);

  // Gone, back as served, gone again: warned each time it stays gone
  await rm(cert);
  await watch.check();
  await watch.check();
  await writeFile(cert, next.cert);
  await watch.check();
  await rm(cert);
  await watch.check();
  await watch.check();
  assert.equal(logger.logged.warn.length, 4);
});

test('a renewal caught between its certificate and its key is not warned of', async (t) => {
  const { cert, key, applied, logger, watch } = await watchFiles(t);
  await watch.check();
  const next = makePair();

  await replace(cert, next.cert);
  assert.equal(await watch.check(), false);
  await replace(key, next.key);
  assert.equal(await watch.check(), true);

  assert.deepEqual(applied, [next]);
  assert.deepEqual(logger.logged.warn, []);
});

test('an expired certificate is not applied', async (t) => {
  const { cert, key, initial, applied, logger, watch } = await watchFiles(t);
  await watch.check();
  const old = makePair(new Date(Date.now() - 900 * DAY));

  await replace(cert, old.cert);
  await replace(key, old.key);
  await watch.check();
  assert.equal(await watch.check(), false);

  assert.deepEqual(applied, []);
  assert.deepEqual(watch.current, initial);
  assert.match(logger.logged.warn[0], /cannot be used \(it expired on .+\)/);
});

test('own: a key file spoilt while running is written again from the key in use, the other kept aside', async (t) => {
  const dir = await temporaryDirectory(t);
  const first = await ownCertificate(dir);
  const applied: Pair[] = [];
  const logger = recorder();
  const watch = new CertificateWatch({
    source: { kind: 'own', dir },
    initial: { cert: first.cert, key: first.key },
    apply: (pair) => applied.push(pair),
    logger,
  });
  await writeFile(path.join(dir, 'key.pem'), 'spoilt');

  assert.equal(await watch.check(), false);

  assert.deepEqual(applied, []);
  assert.equal(await readFile(path.join(dir, 'key.pem'), 'utf8'), first.key);
  const aside = (await readdir(dir)).filter((name) => name.startsWith('key.pem.bad-'));
  assert.equal(aside.length, 1);
  assert.equal(await readFile(path.join(dir, aside[0]), 'utf8'), 'spoilt');
  assert.equal(logger.logged.warn.length, 1);
  assert.match(logger.logged.warn[0], /written again from the key in use/);
});

test('own: a key file gone while running, at renewal time, keeps the key', async (t) => {
  const dir = await temporaryDirectory(t);
  const first = await ownCertificate(dir);
  let now = new Date();
  const applied: Pair[] = [];
  const watch = new CertificateWatch({
    source: { kind: 'own', dir },
    initial: { cert: first.cert, key: first.key },
    apply: (pair) => applied.push(pair),
    logger: recorder(),
    now: () => now,
  });
  await rm(path.join(dir, 'key.pem'));
  now = new Date(now.getTime() + 800 * DAY);

  assert.equal(await watch.check(), true);
  assert.equal(applied[0].key, first.key);
  assert.equal(await readFile(path.join(dir, 'key.pem'), 'utf8'), first.key);
});

test('own: a renewal is applied with the renewal warning', async (t) => {
  const dir = await temporaryDirectory(t);
  const first = await ownCertificate(dir);
  let now = new Date();
  const applied: Pair[] = [];
  const logger = recorder();
  const watch = new CertificateWatch({
    source: { kind: 'own', dir },
    initial: { cert: first.cert, key: first.key },
    apply: (pair) => applied.push(pair),
    logger,
    now: () => now,
  });
  assert.equal(await watch.check(), false);

  now = new Date(now.getTime() + 800 * DAY);
  // At once, as two timers may be: renewed once
  assert.deepEqual(await Promise.all([watch.check(), watch.check()]), [true, false]);

  assert.equal(applied.length, 1);
  assert.notEqual(applied[0].cert, first.cert);
  assert.equal(applied[0].key, first.key);
  assert.deepEqual(watch.current, applied[0]);
  const fingerprint = new X509Certificate(applied[0].cert).fingerprint256;
  assert.deepEqual(logger.logged.warn, [
    `A new certificate: hubs and phones that pinned the old one must pair with this robot again (hubs: tassello robots remove <id>, then tassello robots add … --fingerprint ${fingerprint})`,
  ]);
});

test('own: a certificate renewed by someone else is applied, after an apply that failed too', async (t) => {
  const dir = await temporaryDirectory(t);
  const first = await ownCertificate(dir);
  const applied: Pair[] = [];
  const logger = recorder();
  let broken = false;
  const watch = new CertificateWatch({
    source: { kind: 'own', dir },
    initial: { cert: first.cert, key: first.key },
    apply: (pair) => {
      if (broken) {
        throw new Error('no');
      }
      applied.push(pair);
    },
    logger,
  });
  assert.equal(await watch.check(), false);

  // As another process on the same directory would: the kept key, a new certificate
  const cert = makeCertificate(createPrivateKey(first.key), { dns: ['localhost'], ips: [] }, new Date());
  await replace(path.join(dir, 'cert.pem'), cert);
  assert.equal((await ownCertificate(dir)).made, 'kept');
  broken = true;
  assert.equal(await watch.check(), false);
  assert.equal(watch.current.cert, first.cert);
  broken = false;
  logger.logged.warn.length = 0;

  assert.equal(await watch.check(), true);
  assert.equal(await watch.check(), false);

  assert.deepEqual(applied, [{ cert, key: first.key }]);
  assert.deepEqual(watch.current, applied[0]);
  assert.deepEqual(logger.logged.warn, [
    `A new certificate: hubs and phones that pinned the old one must pair with this robot again (hubs: tassello robots remove <id>, then tassello robots add … --fingerprint ${new X509Certificate(cert).fingerprint256})`,
  ]);
});

test('a certificate with less than 14 days left is warned at start, not twice in a day', async (t) => {
  // Valid 825 days from the day before it is made
  const initial = makePair(new Date(Date.now() - 815 * DAY));
  const dir = await temporaryDirectory(t);
  await writeFile(path.join(dir, 'cert.pem'), initial.cert);
  await writeFile(path.join(dir, 'key.pem'), initial.key);
  const logger = recorder();
  let now = new Date();
  const watch = new CertificateWatch({
    source: { kind: 'files', cert: path.join(dir, 'cert.pem'), key: path.join(dir, 'key.pem') },
    initial,
    apply: () => {},
    logger,
    now: () => now,
  });
  t.after(() => watch.stop());
  const validTo = new X509Certificate(initial.cert).validTo;

  watch.start();
  await watch.check();
  assert.deepEqual(logger.logged.warn, [`The certificate expires on ${validTo} (8 days): renew it`]);

  now = new Date(now.getTime() + DAY);
  await watch.check();
  assert.deepEqual(logger.logged.warn.slice(1), [`The certificate expires on ${validTo} (7 days): renew it`]);
});

// A certificate valid for that many days from now, with openssl
async function makeDated(t: TestContext, days: number): Promise<Pair> {
  const dir = await temporaryDirectory(t);
  const cert = path.join(dir, 'cert.pem');
  const key = path.join(dir, 'key.pem');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-subj', '/CN=robot', '-days', String(days), '-keyout', key, '-out', cert], { stdio: 'ignore' });
  return { cert: await readFile(cert, 'utf8'), key: await readFile(key, 'utf8') };
}

// What is warned when that long is left of it
async function warnedWith(t: TestContext, pair: Pair, left: number): Promise<string[]> {
  const { cert, key } = await watchFiles(t, pair);
  const logger = recorder();
  const now = new Date(Date.parse(new X509Certificate(pair.cert).validTo) - left);
  const watch = new CertificateWatch({ source: { kind: 'files', cert, key }, initial: pair, apply: () => {}, logger, now: () => now });
  await watch.check();
  return logger.logged.warn;
}

const HOUR = 3_600_000;

test('a short-lived certificate is warned of in its last quarter only', { skip: !hasOpenssl && 'no openssl' }, async (t) => {
  const pair = await makeDated(t, 1);
  const { validTo } = new X509Certificate(pair.cert);

  assert.deepEqual(await warnedWith(t, pair, 20 * HOUR), []);
  assert.deepEqual(await warnedWith(t, pair, 5 * HOUR), [`The certificate expires on ${validTo} (0 days): renew it`]);
});

test('a 90 day certificate with 10 days left is warned of', { skip: !hasOpenssl && 'no openssl' }, async (t) => {
  const pair = await makeDated(t, 90);
  const { validTo } = new X509Certificate(pair.cert);

  assert.deepEqual(await warnedWith(t, pair, 10 * DAY), [`The certificate expires on ${validTo} (10 days): renew it`]);
});

test('an expired certificate is said to have expired', async (t) => {
  const pair = makePair();
  const { validTo } = new X509Certificate(pair.cert);

  assert.deepEqual(await warnedWith(t, pair, -HOUR), [`The certificate expired on ${validTo}: renew it`]);
});

test('a new certificate near its expiry is warned of at once, though one was today', async (t) => {
  // Valid 825 days from the day before it is made
  const nearly = () => makePair(new Date(Date.now() - 815 * DAY));
  const { cert, key, logger, watch } = await watchFiles(t, nearly());
  await watch.check();
  const next = nearly();
  await replace(cert, next.cert);
  await replace(key, next.key);

  assert.equal(await watch.check(), true);

  assert.equal(logger.logged.warn.length, 2);
  assert.equal(logger.logged.warn[1], `The certificate expires on ${new X509Certificate(next.cert).validTo} (8 days): renew it`);
});

test('a check that fails unexpectedly neither rejects nor stops the next ones', async (t) => {
  const initial = makePair();
  const { cert, key } = await watchFiles(t, initial);
  const logger = recorder();
  // The clock fails once the pair is applied
  let broken = false;
  const watch = new CertificateWatch({
    source: { kind: 'files', cert, key },
    initial,
    apply: () => {
      broken = true;
    },
    logger,
    now: () => {
      if (broken) {
        throw new Error('no clock');
      }
      return new Date();
    },
  });
  const next = makePair();
  await replace(cert, next.cert);
  await replace(key, next.key);

  // Applied before it failed
  assert.equal(await watch.check(), true);
  assert.deepEqual(logger.logged.warn, ['The certificate check failed (no clock)']);
  broken = false;
  assert.equal(await watch.check(), false);
});

test('fingerprintOfPem matches the base64url SHA-256 of the certificate\'s DER', () => {
  const { cert } = makePair();

  assert.equal(fingerprintOfPem(cert), createHash('sha256').update(new X509Certificate(cert).raw).digest('base64url'));
});

test('checkPair refuses a key that does not parse', () => {
  assert.throws(() => checkPair({ cert: makePair().cert, key: 'not a key' }));
});

function servedFingerprint(port: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = connect({ host: '127.0.0.1', port, rejectUnauthorized: false }, () => {
      resolve(socket.getPeerCertificate().fingerprint256);
      socket.end();
    });
    socket.on('error', reject);
  });
}

test('a running HTTPS server serves the new certificate after check()', async (t) => {
  const dir = await temporaryDirectory(t);
  const source = { kind: 'files' as const, cert: path.join(dir, 'cert.pem'), key: path.join(dir, 'key.pem') };
  const [first, next] = [makePair(), makePair()];
  await writeFile(source.cert, first.cert);
  await writeFile(source.key, first.key);
  const server = createServer(first, (_req, res) => res.end());
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  const { port } = server.address() as AddressInfo;
  const watch = new CertificateWatch({
    source,
    initial: first,
    apply: (pair) => server.setSecureContext(pair),
    logger: recorder(),
  });
  assert.equal(await servedFingerprint(port), new X509Certificate(first.cert).fingerprint256);

  await replace(source.cert, next.cert);
  await replace(source.key, next.key);
  assert.equal(await watch.check(), true);

  assert.equal(await servedFingerprint(port), new X509Certificate(next.cert).fingerprint256);
});
