import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:https';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, before, test, type TestContext } from 'node:test';
import tls from 'node:tls';

import { agentFor, probeCertificate, robotRequest } from './robot_link.ts';
import { hasOpenssl, makeAuthority } from './test_authority.ts';
import { trustAuthorities } from './tls_trust.ts';

const skip = !hasOpenssl && 'no openssl';
// A fingerprint no certificate of these tests has
const OTHER = Array(32).fill('00').join(':');

let defaults: string[];
let dir: string;
before(async () => {
  defaults = tls.getCACertificates('default');
  dir = await mkdtemp(path.join(tmpdir(), 'tassello-trust-'));
});
after(async () => {
  tls.setDefaultCACertificates(defaults);
  await rm(dir, { recursive: true, force: true });
});

async function authority() {
  return makeAuthority(await mkdtemp(path.join(dir, 'ca-')));
}

// The URL, as localhost, of an HTTPS server with that certificate
async function serve(t: TestContext, certificate: { cert: string; key: string }): Promise<string> {
  const server = createServer(certificate, (_req, res) => res.end('{"ok":true}'));
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  return `https://localhost:${(server.address() as AddressInfo).port}`;
}

async function get(url: string, fingerprint: string) {
  const agent = agentFor(url, fingerprint);
  try {
    return await robotRequest({ url, agent }, 'GET', '/');
  } finally {
    agent.destroy();
  }
}

test('trustAuthorities() with no file keeps the bundled and system authorities', async () => {
  const expected = [...tls.getCACertificates('bundled'), ...tls.getCACertificates('system')];
  assert.equal(await trustAuthorities(), 0);
  // By fingerprint: the system's list may repeat a certificate, written another way
  const fingerprints = (pems: string[]) => new Set(pems.map((pem) => new X509Certificate(pem).fingerprint256));
  const trusted = fingerprints(tls.getCACertificates('default'));
  assert.deepEqual([...fingerprints(expected)].filter((fingerprint) => !trusted.has(fingerprint)), []);
});

test('trustAuthorities(caFile) adds the company authority', { skip }, async () => {
  const { caFile, caCert } = await authority();
  assert.equal(await trustAuthorities(caFile), 1);
  assert.ok(tls.getCACertificates('default').some((pem) => pem.trim() === caCert.trim()));
});

test('a --tls-ca file with a certificate that is not an authority\'s is warned of', { skip }, async () => {
  const company = await authority();
  const file = path.join(await mkdtemp(path.join(dir, 'leaf-')), 'ca.pem');
  await writeFile(file, company.caCert + company.leaf(['localhost']).cert);
  const warned: string[] = [];

  assert.equal(await trustAuthorities(file, (message) => warned.push(message)), 2);
  assert.equal(warned.length, 1);
  assert.match(warned[0], /1 of its certificates are not an authority's/);
});

test('a missing --tls-ca file is an error naming it', async () => {
  const file = path.join(dir, 'missing.pem');
  await assert.rejects(trustAuthorities(file), (e: Error) => e.message.startsWith(`--tls-ca ${file}: `));
});

test('a --tls-ca file with no certificate is an error naming it', async () => {
  const file = path.join(dir, 'empty.pem');
  await writeFile(file, 'not a certificate\n');
  await assert.rejects(trustAuthorities(file), { message: `--tls-ca ${file}: no certificate in it` });
});

test('a --tls-ca file with a broken certificate is an error naming it', async () => {
  const file = path.join(dir, 'broken.pem');
  await writeFile(file, '-----BEGIN CERTIFICATE-----\nbroken\n-----END CERTIFICATE-----\n');
  await assert.rejects(trustAuthorities(file), (e: Error) => e.message.startsWith(`--tls-ca ${file}: `));
});

test('probeCertificate trusts a robot signed by the company authority only after trustAuthorities', { skip }, async (t) => {
  const company = await authority();
  const url = await serve(t, company.leaf(['localhost']));
  assert.equal((await probeCertificate(url)).trusted, false);
  await trustAuthorities(company.caFile);
  assert.equal((await probeCertificate(url)).trusted, true);
});

test('a pinned robot whose certificate is now vouched for is accepted', { skip }, async (t) => {
  const company = await authority();
  const url = await serve(t, company.leaf(['localhost']));
  await trustAuthorities(company.caFile);
  assert.equal((await get(url, OTHER)).status, 200);
});

test('a pinned robot accepted on an authority\'s word is told of once, not when its pin matches', { skip }, async (t) => {
  const company = await authority();
  const url = await serve(t, company.leaf(['localhost']));
  await trustAuthorities(company.caFile);
  const told: string[] = [];
  const pinned = agentFor(url, OTHER, (fingerprint) => told.push(fingerprint));
  // A new connection each time
  const request = () => robotRequest({ url, agent: pinned }, 'GET', '/', { headers: { connection: 'close' } });
  try {
    await request();
    await request();
  } finally {
    pinned.destroy();
  }
  const { fingerprint } = await probeCertificate(url);
  assert.deepEqual(told, [fingerprint]);

  const matching = agentFor(url, fingerprint, (other) => told.push(other));
  try {
    await robotRequest({ url, agent: matching }, 'GET', '/');
  } finally {
    matching.destroy();
  }
  assert.equal(told.length, 1);
});

test('a pinned robot with a vouched certificate for another name is refused', { skip }, async (t) => {
  const company = await authority();
  const url = await serve(t, company.leaf(['other.example']));
  await trustAuthorities(company.caFile);
  await assert.rejects(get(url, OTHER), /certificate changed/);
});

test('a pinned self-signed robot whose pin matches is still accepted', { skip }, async (t) => {
  const key = path.join(dir, 'own.key');
  const cert = path.join(dir, 'own.pem');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-subj', '/CN=robot', '-days', '1', '-keyout', key, '-out', cert], { stdio: 'ignore' });
  const url = await serve(t, { cert: await readFile(cert, 'utf8'), key: await readFile(key, 'utf8') });
  const { fingerprint, trusted } = await probeCertificate(url);
  assert.equal(trusted, false);
  assert.equal((await get(url, fingerprint)).status, 200);
});

test('a pinned robot reached by an IP address its vouched certificate names is accepted', { skip }, async (t) => {
  const company = await authority();
  const url = await serve(t, company.leaf(['IP:127.0.0.1']));
  await trustAuthorities(company.caFile);
  assert.equal((await get(url.replace('localhost', '127.0.0.1'), OTHER)).status, 200);
});

test('a pinned robot reached by IP with a vouched certificate naming only a host is refused', { skip }, async (t) => {
  const company = await authority();
  const url = await serve(t, company.leaf(['localhost']));
  await trustAuthorities(company.caFile);
  await assert.rejects(get(url.replace('localhost', '127.0.0.1'), OTHER), /certificate changed/);
});

// As on a Node before 22.19, which has no way to set them
async function withoutCaFunctions(run: () => Promise<void>): Promise<void> {
  const { getCACertificates, setDefaultCACertificates } = tls;
  Object.assign(tls, { getCACertificates: undefined, setDefaultCACertificates: undefined });
  try {
    await run();
  } finally {
    Object.assign(tls, { getCACertificates, setDefaultCACertificates });
  }
}

test('trustAuthorities() with no file does nothing on a Node that cannot set authorities', async () => {
  await withoutCaFunctions(async () => {
    assert.equal(await trustAuthorities(), 0);
  });
});

test('--tls-ca on a Node that cannot set authorities is an error saying which Node can', async () => {
  await withoutCaFunctions(async () => {
    await assert.rejects(trustAuthorities(path.join(dir, 'ca.pem')), {
      message: `--tls-ca needs Node 22.19+ or 24.5+ (this is ${process.version})`,
    });
  });
});
