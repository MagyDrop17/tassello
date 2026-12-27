// The authorities a hub trusts when it reaches its robots: Node's bundled
// ones, the system's, and a company's own (--tls-ca)

import { X509Certificate } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import tls from 'node:tls';

import { errorMessage } from './util.ts';

const CERTIFICATE = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;

async function authoritiesOf(file: string, warn: (message: string) => void): Promise<string[]> {
  let found: string[];
  let leaves: number;
  try {
    found = (await readFile(file, 'utf8')).match(CERTIFICATE) ?? [];
    // Said of the file, not later of the whole list
    leaves = found.filter((pem) => !new X509Certificate(pem).ca).length;
  } catch (e) {
    throw new Error(`--tls-ca ${file}: ${errorMessage(e)}`);
  }
  if (found.length === 0) {
    throw new Error(`--tls-ca ${file}: no certificate in it`);
  }
  if (leaves > 0) {
    warn(`--tls-ca ${file}: ${leaves} of its certificates are not an authority's (a robot's own, maybe): trusted as given, they vouch for nothing else`);
  }
  return [...new Set(found)];
}

// For every TLS connection made from here on; how many are the file's. A Node
// before 22.19 (or 24.5) cannot set them: it keeps its own, and takes no file
export async function trustAuthorities(caFile?: string, warn: (message: string) => void = () => {}): Promise<number> {
  if (typeof tls.setDefaultCACertificates !== 'function' || typeof tls.getCACertificates !== 'function') {
    if (caFile !== undefined) {
      throw new Error(`--tls-ca needs Node 22.19+ or 24.5+ (this is ${process.version})`);
    }
    return 0;
  }
  const own = caFile === undefined ? [] : await authoritiesOf(caFile, warn);
  const all = [...tls.getCACertificates('default'), ...tls.getCACertificates('system'), ...own];
  tls.setDefaultCACertificates([...new Set(all.map((pem) => pem.trim()))]);
  return own.length;
}
