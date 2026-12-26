// Tests only: a company authority and the server certificates it signs, with
// openssl

import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';

export const hasOpenssl = (() => {
  try {
    execFileSync('openssl', ['version'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
})();

export function makeAuthority(dir: string): {
  caCert: string;
  caFile: string;
  leaf(hostnames: string[]): { cert: string; key: string };
} {
  const file = (name: string) => path.join(dir, name);
  const openssl = (...args: string[]) => execFileSync('openssl', args, { stdio: 'ignore' });
  const newKey = (name: string, subject: string) =>
    openssl('req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-subj', subject, '-keyout', file(`${name}.key`), '-out', file(`${name}.csr`));
  // Signed with the extensions given, and no others
  const sign = (name: string, extensions: string[], signer: string[]) => {
    writeFileSync(file(`${name}.ext`), `${extensions.join('\n')}\n`);
    openssl('x509', '-req', '-in', file(`${name}.csr`), '-days', '1', '-extfile', file(`${name}.ext`), '-out', file(`${name}.pem`), ...signer);
  };

  newKey('ca', '/CN=Company authority');
  sign('ca', ['basicConstraints=critical,CA:TRUE', 'keyUsage=critical,keyCertSign'], ['-signkey', file('ca.key')]);
  let leaves = 0;
  return {
    caCert: readFileSync(file('ca.pem'), 'utf8'),
    caFile: file('ca.pem'),
    leaf(hostnames) {
      const name = `leaf${++leaves}`;
      newKey(name, `/CN=${hostnames[0]}`);
      sign(
        name,
        [`subjectAltName=${hostnames.map((host) => (host.startsWith('IP:') ? host : `DNS:${host}`)).join(',')}`, 'extendedKeyUsage=serverAuth'],
        ['-CA', file('ca.pem'), '-CAkey', file('ca.key'), '-set_serial', String(leaves)],
      );
      return { cert: readFileSync(file(`${name}.pem`), 'utf8'), key: readFileSync(file(`${name}.key`), 'utf8') };
    },
  };
}
