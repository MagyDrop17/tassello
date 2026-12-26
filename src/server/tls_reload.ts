// The certificate of a server that stays running: the files of --tls-cert and
// --tls-key are read again when they change, Tassello's own certificate is
// renewed when its time comes, and one about to expire is warned of

import { createPrivateKey, X509Certificate } from 'node:crypto';
import { readFile, stat } from 'node:fs/promises';

import { ownCertificate, type OwnCertificate } from './tls_self_signed.ts';
import { errorMessage, type Logger } from './util.ts';

export type Pair = { cert: string; key: string };

type Source = { kind: 'files'; cert: string; key: string } | { kind: 'own'; dir: string };

const DAY = 86_400_000;
const FILES_EVERY_MS = 60_000;
const EXPIRY_DAYS = 14;

// As a phone pins it: the SHA-256 of the DER, base64url
export function fingerprintOfPem(cert: string): string {
  return Buffer.from(new X509Certificate(cert).fingerprint256.replaceAll(':', ''), 'hex').toString('base64url');
}

// Throws unless both parse and the key is the certificate's
export function checkPair({ cert, key }: Pair): void {
  if (!new X509Certificate(cert).checkPrivateKey(createPrivateKey(key))) {
    throw new Error('the key is not the certificate\'s');
  }
}

// What a new certificate of Tassello's own means for those who pinned the old one
export function renewalWarning({ made, fingerprint }: Pick<OwnCertificate, 'made' | 'fingerprint'>): string {
  const reason = made === 'new-key' ? 'The kept key could not be used, so a new one was made. ' : '';
  return `${reason}A new certificate: hubs and phones that pinned the old one must pair with this robot again (hubs: tassello robots remove <id>, then tassello robots add … --fingerprint ${fingerprint})`;
}

export class CertificateWatch {
  current: Pair;
  private readonly source: Source;
  private readonly apply: (pair: Pair) => void;
  private readonly logger: Logger;
  private readonly now: () => Date;
  // The files' stats as last read, and as last warned of
  private read: string | undefined;
  private refused: string | undefined;
  private expiryWarned = -Infinity;
  private checking: Promise<unknown> = Promise.resolve();
  private timers: NodeJS.Timeout[] = [];

  constructor({
    source,
    initial,
    apply,
    logger,
    now = () => new Date(),
  }: {
    source: Source;
    initial: Pair;
    apply: (pair: Pair) => void;
    logger: Logger;
    now?: () => Date;
  }) {
    this.source = source;
    this.current = initial;
    this.apply = apply;
    this.logger = logger;
    this.now = now;
  }

  start(): void {
    this.warnExpiry();
    const every = this.source.kind === 'files' ? FILES_EVERY_MS : DAY;
    this.timers = [
      setInterval(() => void this.check(), every),
      setInterval(() => this.warnExpiry(), DAY),
    ];
    this.timers.forEach((timer) => timer.unref());
  }

  stop(): void {
    this.timers.forEach((timer) => clearInterval(timer));
    this.timers = [];
  }

  // True when a new pair was applied. One check at a time: a SIGHUP may come
  // during the timer's. Never rejects: its callers do not wait for it.
  check(): Promise<boolean> {
    const result = this.checking.then(async () => {
      const source = this.source;
      let applied = false;
      try {
        applied = source.kind === 'files' ? await this.checkFiles(source) : await this.checkOwn(source.dir);
        this.warnExpiry();
      } catch (e) {
        this.logger.warn(`The certificate check failed (${errorMessage(e)})`);
      }
      return applied;
    });
    this.checking = result;
    return result;
  }

  private async checkFiles({ cert, key }: { cert: string; key: string }): Promise<boolean> {
    let state: string | undefined;
    try {
      const stats = await Promise.all([stat(cert), stat(key)]);
      state = stats.map(({ mtimeMs, size, ino }) => `${mtimeMs} ${size} ${ino}`).join(', ');
      if (state === this.read) {
        return false;
      }
      const pair = { cert: await readFile(cert, 'utf8'), key: await readFile(key, 'utf8') };
      // Read: not again until they change. One that could not be read is tried
      // again, as new permissions leave the stats as they are.
      this.read = state;
      if (pair.cert === this.current.cert && pair.key === this.current.key) {
        // Good again: the next failure is warned of
        this.refused = undefined;
        return false;
      }
      checkPair(pair);
      this.apply(pair);
      this.current = pair;
      this.expiryWarned = -Infinity;
      this.refused = undefined;
      this.logger.info(`New certificate from ${cert}, SHA-256 ${new X509Certificate(pair.cert).fingerprint256}`);
      return true;
    } catch (e) {
      // Once for each state of the files
      const refused = state ?? errorMessage(e);
      if (refused !== this.refused) {
        this.refused = refused;
        this.logger.warn(`${cert} and ${key} changed but cannot be used (${errorMessage(e)}): still serving the previous certificate`);
      }
      return false;
    }
  }

  private async checkOwn(dir: string): Promise<boolean> {
    try {
      const own = await ownCertificate(dir, { now: this.now() });
      // Not by `made`: another process may have renewed it, or an apply failed
      if (own.cert === this.current.cert) {
        return false;
      }
      const pair = { cert: own.cert, key: own.key };
      this.apply(pair);
      this.current = pair;
      this.expiryWarned = -Infinity;
      this.logger.warn(renewalWarning(own));
      return true;
    } catch (e) {
      this.logger.warn(`The certificate in ${dir} cannot be renewed (${errorMessage(e)}): still serving the previous certificate`);
      return false;
    }
  }

  // Below EXPIRY_DAYS and a quarter of its life left (a day's certificate is
  // renewed all the time), at most once a day
  private warnExpiry(): void {
    const now = this.now().getTime();
    const { validFrom, validTo } = new X509Certificate(this.current.cert);
    const left = Date.parse(validTo) - now;
    const soon = left < EXPIRY_DAYS * DAY && left < (Date.parse(validTo) - Date.parse(validFrom)) / 4;
    // A minute's grace: a day's timer may fire a moment early
    if (soon && now - this.expiryWarned >= DAY - 60_000) {
      this.expiryWarned = now;
      const when = left > 0 ? `expires on ${validTo} (${Math.floor(left / DAY)} days)` : `expired on ${validTo}`;
      this.logger.warn(`The certificate ${when}: renew it`);
    }
  }
}
