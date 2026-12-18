import crypto from 'crypto';

// GF(256) arithmetic using AES irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11b)
// with primitive generator g = 0x03 (multiplicative order 255)
const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);

(() => {
  let x = 1;
  for (let i = 0; i < 255; i += 1) {
    EXP[i] = x;
    EXP[i + 255] = x;
    LOG[x] = i;
    const x2 = (x << 1) ^ (x & 0x80 ? 0x11b : 0);
    x = x ^ x2; // multiply by 0x03 = (x + 1) in GF(256)
  }
  LOG[0] = 0;
})();

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return EXP[LOG[a] + LOG[b]];
}

function gfDiv(a: number, b: number): number {
  if (b === 0) throw new Error('Division by zero in GF(256)');
  if (a === 0) return 0;
  return EXP[(LOG[a] - LOG[b] + 255) % 255];
}

function evalPoly(coeffs: Uint8Array, x: number): number {
  let acc = 0;
  for (let i = coeffs.length - 1; i >= 0; i -= 1) {
    acc = gfMul(acc, x) ^ coeffs[i];
  }
  return acc;
}

export interface ShamirShare {
  index: number; // 1..n
  shareHex: string;
  digestHex: string;
}

export function computeShareDigest(index: number, shareHex: string): string {
  return crypto.createHash('sha256').update(`${index}:${shareHex.toLowerCase()}`, 'utf8').digest('hex');
}

/**
 * Splits a 32-byte (or arbitrary byte-length) secret hex string into `totalShares`
 * shares with threshold `threshold` over GF(256).
 */
export function splitSecretShamir(
  secretHex: string,
  threshold: number,
  totalShares: number,
): ShamirShare[] {
  const clean = secretHex.trim().toLowerCase();
  if (!/^[0-9a-f]+$/.test(clean) || clean.length % 2 !== 0 || clean.length < 16) {
    throw new Error('Secret must be a valid even-length hex string (at least 8 bytes).');
  }
  if (!Number.isInteger(threshold) || !Number.isInteger(totalShares) || threshold < 2 || threshold > totalShares || totalShares > 10) {
    throw new Error('Threshold t and total shares n must satisfy 2 <= t <= n <= 10.');
  }

  const secret = Buffer.from(clean, 'hex');
  const shareBuffers = Array.from({ length: totalShares }, () => Buffer.alloc(secret.length));

  for (let byteIdx = 0; byteIdx < secret.length; byteIdx += 1) {
    const coeffs = new Uint8Array(threshold);
    coeffs[0] = secret[byteIdx];
    const rand = crypto.randomBytes(threshold - 1);
    for (let k = 1; k < threshold; k += 1) {
      coeffs[k] = rand[k - 1];
    }
    for (let shareIdx = 0; shareIdx < totalShares; shareIdx += 1) {
      const x = shareIdx + 1; // non-zero x coordinates 1..n
      shareBuffers[shareIdx][byteIdx] = evalPoly(coeffs, x);
    }
  }

  return shareBuffers.map((buf, i) => {
    const index = i + 1;
    const shareHex = buf.toString('hex');
    return {
      index,
      shareHex,
      digestHex: computeShareDigest(index, shareHex),
    };
  });
}

/**
 * Reconstructs the secret from at least `t` shares via Lagrange interpolation at x = 0 in GF(256).
 */
export function reconstructSecretShamir(shares: Array<{ index: number; shareHex: string }>): string {
  if (shares.length < 2) {
    throw new Error('At least 2 shares are required for reconstruction.');
  }
  const seen = new Set<number>();
  const parsed = shares.map((s) => {
    if (!Number.isInteger(s.index) || s.index < 1 || s.index > 255) {
      throw new Error(`Invalid share index: ${s.index}`);
    }
    if (seen.has(s.index)) {
      throw new Error(`Duplicate share index: ${s.index}`);
    }
    seen.add(s.index);
    const clean = s.shareHex.trim().toLowerCase();
    if (!/^[0-9a-f]+$/.test(clean) || clean.length % 2 !== 0) {
      throw new Error(`Invalid hex share for index ${s.index}`);
    }
    return { index: s.index, buf: Buffer.from(clean, 'hex') };
  });

  const secretLen = parsed[0].buf.length;
  if (parsed.some((p) => p.buf.length !== secretLen)) {
    throw new Error('All shares must have identical byte length.');
  }

  const out = Buffer.alloc(secretLen);
  for (let byteIdx = 0; byteIdx < secretLen; byteIdx += 1) {
    let val = 0;
    for (let i = 0; i < parsed.length; i += 1) {
      const xi = parsed[i].index;
      const yi = parsed[i].buf[byteIdx];
      let num = 1;
      let den = 1;
      for (let j = 0; j < parsed.length; j += 1) {
        if (i === j) continue;
        const xj = parsed[j].index;
        num = gfMul(num, xj); // (0 ^ xj) in GF(256)
        den = gfMul(den, xi ^ xj);
      }
      const basis = gfDiv(num, den);
      val ^= gfMul(yi, basis);
    }
    out[byteIdx] = val;
  }

  return out.toString('hex');
}
