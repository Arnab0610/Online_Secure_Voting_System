import crypto from 'node:crypto';
import type { BallotPayload } from './types';

const CIPHER_METHOD = 'aes-256-cbc';
const IV_LENGTH = 16;

export const DEFAULT_BALLOT_MASTER_KEY =
  process.env.BALLOT_MASTER_KEY || 'ECI_SECRET_BALLOT_MASTER_KEY_2026';

export const DEFAULT_VAULT_UNLOCK_KEY =
  process.env.VAULT_UNLOCK_KEY || 'ELECTION@2026#SECURE';

function deriveKey(masterKey: string): Buffer {
  return crypto.createHash('sha256').update(masterKey).digest();
}

export function computeBlockHash(encryptedPayload: string, constituency: string): string {
  return crypto
    .createHash('sha256')
    .update(encryptedPayload + constituency)
    .digest('hex');
}

export function encryptBallotPayload(
  payload: BallotPayload,
  masterKey: string = DEFAULT_BALLOT_MASTER_KEY
): { encryptedPayload: string; blockHash: string } {
  const key = deriveKey(masterKey);
  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv(CIPHER_METHOD, key, iv);
  const json = JSON.stringify(payload);
  const encrypted = Buffer.concat([cipher.update(json, 'utf8'), cipher.final()]);
  const combined = Buffer.concat([iv, encrypted]).toString('base64');
  const blockHash = computeBlockHash(combined, payload.constituency);
  return { encryptedPayload: combined, blockHash };
}

export function decryptBallotPayload(
  encryptedPayload: string,
  constituency: string,
  expectedBlockHash: string,
  masterKey: string = DEFAULT_BALLOT_MASTER_KEY
): { valid: true; data: BallotPayload } | { valid: false; reason: 'tampered' | 'decrypt_failed' } {
  const recomputedHash = computeBlockHash(encryptedPayload, constituency);
  if (recomputedHash !== expectedBlockHash) {
    return { valid: false, reason: 'tampered' };
  }

  try {
    const raw = Buffer.from(encryptedPayload, 'base64');
    if (raw.length <= IV_LENGTH) {
      return { valid: false, reason: 'decrypt_failed' };
    }
    const iv = raw.subarray(0, IV_LENGTH);
    const ciphertext = raw.subarray(IV_LENGTH);
    const key = deriveKey(masterKey);
    const decipher = crypto.createDecipheriv(CIPHER_METHOD, key, iv);
    const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
    const parsed = JSON.parse(decrypted) as BallotPayload;
    return { valid: true, data: parsed };
  } catch {
    return { valid: false, reason: 'decrypt_failed' };
  }
}

export function slugify(text: string): string {
  return text
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
}
