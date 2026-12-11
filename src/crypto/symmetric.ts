import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { pbkdf2Async } from "@noble/hashes/pbkdf2.js";
import { sha256 } from "@noble/hashes/sha2.js";
import {
    bytesToHex,
    concatBytes,
    hexToBytes,
    randomBytes,
} from "@noble/hashes/utils.js";

const NONCE_LENGTH = 24;
const KEY_LENGTH = 32;

export interface EncryptedPayload {
  nonceHex: string;
  cipherHex: string;
}

export async function deriveSymmetricKey(
  passphrase: string,
  salt: Uint8Array,
): Promise<Uint8Array> {
  return pbkdf2Async(sha256, passphrase, salt, {
    c: 200_000,
    dkLen: KEY_LENGTH,
  });
}

export function generateSalt(length = 16): Uint8Array {
  return randomBytes(length);
}

export function encryotBYtes(
  plaintext: Uint8Array,
  key: Uint8Array,
): EncryptedPayload {
  if (key.length !== KEY_LENGTH) {
    throw new Error("La clave simétrica debe tener exactamente 32 bytes.");
  }
  const nonce = randomBytes(NONCE_LENGTH);
  const cipher = xchacha20poly1305(key, nonce);
  const ciphertext = cipher.encrypt(plaintext);
  return {
    nonceHex: bytesToHex(nonce),
    cipherHex: bytesToHex(ciphertext),
  };
}

export function decryptBytes(
  payload: EncryptedPayload,
  key: Uint8Array,
): Uint8Array {
  if (key.length !== KEY_LENGTH) {
    throw new Error("La clave simétrica debe tener exactamente 32 bytes.");
  }
  const nonce = hexToBytes(payload.nonceHex);
  const cipher = xchacha20poly1305(key, nonce);
  const ciphertext = hexToBytes(payload.cipherHex);
  return cipher.decrypt(ciphertext);
}

export function packEncryptedBytes(
  plaintext: Uint8Array,
  key: Uint8Array,
): Uint8Array {
  const nonce = randomBytes(NONCE_LENGTH);
  const cipher = xchacha20poly1305(key, nonce);
  const ciphertext = cipher.encrypt(plaintext);
  return concatBytes(nonce, ciphertext);
}

export function unpackAndDecryptBytes(
  packed: Uint8Array,
  key: Uint8Array,
): Uint8Array {
  if (packed.length <= NONCE_LENGTH) {
    throw new Error("Datos cofrados inválidos o incompletos.");
  }
  const nonce = packed.slice(0, NONCE_LENGTH);
  const ciphertext = packed.slice(NONCE_LENGTH);
  const cipher = xchacha20poly1305(key, nonce);
  return cipher.decrypt(ciphertext);
}
