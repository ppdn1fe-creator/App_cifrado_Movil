import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { pbkdf2Async } from "@noble/hashes/pbkdf2.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";

export interface DerivedKeypair {
  privateKeyHex: string;
  publicKeyHex: string;
  x25519PublicKeyHex: string;
  fingerprintHex: string;
}

function normalizePassphrase(phrase: string): string {
  return phrase.trim().normalize("NFKC");
}

export async function generateKeypairFromPhrase(
  phrase: string,
  saltHex: string,
): Promise<DerivedKeypair> {
  const cleanPhrase = normalizePassphrase(phrase);
  if (!cleanPhrase) {
    throw new Error("La frase no puede estar vacía.");
  }
  const salt = hexToBytes(saltHex);
  const seed = await pbkdf2Async(sha256, cleanPhrase, salt, {
    c: 200_000,
    dkLen: 32,
  });
  const publicKey = ed25519.getPublicKey(seed);
  const x25519Public = x25519.getPublicKey(seed);
  const fingerprintHex = bytesToHex(sha256(publicKey)).slice(0, 16);
  return {
    privateKeyHex: bytesToHex(seed),
    publicKeyHex: bytesToHex(publicKey),
    x25519PublicKeyHex: bytesToHex(x25519Public),
    fingerprintHex,
  };
}

export function signData(data: Uint8Array, privateKeyHex: string): string {
  const signature = ed25519.sign(data, hexToBytes(privateKeyHex));
  return bytesToHex(signature);
}

export function verifySignature(
  data: Uint8Array,
  signatureHex: string,
  publicKeyHex: string,
): boolean {
  return ed25519.verify(
    hexToBytes(signatureHex),
    data,
    hexToBytes(publicKeyHex),
  );
}
