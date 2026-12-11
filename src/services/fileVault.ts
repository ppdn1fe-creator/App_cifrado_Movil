import * as DocumentPicker from "expo-document-picker";
import { Directory, File, Paths } from "expo-file-system";
import * as Sharing from "expo-sharing";
import { packEncryptedBytes, unpackAndDecryptBytes } from "../crypto/symmetric";

const MAGIC_BYTES = new Uint8Array([0x45, 0x4e, 0x43, 0x31]);
const VAULT_FOLDER_NAME = "vault";
const DECRYPTED_FOLDER_NAME = "decrypted";

export interface VaultFileInfo {
  name: string;
  uri: string;
  size: number | null;
}

function getAppSubdirectory(folderName: string): Directory {
  const dir = new Directory(Paths.document, folderName);
  if (!dir.exists) {
    dir.create();
  }
  return dir;
}

export async function pickFileFromDevice(): Promise<DocumentPicker.DocumentPickerAsset | null> {
  const result = await DocumentPicker.getDocumentAsync({
    copyToCacheDirectory: true,
    multiple: false,
  });

  if (result.canceled || result.assets.length === 0) {
    return null;
  }

  return result.assets[0];
}

function buildEncryptedContainer(
  originalName: string,
  packedCipher: Uint8Array,
): Uint8Array {
  const encoder = new TextEncoder();
  const nameBytes = encoder.encode(originalName);

  if (nameBytes.length > 0xffff) {
    throw new Error("El nombre del archivo es demasiado largo.");
  }

  const headerLength = MAGIC_BYTES.length + 2 + nameBytes.length;
  const output = new Uint8Array(headerLength + packedCipher.length);

  let offset = 0;
  output.set(MAGIC_BYTES, offset);
  offset += MAGIC_BYTES.length;

  output[offset] = (nameBytes.length >> 8) & 0xff;
  output[offset + 1] = nameBytes.length & 0xff;
  offset += 2;

  output.set(nameBytes, offset);
  offset += nameBytes.length;

  output.set(packedCipher, offset);
  return output;
}

function parseEncryptedContainer(container: Uint8Array): {
  originalName: string;
  packedCipher: Uint8Array;
} {
  const minHeader = MAGIC_BYTES.length + 2;
  if (container.length <= minHeader) {
    throw new Error("Archivo cifrado inválido o corrupto.");
  }

  for (let i = 0; i < MAGIC_BYTES.length; i++) {
    if (container[i] !== MAGIC_BYTES[i]) {
      throw new Error("El archivo no tiene un formato de bóveda válido.");
    }
  }

  let offset = MAGIC_BYTES.length;
  const nameLength = (container[offset] << 8) | container[offset + 1];
  offset += 2;

  if (container.length <= offset + nameLength) {
    throw new Error("Encabezado del archivo cifrado incompleto.");
  }

  const decoder = new TextDecoder();
  const nameBytes = container.slice(offset, offset + nameLength);
  const originalName = decoder.decode(nameBytes) || "archivo_descifrado";
  offset += nameLength;

  const packedCipher = container.slice(offset);
  return { originalName, packedCipher };
}

export async function encryptFileToVault(
  asset: DocumentPicker.DocumentPickerAsset,
  symmetricKey: Uint8Array,
): Promise<VaultFileInfo> {
  const sourceFile = new File(asset.uri);
  const plainBytes = await sourceFile.bytes();

  const packedCipher = packEncryptedBytes(plainBytes, symmetricKey);
  const containerBytes = buildEncryptedContainer(asset.name, packedCipher);

  const vaultDir = getAppSubdirectory(VAULT_FOLDER_NAME);
  const outputFile = new File(vaultDir, `${asset.name}.enc`);

  if (outputFile.exists) {
    outputFile.delete();
  }
  outputFile.create();
  await outputFile.write(containerBytes);

  return {
    name: outputFile.name,
    uri: outputFile.uri,
    size: outputFile.size,
  };
}

export async function decryptVaultFile(
  encryptedFileUri: string,
  symmetricKey: Uint8Array,
): Promise<VaultFileInfo> {
  const encFile = new File(encryptedFileUri);
  const containerBytes = await encFile.bytes();

  const { originalName, packedCipher } =
    parseEncryptedContainer(containerBytes);
  const plainBytes = unpackAndDecryptBytes(packedCipher, symmetricKey);

  const outDir = getAppSubdirectory(DECRYPTED_FOLDER_NAME);
  const outFile = new File(outDir, originalName);

  if (outFile.exists) {
    outFile.delete();
  }
  outFile.create();
  await outFile.write(plainBytes);
  return {
    name: outFile.name,
    uri: outFile.uri,
    size: outFile.size,
  };
}

export function listVaultFiles(): VaultFileInfo[] {
  const vaultDir = getAppSubdirectory(VAULT_FOLDER_NAME);
  const entries = vaultDir.list();

  return entries
    .filter((entry): entry is File => entry instanceof File)
    .map((file) => ({
      name: file.name,
      uri: file.uri,
      size: file.size,
    }));
}

export async function shareVaultFile(fileUri: string): Promise<void> {
  const targetFile = new File(fileUri);
  if (!targetFile.exists) {
    throw new Error("El archivo que intentas compartir no existe.");
  }

  const available = await Sharing.isAvailableAsync();
  if (!available) {
    throw new Error(
      "La función de compartir no está disponible en este dispositivo.",
    );
  }

  await Sharing.shareAsync(targetFile.uri);
}

/**
 * Elimina un archivo específico (cifrado en `vault/` o descifrado en `decrypted/`).
 */
export function deleteVaultFile(fileUri: string): boolean {
  const targetFile = new File(fileUri);
  if (!targetFile.exists) {
    return false;
  }

  targetFile.delete();
  return !targetFile.exists;
}

export function clearAppSubdirectory(folderName: "vault" | "decrypted"): void {
  const dir = getAppSubdirectory(folderName);
  const entries = dir.list();

  for (const entry of entries) {
    if (entry instanceof File && entry.exists) {
      entry.delete();
    }
  }
}
