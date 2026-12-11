import { useEffect, useState } from "react";

import {
    ActivityIndicator,
    Alert,
    ScrollView,
    StyleSheet,
    Text,
    TextInput,
    TouchableOpacity,
    View,
} from "react-native";

import { randomBytes } from "@noble/ciphers/utils.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import * as SecureStore from "expo-secure-store";

import type { DerivedKeypair } from "../src/crypto/keypair";

import { generateKeypairFromPhrase } from "../src/crypto/keypair";

import { deriveSymmetricKey, generateSalt } from "../src/crypto/symmetric";

import type { VaultFileInfo } from "../src/services/fileVault";

import {
    decryptVaultFile,
    encryptFileToVault,
    listVaultFiles,
    pickFileFromDevice,
} from "../src/services/fileVault";

// Claves utilizadas para almacenar los salts
const KEYPAIR_SALT_STORAGE_KEY = "vault_keypair_salt_hex_v1";
const SYMMETRIC_SALT_STORAGE_KEY = "vault_symmetric_salt_hex_v1";

/**
 * Convierte una cadena hexadecimal en Uint8Array.
 */
function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || !/^[0-9a-f]*$/i.test(hex)) {
    throw new Error("El salt hexadecimal no tiene un formato válido.");
  }

  const bytes = new Uint8Array(hex.length / 2);

  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
  }

  return bytes;
}

export default function HomeScreen() {
  // ==========================================
  // ESTADOS: GENERACIÓN DE PAR DE LLAVES
  // ==========================================

  const [keyPhrase, setKeyPhrase] = useState<string>("");

  const [keypair, setKeypair] = useState<DerivedKeypair | null>(null);

  const [keypairSaltHex, setKeypairSaltHex] = useState<string>("");

  const [generatingKeys, setGeneratingKeys] = useState<boolean>(false);

  // ==========================================
  // ESTADOS: CIFRADO SIMÉTRICO DE ARCHIVOS
  // ==========================================

  const [symSecret, setSymSecret] = useState<string>("");

  const [symSaltHex, setSymSaltHex] = useState<string>("");

  const [vaultFiles, setVaultFiles] = useState<VaultFileInfo[]>([]);

  const [busyFile, setBusyFile] = useState<boolean>(false);

  const [statusMessage, setStatusMessage] = useState<string>(
    "Listo para probar en Expo Go.",
  );

  // ==========================================
  // INICIALIZACIÓN DE LA BÓVEDA
  // ==========================================

  useEffect(() => {
    let isActive = true;

    async function initializeSaltsAndFiles(): Promise<void> {
      try {
        // Obtener o generar salt para el par de llaves
        let storedKpSalt = await SecureStore.getItemAsync(
          KEYPAIR_SALT_STORAGE_KEY,
        );

        if (!storedKpSalt) {
          storedKpSalt = bytesToHex(randomBytes(16));

          await SecureStore.setItemAsync(
            KEYPAIR_SALT_STORAGE_KEY,
            storedKpSalt,
          );
        }

        if (!isActive) return;

        setKeypairSaltHex(storedKpSalt);

        // Obtener o generar salt para cifrado simétrico
        let storedSymSalt = await SecureStore.getItemAsync(
          SYMMETRIC_SALT_STORAGE_KEY,
        );

        if (!storedSymSalt) {
          storedSymSalt = bytesToHex(generateSalt(16));

          await SecureStore.setItemAsync(
            SYMMETRIC_SALT_STORAGE_KEY,
            storedSymSalt,
          );
        }

        if (!isActive) return;

        setSymSaltHex(storedSymSalt);

        // Cargar archivos almacenados en la bóveda
        const files = listVaultFiles();

        if (!isActive) return;

        setVaultFiles(files);
      } catch (error: unknown) {
        const msg =
          error instanceof Error
            ? error.message
            : "Error inicializando bóveda.";

        if (isActive) {
          setStatusMessage(msg);
        }
      }
    }

    void initializeSaltsAndFiles();

    return () => {
      isActive = false;
    };
  }, []);

  // ==========================================
  // GENERAR PAR DE LLAVES
  // ==========================================

  async function handleGenerateKeypair(): Promise<void> {
    if (!keyPhrase.trim()) {
      Alert.alert(
        "Frase requerida",
        "Escribe una frase para generar las llaves.",
      );

      return;
    }

    if (!keypairSaltHex) {
      Alert.alert("Salt no disponible", "Aún se está inicializando el salt.");

      return;
    }

    setGeneratingKeys(true);

    try {
      const derived = await generateKeypairFromPhrase(
        keyPhrase,
        keypairSaltHex,
      );

      setKeypair(derived);

      setStatusMessage(
        `Par de llaves generado (huella: ${derived.fingerprintHex}).`,
      );
    } catch (error: unknown) {
      const msg =
        error instanceof Error ? error.message : "No se pudo generar el par.";

      Alert.alert("Error", msg);
    } finally {
      setGeneratingKeys(false);
    }
  }

  // ==========================================
  // SELECCIONAR Y CIFRAR ARCHIVO
  // ==========================================

  async function handleEncryptSelectedFile(): Promise<void> {
    if (!symSecret.trim()) {
      Alert.alert(
        "Clave requerida",
        "Escribe una contraseña o frase para cifrar el archivo.",
      );

      return;
    }

    if (!symSaltHex) {
      Alert.alert("Salt no disponible", "Aún se está inicializando el salt.");

      return;
    }

    setBusyFile(true);

    try {
      // Seleccionar archivo desde el dispositivo
      const asset = await pickFileFromDevice();

      if (!asset) {
        setStatusMessage("Selección de archivo cancelada.");

        return;
      }

      // Derivar clave simétrica
      const symKey = await deriveSymmetricKey(
        symSecret,
        hexToBytes(symSaltHex),
      );

      // Cifrar y guardar archivo en la bóveda
      const saved = await encryptFileToVault(asset, symKey);

      // Actualizar listado de archivos
      setVaultFiles(listVaultFiles());

      setStatusMessage(`Cifrado y guardado: ${saved.name}`);
    } catch (error: unknown) {
      const msg =
        error instanceof Error ? error.message : "Error al cifrar el archivo.";

      Alert.alert("Error de cifrado", msg);

      setStatusMessage(msg);
    } finally {
      setBusyFile(false);
    }
  }

  // ==========================================
  // DESCIFRAR ARCHIVO
  // ==========================================

  async function handleDecryptFile(file: VaultFileInfo): Promise<void> {
    if (!symSecret.trim()) {
      Alert.alert(
        "Clave requerida",
        "Escribe la misma contraseña o frase usada para cifrar.",
      );

      return;
    }

    if (!symSaltHex) {
      Alert.alert("Salt no disponible", "Aún se está inicializando el salt.");

      return;
    }

    setBusyFile(true);

    try {
      // Derivar nuevamente la clave simétrica
      const symKey = await deriveSymmetricKey(
        symSecret,
        hexToBytes(symSaltHex),
      );

      // Descifrar archivo
      const restored = await decryptVaultFile(file.uri, symKey);

      setStatusMessage(`Descifrado en carpeta decrypted/: ${restored.name}`);

      Alert.alert(
        "Archivo descifrado",
        `Se restauró "${restored.name}" dentro de decrypted/.`,
      );
    } catch (error: unknown) {
      const msg =
        error instanceof Error
          ? error.message
          : "Clave incorrecta o archivo alterado.";

      Alert.alert("No se pudo descifrar", msg);

      setStatusMessage(msg);
    } finally {
      setBusyFile(false);
    }
  }

  // ==========================================
  // INTERFAZ PRINCIPAL
  // ==========================================

  return (
    <ScrollView contentContainerStyle={styles.container}>
      <Text style={styles.title}>Bóveda Local de Archivos</Text>

      <Text style={styles.status}>{statusMessage}</Text>

      {/* =====================================
          SECCIÓN 1: GENERACIÓN DE LLAVES
      ====================================== */}

      <View style={styles.card}>
        <Text style={styles.sectionTitle}>
          1. Clave Pública y Privada desde Frase
        </Text>

        <TextInput
          style={styles.input}
          placeholder="Escribe una frase secreta..."
          secureTextEntry
          value={keyPhrase}
          onChangeText={setKeyPhrase}
          autoCapitalize="none"
          autoCorrect={false}
        />

        <TouchableOpacity
          style={[styles.button, generatingKeys && styles.disabledButton]}
          onPress={() => void handleGenerateKeypair()}
          disabled={generatingKeys}
        >
          {generatingKeys ? (
            <ActivityIndicator color="#fff" />
          ) : (
            <Text style={styles.buttonText}>Derivar Par de Llaves</Text>
          )}
        </TouchableOpacity>

        {/* RESULTADOS DEL PAR DE LLAVES */}

        {keypair && (
          <View style={styles.resultBox}>
            <Text style={styles.label}>Huella (Fingerprint):</Text>

            <Text style={styles.mono}>{keypair.fingerprintHex}</Text>

            <Text style={styles.label}>Clave Pública (Ed25519):</Text>

            <Text style={styles.mono} selectable>
              {keypair.publicKeyHex}
            </Text>

            <Text style={styles.label}>Clave Pública (X25519):</Text>

            <Text style={styles.mono} selectable>
              {keypair.x25519PublicKeyHex}
            </Text>

            <Text style={styles.label}>Clave Privada (32 bytes hex):</Text>

            <Text style={styles.mono} selectable>
              {keypair.privateKeyHex}
            </Text>
          </View>
        )}
      </View>

      {/* =====================================
          SECCIÓN 2: CIFRADO SIMÉTRICO
      ====================================== */}

      <View style={styles.card}>
        <Text style={styles.sectionTitle}>
          2. Cifrado Simétrico de Archivos
        </Text>

        <TextInput
          style={styles.input}
          placeholder="Contraseña o frase simétrica..."
          secureTextEntry
          value={symSecret}
          onChangeText={setSymSecret}
          autoCapitalize="none"
          autoCorrect={false}
        />

        {/* BOTÓN PARA CIFRAR */}

        <TouchableOpacity
          style={[styles.button, busyFile && styles.disabledButton]}
          onPress={() => void handleEncryptSelectedFile()}
          disabled={busyFile}
        >
          {busyFile ? (
            <ActivityIndicator color="#fff" />
          ) : (
            <Text style={styles.buttonText}>Seleccionar y Cifrar Archivo</Text>
          )}
        </TouchableOpacity>

        {/* LISTADO DE ARCHIVOS */}

        <Text style={styles.subTitle}>Archivos en bóveda (.enc)</Text>

        {vaultFiles.length === 0 ? (
          <Text style={styles.emptyText}>No hay archivos cifrados aún.</Text>
        ) : (
          vaultFiles.map((file) => (
            <View key={file.uri} style={styles.fileRow}>
              <View style={styles.fileMeta}>
                <Text style={styles.fileName} numberOfLines={1}>
                  {file.name}
                </Text>

                <Text style={styles.fileSize}>
                  {file.size != null ? `${file.size} bytes` : "Tamaño N/D"}
                </Text>
              </View>

              {/* BOTÓN PARA DESCIFRAR */}

              <TouchableOpacity
                style={[
                  styles.secondaryButton,
                  busyFile && styles.disabledButton,
                ]}
                onPress={() => void handleDecryptFile(file)}
                disabled={busyFile}
              >
                <Text style={styles.secondaryButtonText}>Descifrar</Text>
              </TouchableOpacity>
            </View>
          ))
        )}
      </View>
    </ScrollView>
  );
}

// ==========================================
// ESTILOS DE LA INTERFAZ
// ==========================================

const styles = StyleSheet.create({
  container: {
    padding: 16,
    paddingBottom: 40,
    backgroundColor: "#f4f6f9",
    gap: 16,
  },

  title: {
    fontSize: 22,
    fontWeight: "700",
    color: "#111827",
    marginTop: 24,
  },

  status: {
    fontSize: 13,
    color: "#374151",
    backgroundColor: "#e5e7eb",
    padding: 10,
    borderRadius: 8,
  },

  card: {
    backgroundColor: "#ffffff",
    borderRadius: 12,
    padding: 16,
    gap: 12,
    elevation: 2,
  },

  sectionTitle: {
    fontSize: 16,
    fontWeight: "700",
    color: "#111827",
  },

  subTitle: {
    fontSize: 14,
    fontWeight: "600",
    color: "#1f2937",
    marginTop: 4,
  },

  input: {
    borderWidth: 1,
    borderColor: "#d1d5db",
    borderRadius: 8,
    paddingHorizontal: 12,
    paddingVertical: 10,
    fontSize: 15,
    backgroundColor: "#fff",
  },

  button: {
    backgroundColor: "#1d4ed8",
    paddingVertical: 12,
    borderRadius: 8,
    alignItems: "center",
  },

  disabledButton: {
    opacity: 0.6,
  },

  buttonText: {
    color: "#ffffff",
    fontWeight: "600",
    fontSize: 15,
  },

  secondaryButton: {
    backgroundColor: "#eef2ff",
    paddingHorizontal: 12,
    paddingVertical: 8,
    borderRadius: 8,
    borderWidth: 1,
    borderColor: "#c7d2fe",
  },

  secondaryButtonText: {
    color: "#1d4ed8",
    fontWeight: "600",
    fontSize: 13,
  },

  resultBox: {
    backgroundColor: "#f9fafb",
    borderRadius: 8,
    padding: 12,
    gap: 6,
    borderWidth: 1,
    borderColor: "#e5e7eb",
  },

  label: {
    fontSize: 12,
    fontWeight: "600",
    color: "#4b5563",
  },

  mono: {
    fontFamily: "monospace",
    fontSize: 12,
    color: "#111827",
  },

  emptyText: {
    fontSize: 13,
    color: "#6b7280",
  },

  fileRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingVertical: 8,
    borderBottomWidth: 1,
    borderBottomColor: "#f3f4f6",
    gap: 8,
  },

  fileMeta: {
    flex: 1,
  },

  fileName: {
    fontSize: 14,
    fontWeight: "600",
    color: "#111827",
  },

  fileSize: {
    fontSize: 12,
    color: "#6b7280",
  },
});
