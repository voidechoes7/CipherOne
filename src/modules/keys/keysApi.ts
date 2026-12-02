import { invoke } from "@tauri-apps/api/core";
import jsQR from "jsqr";

export type OtpType = "totp" | "hotp" | "steam";
export type OtpAlgorithm = "SHA1" | "SHA256" | "SHA512";
export type KdfProfile = "standard" | "paranoid";

export interface KeysVaultStatus {
  unlocked: boolean;
  vault_exists: boolean;
  vault_path: string;
  vault_name: string | null;
  device_bound: boolean;
  kdf_summary: string | null;
  entry_count: number;
  travel_count: number;
  clock_offset_secs: number;
  autolock_secs: number;
}

export interface LiveOtpEntryView {
  id: string;
  issuer: string;
  account: string;
  otp_type: OtpType;
  algorithm: OtpAlgorithm;
  digits: number;
  period: number;
  counter: number;
  group: string;
  note: string;
  travel: boolean;
  favorite: boolean;
  color: string | null;
  code: string;
  next_code: string | null;
  remaining_secs: number;
}

export interface UpsertOtpEntryInput {
  id?: string | null;
  issuer: string;
  account: string;
  secret?: string | null;
  otp_type: OtpType;
  algorithm: OtpAlgorithm;
  digits: number;
  period: number;
  counter: number;
  group: string;
  note: string;
  travel: boolean;
  favorite: boolean;
  color?: string | null;
}

export interface ImportSummary {
  imported: number;
  skipped: number;
  source_format: string;
}

export interface ExportSummary {
  path: string;
  file_name: string;
  entry_count: number;
  travel_only: boolean;
  format: string;
  encrypted_content: string;
}

export interface BackupVerificationReport {
  valid: boolean;
  format: string;
  kdf_summary: string;
  cipher_summary: string;
  device_bound: boolean;
  entry_count: number;
  travel_count: number;
  sample_issuers: string[];
  sha256_hex: string;
  verified_at: string;
}

interface AndroidKeystoreBridgeWindow {
  CipherKeysKeystore?: {
    isHardwareKeystoreAvailable: () => boolean;
    hasDevicePepper: () => boolean;
    getOrCreateDevicePepper: () => string;
    saveEncryptedBackup?: (fileName: string, content: string) => boolean;
  };
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export function isAndroidKeystoreAvailable(): boolean {
  if (typeof window === "undefined") return false;
  const bridge = (window as unknown as AndroidKeystoreBridgeWindow).CipherKeysKeystore;
  try {
    return Boolean(bridge && bridge.isHardwareKeystoreAvailable());
  } catch {
    return false;
  }
}

export function getAndroidHardwarePepper(): string | null {
  if (typeof window === "undefined") return null;
  const bridge = (window as unknown as AndroidKeystoreBridgeWindow).CipherKeysKeystore;
  if (!bridge) return null;
  try {
    const val = bridge.getOrCreateDevicePepper();
    return val && val.trim().length > 0 ? val.trim() : null;
  } catch {
    return null;
  }
}

export function saveBackupToAndroidSaf(fileName: string, encryptedContent: string): boolean {
  if (typeof window === "undefined") return false;
  const bridge = (window as unknown as AndroidKeystoreBridgeWindow).CipherKeysKeystore;
  if (!bridge?.saveEncryptedBackup) return false;
  try {
    return bridge.saveEncryptedBackup(fileName, encryptedContent);
  } catch {
    return false;
  }
}

/**
 * Reads any browser/WebView File (including Android SAF content:// files) into a standard Base64 string.
 */
export async function fileToBase64(file: File): Promise<string> {
  const buf = await file.arrayBuffer();
  const bytes = new Uint8Array(buf);
  const chunkSize = 0x8000;
  let binary = "";
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

export async function keysDefaultVaultPath(): Promise<string> {
  return invoke<string>("keys_default_vault_path");
}

export async function keysDefaultExportDir(): Promise<string> {
  return invoke<string>("keys_default_export_dir");
}

export async function keysVaultStatus(path?: string): Promise<KeysVaultStatus> {
  return invoke<KeysVaultStatus>("keys_vault_status", { path: path ?? null });
}

export async function keysCreateVault(params: {
  path?: string | null;
  name: string;
  passphrase: string;
  profile: KdfProfile;
  devicePepperB64?: string | null;
}): Promise<KeysVaultStatus> {
  return invoke<KeysVaultStatus>("keys_create_vault", {
    path: params.path ?? null,
    name: params.name,
    passphrase: params.passphrase,
    profile: params.profile,
    devicePepperB64: params.devicePepperB64 ?? null,
  });
}

export async function keysUnlockVault(params: {
  path?: string | null;
  passphrase: string;
  devicePepperB64?: string | null;
}): Promise<KeysVaultStatus> {
  return invoke<KeysVaultStatus>("keys_unlock_vault", {
    path: params.path ?? null,
    passphrase: params.passphrase,
    devicePepperB64: params.devicePepperB64 ?? null,
  });
}

export async function keysLockVault(): Promise<boolean> {
  return invoke<boolean>("keys_lock_vault");
}

export async function keysSetAutolockSecs(secs: number): Promise<number> {
  return invoke<number>("keys_set_autolock_secs", { secs });
}

export async function keysSetClockOffset(offsetSecs: number): Promise<number> {
  return invoke<number>("keys_set_clock_offset", { offsetSecs });
}

export async function keysChangePassphrase(params: {
  currentPassphrase: string;
  newPassphrase: string;
  profile: KdfProfile;
  currentPepperB64?: string | null;
  newPepperB64?: string | null;
}): Promise<void> {
  await invoke("keys_change_passphrase", {
    currentPassphrase: params.currentPassphrase,
    newPassphrase: params.newPassphrase,
    profile: params.profile,
    currentPepperB64: params.currentPepperB64 ?? null,
    newPepperB64: params.newPepperB64 ?? null,
  });
}

export async function keysListCodes(
  travelOnly: boolean,
  search: string
): Promise<LiveOtpEntryView[]> {
  return invoke<LiveOtpEntryView[]>("keys_list_codes", {
    travelOnly,
    search: search.trim().length > 0 ? search : null,
  });
}

export async function keysUpsertEntry(input: UpsertOtpEntryInput): Promise<string> {
  return invoke<string>("keys_upsert_entry", { input });
}

export async function keysDeleteEntry(id: string): Promise<void> {
  await invoke("keys_delete_entry", { id });
}

export async function keysToggleTravel(id: string): Promise<boolean> {
  return invoke<boolean>("keys_toggle_travel", { id });
}

export async function keysToggleFavorite(id: string): Promise<boolean> {
  return invoke<boolean>("keys_toggle_favorite", { id });
}

export async function keysIncrementHotp(id: string): Promise<string> {
  return invoke<string>("keys_increment_hotp", { id });
}

export async function keysRevealOtpauthUri(id: string): Promise<string> {
  return invoke<string>("keys_reveal_otpauth_uri", { id });
}

export async function keysImportUriText(
  text: string,
  markTravel: boolean
): Promise<ImportSummary> {
  return invoke<ImportSummary>("keys_import_uri_text", { text, markTravel });
}

export async function keysImportBytes(params: {
  bytesB64: string;
  passphrase?: string | null;
  devicePepperB64?: string | null;
  markTravel: boolean;
}): Promise<ImportSummary> {
  return invoke<ImportSummary>("keys_import_bytes", {
    bytesB64: params.bytesB64,
    passphrase: params.passphrase ?? null,
    devicePepperB64: params.devicePepperB64 ?? null,
    markTravel: params.markTravel,
  });
}

export async function keysImportFile(params: {
  path: string;
  passphrase?: string | null;
  devicePepperB64?: string | null;
  markTravel: boolean;
}): Promise<ImportSummary> {
  return invoke<ImportSummary>("keys_import_file", {
    path: params.path,
    passphrase: params.passphrase ?? null,
    devicePepperB64: params.devicePepperB64 ?? null,
    markTravel: params.markTravel,
  });
}

export async function keysExportCkeys(params: {
  destPath?: string | null;
  exportPassphrase: string;
  profile: KdfProfile;
  travelOnly: boolean;
}): Promise<ExportSummary> {
  return invoke<ExportSummary>("keys_export_ckeys", {
    destPath: params.destPath ?? null,
    exportPassphrase: params.exportPassphrase,
    profile: params.profile,
    travelOnly: params.travelOnly,
  });
}

export async function keysExportAegisEncrypted(params: {
  destPath?: string | null;
  exportPassphrase: string;
  travelOnly: boolean;
}): Promise<ExportSummary> {
  return invoke<ExportSummary>("keys_export_aegis_encrypted", {
    destPath: params.destPath ?? null,
    exportPassphrase: params.exportPassphrase,
    travelOnly: params.travelOnly,
  });
}

export async function keysVerifyBackupBytes(params: {
  bytesB64: string;
  passphrase: string;
  devicePepperB64?: string | null;
}): Promise<BackupVerificationReport> {
  return invoke<BackupVerificationReport>("keys_verify_backup_bytes", {
    bytesB64: params.bytesB64,
    passphrase: params.passphrase,
    devicePepperB64: params.devicePepperB64 ?? null,
  });
}

export async function keysVerifyBackupFile(params: {
  path: string;
  passphrase: string;
  devicePepperB64?: string | null;
}): Promise<BackupVerificationReport> {
  return invoke<BackupVerificationReport>("keys_verify_backup_file", {
    path: params.path,
    passphrase: params.passphrase,
    devicePepperB64: params.devicePepperB64 ?? null,
  });
}

export async function pickBackupOrVaultFile(allowIosNative = true): Promise<string | null> {
  if (!isTauriRuntime()) return null;
  const isIOS = /iPhone|iPad|iPod/i.test(navigator.userAgent);
  if (isIOS && allowIosNative) {
    try {
      const files = await invoke<string[]>("cipherone_pick_ios_files", { multiple: false });
      if (files && files.length > 0) return files[0];
      return null;
    } catch {
      // Fallback to tauri-plugin-dialog below (e.g. inside standalone CipherKeys)
    }
  }
  const { open } = await import("@tauri-apps/plugin-dialog");
  const selected = await open({
    multiple: false,
    directory: false,
    filters: [
      {
        name: "CipherKeys / Aegis / 2FAS Backups",
        extensions: ["ckeys", "json", "2fas", "txt"],
      },
    ],
  });
  return typeof selected === "string" ? selected : null;
}

export async function pickSaveBackupPath(defaultFileName: string): Promise<string | null> {
  if (!isTauriRuntime()) return null;
  const isMobile = /Android|iPhone|iPad|iPod/i.test(navigator.userAgent);
  if (isMobile) {
    // On mobile, let Rust save cleanly into Documents/CipherKeys or Downloads/CipherKeys
    return null;
  }
  try {
    const { save } = await import("@tauri-apps/plugin-dialog");
    const chosen = await save({
      defaultPath: defaultFileName,
      filters: [
        {
          name: "Encrypted Backup",
          extensions: defaultFileName.endsWith(".json") ? ["json"] : ["ckeys"],
        },
      ],
    });
    return chosen ?? null;
  } catch {
    return null;
  }
}

export async function copySecretClipboard(text: string): Promise<void> {
  if (isTauriRuntime()) {
    try {
      const { writeText } = await import("@tauri-apps/plugin-clipboard-manager");
      await writeText(text);
      return;
    } catch {
      // fallback
    }
  }
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(text);
  }
}

export async function clearSecretClipboard(): Promise<void> {
  if (isTauriRuntime()) {
    try {
      const { clear, writeText } = await import("@tauri-apps/plugin-clipboard-manager");
      await clear().catch(() => writeText(""));
      return;
    } catch {
      // fallback
    }
  }
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText("").catch(() => undefined);
  }
}

/**
 * Decodes a QR code from a user-selected local image (PNG/JPG/WebP) 100% offline via Canvas + jsQR.
 */
export async function decodeQrFromImageFile(file: File): Promise<string> {
  const url = URL.createObjectURL(file);
  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error("No se pudo cargar la imagen del código QR."));
      el.src = url;
    });

    const maxDim = 1600;
    const scale = Math.min(1, maxDim / Math.max(img.width, img.height, 1));
    const width = Math.max(1, Math.round(img.width * scale));
    const height = Math.max(1, Math.round(img.height * scale));

    const canvas = document.createElement("canvas");
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    if (!ctx) throw new Error("No se pudo inicializar el decodificador de imagen.");
    ctx.drawImage(img, 0, 0, width, height);
    const imageData = ctx.getImageData(0, 0, width, height);
    const decoded = jsQR(imageData.data, width, height, { inversionAttempts: "attemptBoth" });
    if (!decoded || !decoded.data) {
      throw new Error(
        "No se detectó ningún código QR válido en la imagen. Asegúrate de que el QR sea nítido."
      );
    }
    return decoded.data.trim();
  } finally {
    URL.revokeObjectURL(url);
  }
}

export function formatOtpCodeDisplay(code: string, otpType: OtpType): string {
  if (otpType === "steam") return code;
  if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
  if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
  return code;
}
