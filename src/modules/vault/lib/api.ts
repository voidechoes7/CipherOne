import { invoke } from "@tauri-apps/api/core";
import { open, save } from "@tauri-apps/plugin-dialog";

export type CipherSuite = "xchacha20-poly1305" | "aes256-gcm";
export type KdfProfile = "desktop" | "mobile";
export type EntryKind = "file" | "directory" | "unreadable";

export interface VaultSummary {
  vault_id: string;
  suite: CipherSuite;
  chunk_size: number;
  format: number;
}

export interface VaultInfo {
  id: string;
  name: string;
  path: string;
  unlocked: boolean;
  summary: VaultSummary | null;
}

export interface CreateVaultResult {
  vault: VaultInfo;
  recovery_key: string;
}

export interface VaultEntry {
  name: string;
  path: string;
  kind: EntryKind;
  size: number;
  modified_ms: number;
}

export interface IntegrityIssue {
  path: string;
  reason: string;
}

export interface IntegrityReport {
  files_checked: number;
  dirs_checked: number;
  issues: IntegrityIssue[];
}

export interface PreviewPayload {
  mime: string;
  base64: string;
  size: number;
}

export interface AppSettings {
  theme: string;
  auto_lock_minutes: number;
  hide_recent_vaults: boolean;
  hide_vault_paths: boolean;
  secure_wipe_originals: boolean;
  confirm_before_move: boolean;
  clipboard_clear_seconds: number;
}

export interface MoveImportResult {
  bytes_imported: number;
  files_moved: number;
  originals_deleted: number;
  staged_only_count: number;
}

export interface MountInfo {
  vault_id: string;
  url: string;
  mount_point: string;
  drive_letter: string | null;
}

export interface CustomArgon2Params {
  m_cost: number;
  t_cost: number;
  p_cost: number;
}

export interface CryptomatorVaultInfo {
  path: string;
  format: number;
  cipher_combo: string;
}

export interface VaultStorageInfo {
  platform: string;
  storage_root: string;
  vaults_root: string;
  exports_root: string;
  archives_root: string;
  ios_files_visible: boolean;
}

export type BackupMode = "vault_mirror" | "encrypted_snapshot";

export interface BackupProfileInput {
  id?: string | null;
  name: string;
  mode: BackupMode;
  source_folder: string;
  target_vault_id?: string | null;
  target_vault_dir: string;
  snapshot_output_dir?: string | null;
  auto_run_on_unlock: boolean;
  schedule_interval_hours: number;
}

export interface BackupProfileSummary {
  id: string;
  name: string;
  mode: BackupMode;
  source_folder: string;
  target_vault_id: string | null;
  target_vault_dir: string;
  snapshot_output_dir: string | null;
  auto_run_on_unlock: boolean;
  schedule_interval_hours: number;
  last_run_epoch_secs: number | null;
  last_files_synced: number;
  last_files_skipped: number;
  last_bytes_synced: number;
  last_output_path: string | null;
  tracked_files: number;
  is_due: boolean;
}

export interface BackupRunResult {
  profile_id: string;
  profile_name: string;
  mode: BackupMode;
  files_synced: number;
  files_skipped: number;
  bytes_synced: number;
  output_path: string | null;
  ran_at_epoch_secs: number;
}

export interface Backend {
  listVaults(): Promise<VaultInfo[]>;
  createVault(args: {
    name: string;
    path: string;
    suite: CipherSuite;
    kdfProfile: KdfProfile;
    password: string;
    customKdf?: CustomArgon2Params;
  }): Promise<CreateVaultResult>;
  registerExistingVault(path: string, name?: string): Promise<void>;
  removeVaultEntry(vaultId: string): Promise<boolean>;
  clearRecentVaults(): Promise<number>;
  unlockVault(vaultId: string, password: string): Promise<VaultInfo>;
  unlockVaultWithRecovery(vaultId: string, recoveryKey: string): Promise<VaultInfo>;
  resetPasswordWithRecovery(args: {
    vaultId: string;
    recoveryKey: string;
    newPassword: string;
    kdfProfile: KdfProfile;
  }): Promise<VaultInfo>;
  changeVaultPassword(args: {
    vaultId: string;
    currentPassword: string;
    newPassword: string;
    kdfProfile: KdfProfile;
  }): Promise<void>;
  lockVault(vaultId: string): Promise<boolean>;
  lockAllVaults(): Promise<string[]>;
  mountVault(vaultId: string): Promise<MountInfo>;
  unmountVault(vaultId: string): Promise<boolean>;
  getMountInfo(vaultId: string): Promise<MountInfo | null>;
  revealMount(vaultId: string): Promise<void>;
  listDir(vaultId: string, path: string): Promise<VaultEntry[]>;
  createDir(vaultId: string, path: string): Promise<void>;
  importFile(vaultId: string, srcPath: string, dstVaultPath: string): Promise<number>;
  importPaths(vaultId: string, paths: string[], dstDir: string): Promise<number>;
  movePathsIntoVault(
    vaultId: string,
    paths: string[],
    dstDir: string,
    secureWipe?: boolean
  ): Promise<MoveImportResult>;
  exportFile(vaultId: string, srcVaultPath: string, dstPath: string): Promise<number>;
  exportDir(vaultId: string, srcVaultDir: string, dstParentDir: string): Promise<number>;
  previewFile(vaultId: string, path: string): Promise<PreviewPayload>;
  renameEntry(vaultId: string, path: string, newName: string): Promise<void>;
  moveEntry(vaultId: string, srcPath: string, dstDir: string): Promise<void>;
  deleteEntry(vaultId: string, path: string): Promise<void>;
  searchVault(vaultId: string, query: string): Promise<VaultEntry[]>;
  verifyVault(vaultId: string): Promise<IntegrityReport>;
  getSettings(): Promise<AppSettings>;
  updateSettings(settings: AppSettings): Promise<void>;
  touchActivity(): Promise<void>;
  encryptStandaloneFile(args: {
    srcPath: string;
    dstPath: string;
    password: string;
    suite: CipherSuite;
    kdfProfile: KdfProfile;
    customKdf?: CustomArgon2Params;
  }): Promise<number>;
  decryptStandaloneFile(args: {
    srcPath: string;
    dstPath: string;
    password: string;
  }): Promise<number>;
  openCryptomatorVault(path: string, password: string): Promise<CryptomatorVaultInfo>;
  closeCryptomatorVault(): Promise<boolean>;
  listCryptomatorDir(path: string): Promise<VaultEntry[]>;
  exportCryptomatorFile(srcVaultPath: string, dstPath: string): Promise<number>;
  storageInfo(): Promise<VaultStorageInfo>;
  exportAsZip(vaultId: string, srcVaultDir: string, dstZipPath?: string): Promise<string>;
  exportEncryptedZip(args: {
    vaultId: string;
    srcVaultDir: string;
    password: string;
    suite: CipherSuite;
    kdfProfile: KdfProfile;
    customKdf?: CustomArgon2Params;
    dstPath?: string;
  }): Promise<string>;
  importArchive(vaultId: string, srcArchivePath: string, dstVaultDir: string): Promise<number>;
  compressPathsToZip(
    paths: string[],
    dstZipPath?: string,
    password?: string,
    volumeSizeBytes?: number
  ): Promise<string>;
  compressPathsTo7z(
    paths: string[],
    dst7zPath?: string,
    password?: string,
    volumeSizeBytes?: number
  ): Promise<string>;
  extractArchive(srcArchivePath: string, dstDir?: string, password?: string): Promise<string>;
  extractArchiveParts(
    srcArchivePaths: string[],
    dstDir?: string,
    password?: string
  ): Promise<string>;
  listBackupProfiles(): Promise<BackupProfileSummary[]>;
  saveBackupProfile(input: BackupProfileInput): Promise<BackupProfileSummary>;
  deleteBackupProfile(profileId: string): Promise<boolean>;
  runBackupProfile(args: {
    profileId: string;
    password?: string;
    suite?: CipherSuite;
    kdfProfile?: KdfProfile;
    customKdf?: CustomArgon2Params;
  }): Promise<BackupRunResult>;
  runAutoBackupsForVault(vaultId: string): Promise<BackupRunResult[]>;
  defaultVaultPath(name?: string): Promise<string>;
  defaultExportDir(): Promise<string>;
  pickFolder(title: string): Promise<string | null>;
  pickFileToImport(): Promise<string | null>;
  pickFilesToImport(): Promise<string[]>;
  pickArchiveFile(): Promise<string | null>;
  pickArchiveFiles(): Promise<string[]>;
  pickExportDestination(defaultName: string): Promise<string | null>;
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export function isMobileUserAgent(): boolean {
  return typeof navigator !== "undefined" && /Android|iPhone|iPad|iPod/i.test(navigator.userAgent);
}

export function isIosUserAgent(): boolean {
  return typeof navigator !== "undefined" && /iPhone|iPad|iPod/i.test(navigator.userAgent);
}

const tauriBackend: Backend = {
  listVaults: () => invoke<VaultInfo[]>("vault_list_vaults"),
  createVault: ({ name, path, suite, kdfProfile, password, customKdf }) =>
    invoke<CreateVaultResult>("vault_create_vault", {
      name,
      path,
      suite,
      kdfProfile,
      password,
      customKdf: customKdf ?? null,
    }),
  registerExistingVault: async (path, name) => {
    await invoke("vault_register_existing_vault", { path, name: name ?? null });
  },
  removeVaultEntry: (vaultId) => invoke<boolean>("vault_remove_vault_entry", { vaultId }),
  clearRecentVaults: () => invoke<number>("vault_clear_recent_vaults"),
  unlockVault: (vaultId, password) =>
    invoke<VaultInfo>("vault_unlock_vault", { vaultId, password }),
  unlockVaultWithRecovery: (vaultId, recoveryKey) =>
    invoke<VaultInfo>("vault_unlock_vault_with_recovery", { vaultId, recoveryKey }),
  resetPasswordWithRecovery: ({ vaultId, recoveryKey, newPassword, kdfProfile }) =>
    invoke<VaultInfo>("vault_reset_password_with_recovery", {
      vaultId,
      recoveryKey,
      newPassword,
      kdfProfile,
    }),
  changeVaultPassword: ({ vaultId, currentPassword, newPassword, kdfProfile }) =>
    invoke<void>("vault_change_vault_password", {
      vaultId,
      currentPassword,
      newPassword,
      kdfProfile,
    }),
  lockVault: (vaultId) => invoke<boolean>("vault_lock_vault", { vaultId }),
  lockAllVaults: () => invoke<string[]>("vault_lock_all_vaults"),
  mountVault: (vaultId) => invoke<MountInfo>("vault_mount_vault", { vaultId }),
  unmountVault: (vaultId) => invoke<boolean>("vault_unmount_vault", { vaultId }),
  getMountInfo: (vaultId) => invoke<MountInfo | null>("vault_get_mount_info", { vaultId }),
  revealMount: (vaultId) => invoke<void>("vault_reveal_mount", { vaultId }),
  listDir: (vaultId, path) => invoke<VaultEntry[]>("vault_list_dir", { vaultId, path }),
  createDir: (vaultId, path) => invoke<void>("vault_create_dir", { vaultId, path }),
  importFile: (vaultId, srcPath, dstVaultPath) =>
    invoke<number>("vault_import_file", { vaultId, srcPath, dstVaultPath }),
  importPaths: (vaultId, paths, dstDir) =>
    invoke<number>("vault_import_paths", { vaultId, paths, dstDir }),
  movePathsIntoVault: (vaultId, paths, dstDir, secureWipe) =>
    invoke<MoveImportResult>("vault_move_paths_into_vault", {
      vaultId,
      paths,
      dstDir,
      secureWipe: secureWipe ?? true,
    }),
  exportFile: (vaultId, srcVaultPath, dstPath) =>
    invoke<number>("vault_export_file", { vaultId, srcVaultPath, dstPath }),
  exportDir: (vaultId, srcVaultDir, dstParentDir) =>
    invoke<number>("vault_export_dir", { vaultId, srcVaultDir, dstParentDir }),
  previewFile: (vaultId, path) => invoke<PreviewPayload>("vault_preview_file", { vaultId, path }),
  renameEntry: (vaultId, path, newName) =>
    invoke<void>("vault_rename_entry", { vaultId, path, newName }),
  moveEntry: (vaultId, srcPath, dstDir) =>
    invoke<void>("vault_move_entry", { vaultId, srcPath, dstDir }),
  deleteEntry: (vaultId, path) => invoke<void>("vault_delete_entry", { vaultId, path }),
  searchVault: (vaultId, query) => invoke<VaultEntry[]>("vault_search_vault", { vaultId, query }),
  verifyVault: (vaultId) => invoke<IntegrityReport>("vault_verify_vault", { vaultId }),
  getSettings: () => invoke<AppSettings>("vault_get_settings"),
  updateSettings: (settings) => invoke<void>("vault_update_settings", { settings }),
  touchActivity: () => invoke<void>("vault_touch_activity"),
  encryptStandaloneFile: ({ srcPath, dstPath, password, suite, kdfProfile, customKdf }) =>
    invoke<number>("vault_encrypt_standalone_file", {
      srcPath,
      dstPath,
      password,
      suite,
      kdfProfile,
      customKdf: customKdf ?? null,
    }),
  decryptStandaloneFile: ({ srcPath, dstPath, password }) =>
    invoke<number>("vault_decrypt_standalone_file", { srcPath, dstPath, password }),
  openCryptomatorVault: (path, password) =>
    invoke<CryptomatorVaultInfo>("vault_open_cryptomator_vault", { path, password }),
  closeCryptomatorVault: () => invoke<boolean>("vault_close_cryptomator_vault"),
  listCryptomatorDir: (path) => invoke<VaultEntry[]>("vault_list_cryptomator_dir", { path }),
  exportCryptomatorFile: (srcVaultPath, dstPath) =>
    invoke<number>("vault_export_cryptomator_file", { srcVaultPath, dstPath }),
  storageInfo: () => invoke<VaultStorageInfo>("vault_storage_info"),
  exportAsZip: (vaultId, srcVaultDir, dstZipPath) =>
    invoke<string>("vault_export_as_zip", {
      vaultId,
      srcVaultDir,
      dstZipPath: dstZipPath ?? null,
    }),
  exportEncryptedZip: ({ vaultId, srcVaultDir, password, suite, kdfProfile, customKdf, dstPath }) =>
    invoke<string>("vault_export_encrypted_zip", {
      vaultId,
      srcVaultDir,
      password,
      suite,
      kdfProfile,
      customKdf: customKdf ?? null,
      dstPath: dstPath ?? null,
    }),
  importArchive: (vaultId, srcArchivePath, dstVaultDir) =>
    invoke<number>("vault_import_archive", { vaultId, srcArchivePath, dstVaultDir }),
  compressPathsToZip: (paths, dstZipPath, password, volumeSizeBytes) =>
    invoke<string>("vault_compress_paths_to_zip", {
      srcPaths: paths,
      dstZipPath: dstZipPath ?? null,
      password: password && password.length > 0 ? password : null,
      volumeSizeBytes: volumeSizeBytes && volumeSizeBytes > 0 ? volumeSizeBytes : null,
    }),
  compressPathsTo7z: (paths, dst7zPath, password, volumeSizeBytes) =>
    invoke<string>("vault_compress_paths_to_7z", {
      srcPaths: paths,
      dst7zPath: dst7zPath ?? null,
      password: password && password.length > 0 ? password : null,
      volumeSizeBytes: volumeSizeBytes && volumeSizeBytes > 0 ? volumeSizeBytes : null,
    }),
  extractArchive: (srcArchivePath, dstDir, password) =>
    invoke<string>("vault_extract_archive", {
      srcArchivePath,
      dstDir: dstDir ?? null,
      password: password && password.length > 0 ? password : null,
    }),
  extractArchiveParts: (srcArchivePaths, dstDir, password) =>
    invoke<string>("vault_extract_archive_parts", {
      srcArchivePaths,
      dstDir: dstDir ?? null,
      password: password && password.length > 0 ? password : null,
    }),
  listBackupProfiles: () => invoke<BackupProfileSummary[]>("vault_list_backup_profiles"),
  saveBackupProfile: (input) =>
    invoke<BackupProfileSummary>("vault_save_backup_profile", { input }),
  deleteBackupProfile: (profileId) =>
    invoke<boolean>("vault_delete_backup_profile", { profileId }),
  runBackupProfile: ({ profileId, password, suite, kdfProfile, customKdf }) =>
    invoke<BackupRunResult>("vault_run_backup_profile", {
      profileId,
      password: password ?? null,
      suite: suite ?? null,
      kdfProfile: kdfProfile ?? null,
      customKdf: customKdf ?? null,
    }),
  runAutoBackupsForVault: (vaultId) =>
    invoke<BackupRunResult[]>("vault_run_auto_backups_for_vault", { vaultId }),
  defaultVaultPath: (name) => invoke<string>("vault_default_vault_path", { name: name ?? null }),
  defaultExportDir: () => invoke<string>("vault_default_export_dir"),
  pickFolder: async (title) => {
    if (isIosUserAgent()) {
      try {
        const res = await invoke<string | null>("cipherone_pick_ios_folder");
        return typeof res === "string" && res.length > 0 ? res : null;
      } catch {
        return null;
      }
    }
    try {
      const res = await open({ directory: true, multiple: false, title });
      return typeof res === "string" ? res : null;
    } catch {
      return null;
    }
  },
  pickFileToImport: async () => {
    if (isIosUserAgent()) {
      try {
        const paths = await invoke<string[]>("cipherone_pick_ios_files", { multiple: false });
        if (Array.isArray(paths) && paths.length > 0 && paths[0]) {
          return paths[0];
        }
        return null;
      } catch {
        // fallback below
      }
    }
    try {
      const res = await open({
        directory: false,
        multiple: false,
        title: "Select file to encrypt",
      });
      return typeof res === "string" ? res : null;
    } catch {
      return null;
    }
  },
  pickFilesToImport: async () => {
    if (isIosUserAgent()) {
      try {
        const paths = await invoke<string[]>("cipherone_pick_ios_files", { multiple: true });
        if (Array.isArray(paths)) return paths.filter(Boolean);
        return [];
      } catch {
        // fallback below
      }
    }
    try {
      const res = await open({
        directory: false,
        multiple: true,
        title: "Select files to encrypt",
      });
      if (Array.isArray(res)) return res;
      return typeof res === "string" ? [res] : [];
    } catch {
      return [];
    }
  },
  pickArchiveFile: async () => {
    if (isIosUserAgent()) {
      try {
        const paths = await invoke<string[]>("cipherone_pick_ios_files", { multiple: false });
        if (Array.isArray(paths) && paths.length > 0 && paths[0]) {
          return paths[0];
        }
        return null;
      } catch {
        // fallback below
      }
    }
    try {
      const res = await open({
        directory: false,
        multiple: false,
        title: "Select .zip, .7z, .rar, or .001 volume",
        filters: isMobileUserAgent()
          ? undefined
          : [
              {
                name: "Archives & Split Volumes (.zip, .7z, .rar, .001)",
                extensions: ["zip", "7z", "rar", "001", "002", "003", "r00", "r01"],
              },
              { name: "All Files", extensions: ["*"] },
            ],
      });
      return typeof res === "string" ? res : null;
    } catch {
      return null;
    }
  },
  pickArchiveFiles: async () => {
    if (isIosUserAgent()) {
      try {
        const paths = await invoke<string[]>("cipherone_pick_ios_files", { multiple: true });
        return Array.isArray(paths) ? paths.filter(Boolean) : [];
      } catch {
        // fallback below
      }
    }
    try {
      const res = await open({
        directory: false,
        multiple: true,
        title: "Select all archive volume parts (.001, .002... / .part1.rar...)",
        filters: isMobileUserAgent()
          ? undefined
          : [
              {
                name: "Archives & Split Volumes",
                extensions: ["zip", "7z", "rar", "001", "002", "003", "004", "005", "r00", "r01"],
              },
              { name: "All Files", extensions: ["*"] },
            ],
      });
      if (Array.isArray(res)) return res;
      return typeof res === "string" ? [res] : [];
    } catch {
      return [];
    }
  },
  pickExportDestination: async (defaultName) => {
    const cleanName = defaultName.replace(/[\\/]+/g, "_") || "export.bin";
    // On iOS, present the native Files folder picker so the user can export / Save As
    // into ANY folder on iPhone, iCloud Drive, or external USB drive.
    if (isIosUserAgent()) {
      try {
        const folder = await invoke<string | null>("cipherone_pick_ios_folder");
        if (typeof folder === "string" && folder.length > 0) {
          return `${folder.replace(/\/+$/, "")}/${cleanName}`;
        }
        return null;
      } catch {
        // Fall through to app export dir if picker unavailable
      }
    }
    if (isMobileUserAgent()) {
      try {
        const pickedDir = await open({
          directory: true,
          multiple: false,
          title: `Select destination folder for ${cleanName}`,
        });
        if (typeof pickedDir === "string" && pickedDir.length > 0) {
          return `${pickedDir.replace(/[\\/]+$/, "")}/${cleanName}`;
        }
      } catch {
        // fallback to default export dir
      }
      try {
        const dir = await invoke<string>("vault_default_export_dir");
        return `${dir}/${cleanName}`;
      } catch {
        return null;
      }
    }
    try {
      const res = await save({ defaultPath: cleanName, title: "Choose destination file" });
      if (typeof res === "string") return res;
    } catch {
      try {
        const dir = await invoke<string>("vault_default_export_dir");
        return `${dir}/${cleanName}`;
      } catch {
        return null;
      }
    }
    return null;
  },
};

function createBrowserMockBackend(): Backend {
  let settings: AppSettings = {
    theme: "obsidian-dark",
    auto_lock_minutes: 10,
    hide_recent_vaults: false,
    hide_vault_paths: false,
    secure_wipe_originals: true,
    confirm_before_move: true,
    clipboard_clear_seconds: 30,
  };
  const vaults: VaultInfo[] = [
    {
      id: "mock-1",
      name: "Demo Vault (Browser Preview)",
      path: "/synthetic/demo-vault",
      unlocked: false,
      summary: null,
    },
  ];
  const entries = new Map<string, VaultEntry[]>([
    [
      "/",
      [
        {
          name: "Documents",
          path: "/Documents",
          kind: "directory",
          size: 0,
          modified_ms: Date.now(),
        },
        {
          name: "notes.txt",
          path: "/notes.txt",
          kind: "file",
          size: 128,
          modified_ms: Date.now(),
        },
      ],
    ],
    ["/Documents", []],
  ]);
  const backupProfiles: BackupProfileSummary[] = [];

  return {
    listVaults: async () => vaults.map((v) => ({ ...v })),
    createVault: async ({ name, path, suite }) => {
      const vault: VaultInfo = {
        id: `mock-${Date.now()}`,
        name: name || "New Vault",
        path,
        unlocked: true,
        summary: { vault_id: "MOCKVAULTID", suite, chunk_size: 65536, format: 1 },
      };
      vaults.push(vault);
      return {
        vault,
        recovery_key: "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH-IIII-JJJJ-KKKK-LLLL-MMMM",
      };
    },
    registerExistingVault: async (path, name) => {
      vaults.push({
        id: `mock-${Date.now()}`,
        name: name || "Existing Vault",
        path,
        unlocked: false,
        summary: null,
      });
    },
    removeVaultEntry: async (vaultId) => {
      const idx = vaults.findIndex((v) => v.id === vaultId);
      if (idx >= 0) {
        vaults.splice(idx, 1);
        return true;
      }
      return false;
    },
    clearRecentVaults: async () => {
      const n = vaults.length;
      vaults.splice(0, vaults.length);
      return n;
    },
    unlockVault: async (vaultId) => {
      const v = vaults.find((x) => x.id === vaultId);
      if (!v) throw new Error("vault not found");
      v.unlocked = true;
      v.summary = {
        vault_id: "MOCKVAULTID",
        suite: "xchacha20-poly1305",
        chunk_size: 65536,
        format: 1,
      };
      return { ...v };
    },
    unlockVaultWithRecovery: async (vaultId) => {
      const v = vaults.find((x) => x.id === vaultId);
      if (!v) throw new Error("vault not found");
      v.unlocked = true;
      return { ...v };
    },
    resetPasswordWithRecovery: async ({ vaultId }) => {
      const v = vaults.find((x) => x.id === vaultId);
      if (!v) throw new Error("vault not found");
      v.unlocked = true;
      return { ...v };
    },
    changeVaultPassword: async () => undefined,
    lockVault: async (vaultId) => {
      const v = vaults.find((x) => x.id === vaultId);
      if (!v) return false;
      v.unlocked = false;
      return true;
    },
    lockAllVaults: async () => {
      const locked: string[] = [];
      for (const v of vaults) {
        if (v.unlocked) {
          v.unlocked = false;
          locked.push(v.id);
        }
      }
      return locked;
    },
    mountVault: async (vaultId) => ({
      vault_id: vaultId,
      url: "http://127.0.0.1:49152/mock-token/",
      mount_point: "Z:\\",
      drive_letter: "Z:",
    }),
    unmountVault: async () => true,
    getMountInfo: async () => null,
    revealMount: async () => undefined,
    listDir: async (_vaultId, path) => [...(entries.get(path) ?? [])],
    createDir: async (_vaultId, path) => {
      const name = path.split("/").filter(Boolean).pop() ?? "Folder";
      const list = entries.get("/") ?? [];
      list.push({ name, path, kind: "directory", size: 0, modified_ms: Date.now() });
      entries.set("/", list);
      entries.set(path, []);
    },
    importFile: async () => 1024,
    importPaths: async () => 1024,
    movePathsIntoVault: async () => ({
      bytes_imported: 1024,
      files_moved: 1,
      originals_deleted: 1,
      staged_only_count: 0,
    }),
    exportFile: async () => 1024,
    exportDir: async () => 4096,
    previewFile: async () => ({
      mime: "text/plain",
      base64: btoa("Synthetic preview content (browser mock mode)."),
      size: 46,
    }),
    renameEntry: async () => undefined,
    moveEntry: async () => undefined,
    deleteEntry: async () => undefined,
    searchVault: async (_vaultId, query) => {
      const q = query.toLowerCase();
      return [...entries.values()].flat().filter((e) => e.name.toLowerCase().includes(q));
    },
    verifyVault: async () => ({ files_checked: 1, dirs_checked: 2, issues: [] }),
    getSettings: async () => ({ ...settings }),
    updateSettings: async (next) => {
      settings = { ...next };
    },
    touchActivity: async () => undefined,
    encryptStandaloneFile: async () => 2048,
    decryptStandaloneFile: async () => 2048,
    openCryptomatorVault: async (path) => ({
      path,
      format: 8,
      cipher_combo: "SIV_GCM",
    }),
    closeCryptomatorVault: async () => true,
    listCryptomatorDir: async () => [],
    exportCryptomatorFile: async () => 1024,
    storageInfo: async () => ({
      platform: "web",
      storage_root: "/synthetic/CipherVault",
      vaults_root: "/synthetic/CipherVault/vaults",
      exports_root: "/synthetic/CipherVault/exports",
      archives_root: "/synthetic/CipherVault/archives",
      ios_files_visible: false,
    }),
    exportAsZip: async () => "/synthetic/CipherVault/archives/vault-export.zip",
    exportEncryptedZip: async () => "/synthetic/CipherVault/archives/vault-export.zip.cvxenc",
    importArchive: async () => 2048,
    compressPathsToZip: async () => "/synthetic/CipherVault/archives/archive.zip",
    compressPathsTo7z: async () => "/synthetic/CipherVault/archives/archive.7z",
    extractArchive: async () => "/synthetic/CipherVault/exports/extracted",
    extractArchiveParts: async () => "/synthetic/CipherVault/exports/extracted",
    listBackupProfiles: async () => [...backupProfiles],
    saveBackupProfile: async (input) => {
      const created: BackupProfileSummary = {
        id: input.id || `prof-${Date.now()}`,
        name: input.name,
        mode: input.mode,
        source_folder: input.source_folder,
        target_vault_id: input.target_vault_id ?? null,
        target_vault_dir: input.target_vault_dir,
        snapshot_output_dir: input.snapshot_output_dir ?? null,
        auto_run_on_unlock: input.auto_run_on_unlock,
        schedule_interval_hours: input.schedule_interval_hours,
        last_run_epoch_secs: null,
        last_files_synced: 0,
        last_files_skipped: 0,
        last_bytes_synced: 0,
        last_output_path: null,
        tracked_files: 0,
        is_due: input.schedule_interval_hours > 0,
      };
      const idx = backupProfiles.findIndex((p) => p.id === created.id);
      if (idx >= 0) backupProfiles[idx] = created;
      else backupProfiles.push(created);
      return created;
    },
    deleteBackupProfile: async (profileId) => {
      const idx = backupProfiles.findIndex((p) => p.id === profileId);
      if (idx >= 0) {
        backupProfiles.splice(idx, 1);
        return true;
      }
      return false;
    },
    runBackupProfile: async ({ profileId }) => ({
      profile_id: profileId,
      profile_name: "Demo Backup",
      mode: "vault_mirror",
      files_synced: 2,
      files_skipped: 0,
      bytes_synced: 2048,
      output_path: "/Backups",
      ran_at_epoch_secs: Math.floor(Date.now() / 1000),
    }),
    runAutoBackupsForVault: async () => [],
    defaultVaultPath: async (name) => `/synthetic/app-vaults/${name || "vault"}`,
    defaultExportDir: async () => "/synthetic/app-exports",
    pickFolder: async () => "/synthetic/new-vault",
    pickFileToImport: async () => "/synthetic/sample.txt",
    pickFilesToImport: async () => ["/synthetic/sample.txt"],
    pickArchiveFile: async () => "/synthetic/sample.zip",
    pickArchiveFiles: async () => ["/synthetic/sample.7z.001", "/synthetic/sample.7z.002"],
    pickExportDestination: async (name) => `/synthetic/export/${name}`,
  };
}

export const backend: Backend = isTauriRuntime() ? tauriBackend : createBrowserMockBackend();
