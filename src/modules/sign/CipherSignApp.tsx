import React, { useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { open as openDialog, save as saveDialog } from "@tauri-apps/plugin-dialog";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import QRCode from "qrcode";
import {
  Check,
  CheckCircle2,
  Copy,
  FileCheck2,
  FileSignature,
  Fingerprint,
  Hash,
  KeyRound,
  Lock,
  PenTool,
  Plus,
  QrCode,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Unlock,
  X,
} from "lucide-react";
import { HUB_THEMES, type HubThemeId } from "../../lib/hubPrefs";
import { UiLayoutPicker } from "../../components/UiLayoutPicker";
import type { ModuleUiLayoutChoice, UiLayoutId } from "../../lib/uiLayoutPrefs";

export interface CipherSignModuleProps {
  isActive?: boolean;
  lockSignal?: number;
  onUnlockedCountChange?: (count: number) => void;
  biometricGateEnabled?: boolean;
  biometricLabel?: string;
  onToggleBiometricGate?: (enabled: boolean) => Promise<boolean>;
  uiLayout?: UiLayoutId;
  uiLayoutChoice?: ModuleUiLayoutChoice;
  hubUiLayout?: UiLayoutId;
  onChangeUiLayout?: (choice: ModuleUiLayoutChoice) => void;
}

interface IdentitySummary {
  id: string;
  label: string;
  created_utc: string;
  algorithm: string;
  post_quantum: boolean;
  public_key_b64: string;
  pq_public_key_b64?: string | null;
  fingerprint: string;
  unlocked: boolean;
}

interface VerifyMessageResult {
  valid: boolean;
  algorithm: string;
  post_quantum: boolean;
  signer_label: string;
  public_key_b64: string;
  fingerprint: string;
  timestamp_utc: string;
  message: string;
  reason: string;
}

interface DetachedFileSignature {
  version: number;
  algorithm: string;
  signer_label: string;
  public_key_b64: string;
  pq_public_key_b64?: string | null;
  fingerprint: string;
  timestamp_utc: string;
  file_name: string;
  file_size: number;
  sha256_hex: string;
  blake3_hex: string;
  signature_b64: string;
  pq_signature_b64?: string | null;
}

interface SignedFileOutput {
  sig_path: string;
  signature: DetachedFileSignature;
}

interface VerifyFileResult {
  valid: boolean;
  algorithm: string;
  post_quantum: boolean;
  signer_label: string;
  public_key_b64: string;
  fingerprint: string;
  timestamp_utc: string;
  file_name: string;
  file_size: number;
  sha256_hex: string;
  blake3_hex: string;
  reason: string;
}

interface FileDigestReport {
  file_size: number;
  sha256_hex: string;
  sha512_hex: string;
  blake3_hex: string;
}

interface ChecksumMatchResult {
  matched: boolean;
  found_in_manifest: boolean;
  expected_sha256: string | null;
  actual_sha256: string;
  reason: string;
}

type SignTab = "identities" | "messages" | "files" | "hashes" | "settings";

const THEME_KEY = "cipherone_sign_theme_v1";

function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

function isIos(): boolean {
  return typeof navigator !== "undefined" && /iPhone|iPad|iPod/i.test(navigator.userAgent);
}

function isMobile(): boolean {
  return typeof navigator !== "undefined" && /Android|iPhone|iPad|iPod/i.test(navigator.userAgent);
}

function loadSignTheme(): HubThemeId {
  try {
    const raw = localStorage.getItem(THEME_KEY);
    if (raw && HUB_THEMES.some((t) => t.id === raw)) return raw as HubThemeId;
  } catch {
    // ignore
  }
  return "liquid-obsidian";
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

async function copySecretText(text: string): Promise<void> {
  try {
    if (isTauriRuntime()) {
      await writeText(text);
      return;
    }
  } catch {
    // fallback
  }
  await navigator.clipboard.writeText(text);
}

export const CipherSignApp: React.FC<CipherSignModuleProps> = ({
  lockSignal = 0,
  onUnlockedCountChange,
  biometricGateEnabled = false,
  biometricLabel = "Face ID",
  onToggleBiometricGate,
  uiLayout = "classic",
  uiLayoutChoice = "inherit",
  hubUiLayout = "classic",
  onChangeUiLayout,
}) => {
  const [tab, setTab] = useState<SignTab>("identities");
  const [theme, setTheme] = useState<HubThemeId>(loadSignTheme);

  // Identities state
  const [identities, setIdentities] = useState<IdentitySummary[]>([]);
  const [selectedId, setSelectedId] = useState<string>("");
  const [newLabel, setNewLabel] = useState("");
  const [newPass, setNewPass] = useState("");
  const [newPassConfirm, setNewPassConfirm] = useState("");
  const [unlockTargetId, setUnlockTargetId] = useState<string | null>(null);
  const [unlockPass, setUnlockPass] = useState("");
  const [qrModal, setQrModal] = useState<{ label: string; pub: string; fp: string; dataUrl: string } | null>(
    null
  );
  const [deleteIdentityTarget, setDeleteIdentityTarget] = useState<IdentitySummary | null>(null);

  // Message sign / verify state
  const [msgInput, setMsgInput] = useState("");
  const [signedArmor, setSignedArmor] = useState("");
  const [verifyArmorInput, setVerifyArmorInput] = useState("");
  const [verifyExpectedPub, setVerifyExpectedPub] = useState("");
  const [msgVerifyResult, setMsgVerifyResult] = useState<VerifyMessageResult | null>(null);

  // File sign / verify state
  const [signFilePath, setSignFilePath] = useState("");
  const [signedFileOut, setSignedFileOut] = useState<SignedFileOutput | null>(null);
  const [verifyFilePath, setVerifyFilePath] = useState("");
  const [verifySigPath, setVerifySigPath] = useState("");
  const [verifyFileExpectedPub, setVerifyFileExpectedPub] = useState("");
  const [fileVerifyResult, setFileVerifyResult] = useState<VerifyFileResult | null>(null);

  // Hash & SHA256SUMS verifier state
  const [hashFilePath, setHashFilePath] = useState("");
  const [hashReport, setHashReport] = useState<FileDigestReport | null>(null);
  const [manifestText, setManifestText] = useState("");
  const [checksumMatch, setChecksumMatch] = useState<ChecksumMatchResult | null>(null);

  // General UI status
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const changeTheme = (next: HubThemeId) => {
    setTheme(next);
    try {
      localStorage.setItem(THEME_KEY, next);
    } catch {
      // ignore
    }
  };

  const refreshIdentities = useCallback(async () => {
    if (!isTauriRuntime()) return;
    try {
      const list = await invoke<IdentitySummary[]>("sign_list_identities");
      setIdentities(list);
      const unlockedList = list.filter((i) => i.unlocked);
      onUnlockedCountChange?.(unlockedList.length);
      if (unlockedList.length > 0 && !unlockedList.some((i) => i.id === selectedId)) {
        setSelectedId(unlockedList[0].id);
      }
    } catch (err) {
      setError(String(err));
    }
  }, [onUnlockedCountChange, selectedId]);

  useEffect(() => {
    void refreshIdentities();
  }, [refreshIdentities]);

  useEffect(() => {
    if (lockSignal > 0) {
      setNewPass("");
      setNewPassConfirm("");
      setUnlockPass("");
      setUnlockTargetId(null);
      setSignedArmor("");
      void refreshIdentities();
    }
  }, [lockSignal, refreshIdentities]);

  useEffect(() => {
    if (!isTauriRuntime()) return;
    let active = true;
    let unlisten: (() => void) | null = null;
    void listen("sign:auto-locked", () => {
      if (!active) return;
      setUnlockPass("");
      setUnlockTargetId(null);
      setNotice("Llaves Ed25519 bloqueadas y purgadas de RAM automáticamente por inactividad.");
      void refreshIdentities();
    }).then((fn) => {
      if (active) unlisten = fn;
      else fn();
    });
    return () => {
      active = false;
      unlisten?.();
    };
  }, [refreshIdentities]);

  const unlockedIdentities = identities.filter((i) => i.unlocked);

  const handleCopy = async (val: string, key: string) => {
    try {
      await copySecretText(val);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey(null), 1800);
    } catch {
      // ignore
    }
  };

  const handleCreateIdentity = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    if (!newLabel.trim()) {
      setError("Escribe un nombre para tu identidad Ed25519.");
      return;
    }
    if (newPass.length < 12) {
      setError("La frase de protección debe tener al menos 12 caracteres.");
      return;
    }
    if (newPass !== newPassConfirm) {
      setError("Las frases de protección no coinciden.");
      return;
    }
    setBusy(true);
    try {
      const created = await invoke<IdentitySummary>("sign_create_identity", {
        label: newLabel.trim(),
        passphrase: newPass,
        profile: isMobile() ? "mobile" : "desktop",
      });
      setNewLabel("");
      setNewPass("");
      setNewPassConfirm("");
      setSelectedId(created.id);
      setNotice(`Identidad Ed25519 "${created.label}" creada y desbloqueada (${created.fingerprint}).`);
      await refreshIdentities();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleUnlockIdentity = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!unlockTargetId) return;
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      const res = await invoke<IdentitySummary>("sign_unlock_identity", {
        id: unlockTargetId,
        passphrase: unlockPass,
      });
      setUnlockPass("");
      setUnlockTargetId(null);
      setSelectedId(res.id);
      setNotice(`Identidad "${res.label}" desbloqueada en RAM.`);
      await refreshIdentities();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleLockIdentity = async (id: string) => {
    setError(null);
    try {
      await invoke("sign_lock_identity", { id });
      await refreshIdentities();
      setNotice("Llave privada bloqueada y borrada de RAM (Zeroize).");
    } catch (err) {
      setError(String(err));
    }
  };

  const handleLockAll = async () => {
    setError(null);
    try {
      await invoke("sign_lock_all");
      await refreshIdentities();
      setNotice("Todas las llaves de firma fueron borradas de RAM.");
    } catch (err) {
      setError(String(err));
    }
  };

  const handleDeleteIdentity = (item: IdentitySummary) => {
    setDeleteIdentityTarget(item);
  };

  const confirmDeleteIdentity = async () => {
    if (!deleteIdentityTarget) return;
    const item = deleteIdentityTarget;
    setError(null);
    try {
      await invoke("sign_delete_identity", { id: item.id });
      setDeleteIdentityTarget(null);
      await refreshIdentities();
      setNotice(`Identidad "${item.label}" eliminada y sobrescrita con ceros.`);
    } catch (err) {
      setError(String(err));
    }
  };

  const handleShowQr = async (item: IdentitySummary) => {
    try {
      const payload = `ciphersign:ed25519:${item.public_key_b64}`;
      const dataUrl = await QRCode.toDataURL(payload, { width: 280, margin: 2 });
      setQrModal({
        label: item.label,
        pub: item.public_key_b64,
        fp: item.fingerprint,
        dataUrl,
      });
    } catch (err) {
      setError(String(err));
    }
  };

  const handleSignMessage = async () => {
    setError(null);
    setNotice(null);
    if (!selectedId) {
      setError("Desbloquea primero una identidad Ed25519 en la pestaña Identidades.");
      return;
    }
    if (!msgInput.trim()) {
      setError("Escribe el mensaje que deseas firmar.");
      return;
    }
    setBusy(true);
    try {
      const armored = await invoke<string>("sign_message", {
        identityId: selectedId,
        message: msgInput,
      });
      setSignedArmor(armored);
      setNotice("Mensaje firmado criptográficamente con Ed25519.");
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyMessage = async () => {
    setError(null);
    setMsgVerifyResult(null);
    if (!verifyArmorInput.trim()) {
      setError("Pega un bloque firmado CipherSign para verificar.");
      return;
    }
    setBusy(true);
    try {
      const res = await invoke<VerifyMessageResult>("sign_verify_message", {
        armored: verifyArmorInput,
        expectedPubkeyB64: verifyExpectedPub.trim() || null,
      });
      setMsgVerifyResult(res);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const pickSingleFile = async (title: string): Promise<string | null> => {
    if (isIos() && isTauriRuntime()) {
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
      const picked = await openDialog({ directory: false, multiple: false, title });
      return typeof picked === "string" ? picked : null;
    } catch {
      return null;
    }
  };

  const handleSignFile = async () => {
    setError(null);
    setNotice(null);
    setSignedFileOut(null);
    if (!selectedId) {
      setError("Desbloquea primero una identidad Ed25519.");
      return;
    }
    if (!signFilePath.trim()) {
      setError("Selecciona primero el archivo a firmar.");
      return;
    }
    setBusy(true);
    try {
      let outPath: string | null = null;
      if (!isMobile()) {
        const base = signFilePath.split(/[\\/]/).filter(Boolean).pop() || "file";
        const saved = await saveDialog({
          defaultPath: `${base}.csig`,
          title: "Guardar firma separada (.csig)",
        });
        if (typeof saved === "string") outPath = saved;
      } else if (isIos()) {
        // Optional: default goes straight to iOS Files -> CipherOne -> CipherSign
        outPath = null;
      }
      const res = await invoke<SignedFileOutput>("sign_file", {
        identityId: selectedId,
        filePath: signFilePath,
        outputSigPath: outPath,
      });
      setSignedFileOut(res);
      setNotice(`Archivo firmado correctamente → ${res.sig_path}`);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyFile = async () => {
    setError(null);
    setFileVerifyResult(null);
    if (!verifyFilePath.trim() || !verifySigPath.trim()) {
      setError("Selecciona tanto el archivo original como su archivo de firma .csig.");
      return;
    }
    setBusy(true);
    try {
      const res = await invoke<VerifyFileResult>("sign_verify_file", {
        filePath: verifyFilePath,
        sigPath: verifySigPath,
        expectedPubkeyB64: verifyFileExpectedPub.trim() || null,
      });
      setFileVerifyResult(res);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleHashFile = async () => {
    setError(null);
    setHashReport(null);
    setChecksumMatch(null);
    const picked = await pickSingleFile("Selecciona un archivo para calcular hashes");
    if (!picked) return;
    setHashFilePath(picked);
    setBusy(true);
    try {
      const report = await invoke<FileDigestReport>("sign_hash_file", { path: picked });
      setHashReport(report);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyChecksums = async () => {
    setError(null);
    setChecksumMatch(null);
    if (!hashFilePath.trim()) {
      setError("Primero selecciona un archivo arriba.");
      return;
    }
    if (!manifestText.trim()) {
      setError("Pega un hash SHA-256 (64 hex) o el contenido de SHA256SUMS.txt.");
      return;
    }
    setBusy(true);
    try {
      const res = await invoke<ChecksumMatchResult>("sign_verify_checksums", {
        filePath: hashFilePath,
        manifestText,
      });
      setChecksumMatch(res);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const tabs: { id: SignTab; label: string; icon: React.FC<{ className?: string }> }[] = [
    { id: "identities", label: "Llaves", icon: KeyRound },
    { id: "messages", label: "Mensajes", icon: PenTool },
    { id: "files", label: "Archivos", icon: FileSignature },
    { id: "hashes", label: "Hashes", icon: Hash },
    { id: "settings", label: "Ajustes", icon: Settings },
  ];

  const isTouch = uiLayout === "touch-bento";
  const isPro = uiLayout === "vault-pro";
  const isStudio = uiLayout === "neo-studio";

  return (
    <div
      className="mod-hub mod-sign relative flex h-full w-full flex-col overflow-hidden"
      data-hub-theme={theme}
      data-module-layout={uiLayout}
    >
      <div aria-hidden="true" className="hub-mesh-bg pointer-events-none fixed inset-0" />

      {/* Header */}
      <header className="hub-glass-bar relative z-10 shrink-0 border-b px-4 py-3">
        <div className="mx-auto flex max-w-4xl items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <img
              src="/sign-logo.png"
              alt="CipherSign"
              className={isTouch ? "h-11 w-11 rounded-2xl object-cover ring-1 ring-white/20" : "h-10 w-10 rounded-xl object-cover ring-1 ring-white/20"}
            />
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base font-extrabold tracking-tight sm:text-lg">
                  Cipher<span className="hub-accent-text">Sign</span>
                </h1>
                <span className="hub-glass-pill rounded-full border border-emerald-400/40 bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] font-bold text-emerald-300">
                  PQ · Ed25519 + ML-DSA-87
                </span>
              </div>
              <p className="hub-muted text-[11px]">
                Firmas Post-Cuánticas (NIST FIPS 204 · CNSA 2.0) · SHA-512 / BLAKE3
              </p>
            </div>
          </div>

          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => {
                setTab(tab === "settings" ? "identities" : "settings");
                setError(null);
                setNotice(null);
              }}
              className={`inline-flex items-center gap-1.5 border font-semibold transition active:scale-95 ${
                isTouch
                  ? "h-11 rounded-2xl px-3.5 text-xs"
                  : isStudio
                    ? "h-9 rounded-full px-3.5 text-xs"
                    : "rounded-xl px-2.5 py-1.5 text-xs"
              } ${
                tab === "settings"
                  ? "border-cyan-400/50 bg-cyan-500/20 text-cyan-400"
                  : "hub-glass-pill"
              }`}
              title="Ajustes y Face ID de CipherSign"
            >
              <Settings className="h-4 w-4" />
              <span className="hidden sm:inline">Ajustes</span>
            </button>
            <button
              type="button"
              onClick={() => void handleLockAll()}
              className={`inline-flex items-center gap-1.5 border font-semibold transition active:scale-95 ${
                isTouch
                  ? "h-11 rounded-2xl px-4 text-xs font-bold"
                  : isStudio
                    ? "h-9 rounded-full px-3.5 text-xs"
                    : "rounded-xl px-3 py-1.5 text-xs"
              } ${
                unlockedIdentities.length > 0
                  ? "border-amber-400/50 bg-amber-500/20 text-amber-300"
                  : "hub-glass-pill"
              }`}
            >
              <Lock className="h-3.5 w-3.5" />
              <span>
                {unlockedIdentities.length > 0
                  ? `Lock (${unlockedIdentities.length})`
                  : "Locked"}
              </span>
            </button>
          </div>
        </div>

        {/* Tab strip — adapts ergonomics per UI layout */}
        <nav
          className={`mx-auto mt-3 grid max-w-4xl grid-cols-5 ${
            isTouch
              ? "gap-1.5"
              : isStudio
                ? "gap-1 rounded-full border border-white/12 bg-black/20 p-1 sm:flex sm:flex-wrap"
                : "gap-1 sm:flex sm:flex-wrap sm:gap-1.5"
          }`}
        >
          {tabs.map((t) => {
            const Icon = t.icon;
            const active = tab === t.id;
            return (
              <button
                key={t.id}
                type="button"
                onClick={() => {
                  setTab(t.id);
                  setError(null);
                  setNotice(null);
                }}
                className={`inline-flex items-center justify-center border font-semibold transition active:scale-95 ${
                  isTouch
                    ? "flex-col gap-1 rounded-2xl px-1.5 py-2.5 text-[11px] font-bold sm:flex-row sm:px-4 sm:py-3 sm:text-xs"
                    : isStudio
                      ? "gap-1.5 rounded-full px-2 py-2 text-[11px] sm:px-4 sm:text-xs"
                      : isPro
                        ? "gap-1.5 rounded-xl px-2 py-2.5 text-xs font-bold sm:px-4"
                        : "gap-1 rounded-xl px-1.5 py-1.5 text-[11px] sm:px-3 sm:text-xs"
                } ${
                  active
                    ? isPro
                      ? "border-blue-500 bg-blue-600 text-white shadow-sm"
                      : "border-cyan-400/50 bg-cyan-500/20 text-cyan-400"
                    : "hub-glass-subtle opacity-80 hover:opacity-100"
                }`}
              >
                <Icon className={isTouch ? "h-4.5 w-4.5 shrink-0" : "h-3.5 w-3.5 shrink-0"} />
                <span className="truncate">{t.label}</span>
              </button>
            );
          })}
        </nav>
      </header>

      {/* Main Content */}
      <main className="cipherone-safe-bottom relative z-10 flex-1 overflow-y-auto px-4 py-4">
        <div className="mx-auto max-w-4xl space-y-4">
          {error && (
            <div className="flex items-start gap-2 rounded-2xl border border-rose-500/40 bg-rose-500/15 px-4 py-3 text-xs text-rose-300">
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
              <span className="break-words">{error}</span>
            </div>
          )}
          {notice && (
            <div className="flex items-start gap-2 rounded-2xl border border-emerald-500/40 bg-emerald-500/15 px-4 py-3 text-xs text-emerald-300">
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
              <span className="break-all">{notice}</span>
            </div>
          )}

          {/* TAB 1: IDENTITIES */}
          {tab === "identities" && (
            <div className="space-y-4">
              {/* Create Identity Card */}
              <form
                onSubmit={(e) => void handleCreateIdentity(e)}
                className="hub-glass-card space-y-3 rounded-3xl p-5"
              >
                <div className="flex items-center gap-2">
                  <Plus className="h-4 w-4 hub-accent-text" />
                  <h2 className="text-sm font-bold">
                    Nueva Identidad Híbrida Post-Cuántica (Ed25519 + ML-DSA-87 · Argon2id)
                  </h2>
                </div>
                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
                  <input
                    type="text"
                    placeholder="Nombre (ej. Personal Principal)"
                    value={newLabel}
                    onChange={(e) => setNewLabel(e.target.value)}
                    className="hub-glass-subtle rounded-xl px-3 py-2 text-xs outline-none focus:border-cyan-400"
                  />
                  <input
                    type="password"
                    placeholder="Frase de protección (mín. 12)"
                    value={newPass}
                    onChange={(e) => setNewPass(e.target.value)}
                    className="hub-glass-subtle rounded-xl px-3 py-2 text-xs outline-none focus:border-cyan-400"
                  />
                  <input
                    type="password"
                    placeholder="Confirmar frase"
                    value={newPassConfirm}
                    onChange={(e) => setNewPassConfirm(e.target.value)}
                    className="hub-glass-subtle rounded-xl px-3 py-2 text-xs outline-none focus:border-cyan-400"
                  />
                </div>
                <button
                  type="submit"
                  disabled={busy}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-amber-500 via-orange-500 to-cyan-500 px-4 py-2 text-xs font-bold text-white shadow-lg transition hover:brightness-110 active:scale-95 disabled:opacity-50"
                >
                  <KeyRound className="h-3.5 w-3.5" />
                  <span>{busy ? "Derivando Argon2id…" : "Generar Par de Llaves Ed25519"}</span>
                </button>
              </form>

              {/* Saved Identities List */}
              <div className="space-y-2.5">
                {identities.length === 0 ? (
                  <div className="hub-glass-card rounded-3xl p-6 text-center text-xs hub-muted">
                    Aún no tienes identidades Ed25519. Crea una arriba para firmar mensajes y archivos offline.
                  </div>
                ) : (
                  identities.map((item) => (
                    <div
                      key={item.id}
                      className="hub-glass-card space-y-3 rounded-3xl p-4 sm:p-5"
                    >
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div>
                          <div className="flex items-center gap-2">
                            <span className="text-sm font-bold">{item.label}</span>
                            <span
                              className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-bold ${
                                item.unlocked
                                  ? "border-emerald-400/40 bg-emerald-500/15 text-emerald-400"
                                  : "hub-glass-subtle hub-muted"
                              }`}
                            >
                              {item.unlocked ? "UNLOCKED" : "LOCKED"}
                            </span>
                          </div>
                          <div className="mt-1 font-mono text-xs hub-accent-text">
                            {item.fingerprint}
                          </div>
                        </div>

                        <div className="flex flex-wrap items-center gap-1.5">
                          {item.unlocked ? (
                            <button
                              type="button"
                              onClick={() => void handleLockIdentity(item.id)}
                              className="hub-glass-pill inline-flex items-center gap-1 rounded-xl px-2.5 py-1.5 text-[11px] font-semibold"
                            >
                              <Lock className="h-3 w-3" />
                              Bloquear
                            </button>
                          ) : (
                            <button
                              type="button"
                              onClick={() => {
                                setUnlockTargetId(item.id);
                                setUnlockPass("");
                              }}
                              className="inline-flex items-center gap-1 rounded-xl border border-cyan-400/40 bg-cyan-500/20 px-2.5 py-1.5 text-[11px] font-semibold text-cyan-400"
                            >
                              <Unlock className="h-3 w-3" />
                              Desbloquear
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => void handleShowQr(item)}
                            className="hub-glass-pill inline-flex items-center gap-1 rounded-xl px-2.5 py-1.5 text-[11px] font-semibold"
                            title="Ver QR de llave pública"
                          >
                            <QrCode className="h-3.5 w-3.5" />
                            QR
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleCopy(item.public_key_b64, `pub-${item.id}`)}
                            className="hub-glass-pill inline-flex items-center gap-1 rounded-xl px-2.5 py-1.5 text-[11px] font-semibold"
                          >
                            {copiedKey === `pub-${item.id}` ? (
                              <Check className="h-3 w-3 text-emerald-400" />
                            ) : (
                              <Copy className="h-3 w-3" />
                            )}
                            PubKey
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleDeleteIdentity(item)}
                            className="rounded-xl border border-rose-500/35 bg-rose-500/15 p-1.5 text-rose-400"
                            aria-label="Eliminar identidad"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </div>

                      <div className="hub-glass-subtle space-y-1 break-all rounded-xl px-3 py-2 font-mono text-[10px] hub-muted">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span
                            className={`rounded-full px-2 py-0.5 text-[9px] font-bold ${
                              item.post_quantum
                                ? "bg-emerald-500/20 text-emerald-300"
                                : "bg-amber-500/20 text-amber-300"
                            }`}
                          >
                            {item.post_quantum
                              ? "CNSA 2.0 · Ed25519 + ML-DSA-87 (FIPS 204)"
                              : "Legacy · Ed25519 (Clásica)"}
                          </span>
                        </div>
                        <div>Ed25519 Public Key: {item.public_key_b64}</div>
                        {item.pq_public_key_b64 && (
                          <div>
                            ML-DSA-87 Public Key (2,592 B): {item.pq_public_key_b64.slice(0, 64)}…
                          </div>
                        )}
                      </div>

                      {unlockTargetId === item.id && (
                        <form
                          onSubmit={(e) => void handleUnlockIdentity(e)}
                          className="flex flex-wrap gap-2 pt-1"
                        >
                          <input
                            type="password"
                            autoFocus
                            placeholder="Frase de protección de esta llave"
                            value={unlockPass}
                            onChange={(e) => setUnlockPass(e.target.value)}
                            className="hub-glass-subtle min-w-[200px] flex-1 rounded-xl px-3 py-2 text-xs outline-none focus:border-cyan-400"
                          />
                          <button
                            type="submit"
                            disabled={busy}
                            className="rounded-xl bg-cyan-500 px-4 py-2 text-xs font-bold text-slate-950"
                          >
                            {busy ? "Verificando…" : "Abrir"}
                          </button>
                          <button
                            type="button"
                            onClick={() => setUnlockTargetId(null)}
                            className="hub-glass-pill rounded-xl px-3 py-2 text-xs"
                          >
                            Cancelar
                          </button>
                        </form>
                      )}
                    </div>
                  ))
                )}
              </div>
            </div>
          )}

          {/* TAB 2: SIGN & VERIFY MESSAGES */}
          {tab === "messages" && (
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              {/* Sign Message */}
              <section className="hub-glass-card space-y-3 rounded-3xl p-5">
                <h2 className="flex items-center gap-2 text-sm font-bold">
                  <PenTool className="h-4 w-4 hub-accent-text" />
                  Firmar Mensaje (Ed25519)
                </h2>
                <select
                  value={selectedId}
                  onChange={(e) => setSelectedId(e.target.value)}
                  className="hub-glass-subtle w-full rounded-xl px-3 py-2 text-xs outline-none"
                >
                  {unlockedIdentities.length === 0 ? (
                    <option value="">-- Desbloquea una identidad primero --</option>
                  ) : (
                    unlockedIdentities.map((i) => (
                      <option key={i.id} value={i.id} className="bg-slate-900 text-white">
                        {i.label} ({i.fingerprint})
                      </option>
                    ))
                  )}
                </select>
                <textarea
                  rows={5}
                  placeholder="Escribe el mensaje, acuerdo o anuncio que deseas firmar..."
                  value={msgInput}
                  onChange={(e) => setMsgInput(e.target.value)}
                  className="hub-glass-subtle w-full rounded-2xl p-3 text-xs outline-none focus:border-cyan-400"
                />
                <button
                  type="button"
                  disabled={busy || unlockedIdentities.length === 0}
                  onClick={() => void handleSignMessage()}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-4 py-2 text-xs font-bold text-white shadow transition active:scale-95 disabled:opacity-50"
                >
                  <FileSignature className="h-3.5 w-3.5" />
                  Firmar Bloque
                </button>

                {signedArmor && (
                  <div className="space-y-2 pt-2">
                    <div className="flex items-center justify-between">
                      <span className="text-[11px] font-semibold">Bloque Firmado ASCII</span>
                      <button
                        type="button"
                        onClick={() => void handleCopy(signedArmor, "armor")}
                        className="hub-glass-pill inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-[11px] font-semibold"
                      >
                        {copiedKey === "armor" ? (
                          <Check className="h-3 w-3 text-emerald-400" />
                        ) : (
                          <Copy className="h-3 w-3" />
                        )}
                        Copiar
                      </button>
                    </div>
                    <pre className="hub-glass-subtle max-h-56 overflow-auto rounded-2xl p-3 font-mono text-[10px] whitespace-pre-wrap break-all">
                      {signedArmor}
                    </pre>
                  </div>
                )}
              </section>

              {/* Verify Message */}
              <section className="hub-glass-card space-y-3 rounded-3xl p-5">
                <h2 className="flex items-center gap-2 text-sm font-bold">
                  <ShieldCheck className="h-4 w-4 text-emerald-400" />
                  Verificar Mensaje Firmado
                </h2>
                <textarea
                  rows={6}
                  placeholder="Pega aquí un bloque -----BEGIN CIPHERSIGN SIGNED MESSAGE----- ..."
                  value={verifyArmorInput}
                  onChange={(e) => setVerifyArmorInput(e.target.value)}
                  className="hub-glass-subtle w-full rounded-2xl p-3 font-mono text-[11px] outline-none focus:border-cyan-400"
                />
                <input
                  type="text"
                  placeholder="Llave pública esperada (Base64, opcional para validar firmante exacto)"
                  value={verifyExpectedPub}
                  onChange={(e) => setVerifyExpectedPub(e.target.value)}
                  className="hub-glass-subtle w-full rounded-xl px-3 py-2 font-mono text-[11px] outline-none focus:border-cyan-400"
                />
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleVerifyMessage()}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-emerald-500 to-teal-600 px-4 py-2 text-xs font-bold text-white shadow transition active:scale-95"
                >
                  <FileCheck2 className="h-3.5 w-3.5" />
                  Verificar Autenticidad
                </button>

                {msgVerifyResult && (
                  <div
                    className={`space-y-1.5 rounded-2xl border p-4 text-xs ${
                      msgVerifyResult.valid
                        ? "border-emerald-400/45 bg-emerald-500/15 text-emerald-300"
                        : "border-rose-400/45 bg-rose-500/15 text-rose-300"
                    }`}
                  >
                    <div className="font-bold">{msgVerifyResult.reason}</div>
                    <div className="font-mono text-[10px] opacity-90">
                      Firmante: {msgVerifyResult.signer_label || "N/A"} · {msgVerifyResult.fingerprint}
                    </div>
                    <div className="font-mono text-[10px] opacity-80">
                      Fecha UTC: {msgVerifyResult.timestamp_utc}
                    </div>
                  </div>
                )}
              </section>
            </div>
          )}

          {/* TAB 3: SIGN & VERIFY FILES (.csig) */}
          {tab === "files" && (
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              <section className="hub-glass-card space-y-3 rounded-3xl p-5">
                <h2 className="flex items-center gap-2 text-sm font-bold">
                  <FileSignature className="h-4 w-4 hub-accent-text" />
                  Firmar Archivo (.csig)
                </h2>
                <p className="hub-muted text-xs">
                  Firma cualquier archivo (PDF, ZIP, KDBX, contrato) con Ed25519 + SHA-256 + BLAKE3.
                  En iOS se guarda directo en <strong>Archivos → CipherOne → CipherSign</strong>.
                </p>
                <select
                  value={selectedId}
                  onChange={(e) => setSelectedId(e.target.value)}
                  className="hub-glass-subtle w-full rounded-xl px-3 py-2 text-xs outline-none"
                >
                  {unlockedIdentities.length === 0 ? (
                    <option value="">-- Desbloquea una identidad primero --</option>
                  ) : (
                    unlockedIdentities.map((i) => (
                      <option key={i.id} value={i.id} className="bg-slate-900 text-white">
                        {i.label} ({i.fingerprint})
                      </option>
                    ))
                  )}
                </select>
                <div className="flex gap-2">
                  <input
                    type="text"
                    readOnly
                    value={signFilePath}
                    placeholder="Selecciona archivo..."
                    className="hub-glass-subtle flex-1 truncate rounded-xl px-3 py-2 font-mono text-[11px]"
                  />
                  <button
                    type="button"
                    onClick={async () => {
                      const p = await pickSingleFile("Seleccionar archivo a firmar");
                      if (p) setSignFilePath(p);
                    }}
                    className="hub-glass-pill shrink-0 rounded-xl px-3 py-2 text-xs font-semibold"
                  >
                    Elegir
                  </button>
                </div>
                <button
                  type="button"
                  disabled={busy || !signFilePath || unlockedIdentities.length === 0}
                  onClick={() => void handleSignFile()}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-amber-500 to-cyan-500 px-4 py-2 text-xs font-bold text-white shadow disabled:opacity-50"
                >
                  <FileSignature className="h-3.5 w-3.5" />
                  {busy ? "Firmando…" : "Firmar y Guardar .csig"}
                </button>
                {signedFileOut && (
                  <div className="hub-glass-subtle space-y-1 rounded-2xl p-3 font-mono text-[10px]">
                    <div className="text-emerald-400">Guardado: {signedFileOut.sig_path}</div>
                    <div className="break-all">SHA-256: {signedFileOut.signature.sha256_hex}</div>
                    <div className="break-all">BLAKE3: {signedFileOut.signature.blake3_hex}</div>
                  </div>
                )}
              </section>

              <section className="hub-glass-card space-y-3 rounded-3xl p-5">
                <h2 className="flex items-center gap-2 text-sm font-bold">
                  <FileCheck2 className="h-4 w-4 text-emerald-400" />
                  Verificar Archivo + .csig
                </h2>
                <div className="flex gap-2">
                  <input
                    type="text"
                    readOnly
                    value={verifyFilePath}
                    placeholder="Archivo original..."
                    className="hub-glass-subtle flex-1 truncate rounded-xl px-3 py-2 font-mono text-[11px]"
                  />
                  <button
                    type="button"
                    onClick={async () => {
                      const p = await pickSingleFile("Archivo original a verificar");
                      if (p) setVerifyFilePath(p);
                    }}
                    className="hub-glass-pill shrink-0 rounded-xl px-3 py-2 text-xs font-semibold"
                  >
                    Archivo
                  </button>
                </div>
                <div className="flex gap-2">
                  <input
                    type="text"
                    readOnly
                    value={verifySigPath}
                    placeholder="Archivo de firma (.csig)..."
                    className="hub-glass-subtle flex-1 truncate rounded-xl px-3 py-2 font-mono text-[11px]"
                  />
                  <button
                    type="button"
                    onClick={async () => {
                      const p = await pickSingleFile("Archivo de firma .csig");
                      if (p) setVerifySigPath(p);
                    }}
                    className="hub-glass-pill shrink-0 rounded-xl px-3 py-2 text-xs font-semibold"
                  >
                    .csig
                  </button>
                </div>
                <input
                  type="text"
                  placeholder="Llave pública esperada (Base64, opcional)"
                  value={verifyFileExpectedPub}
                  onChange={(e) => setVerifyFileExpectedPub(e.target.value)}
                  className="hub-glass-subtle w-full rounded-xl px-3 py-2 font-mono text-[11px]"
                />
                <button
                  type="button"
                  disabled={busy || !verifyFilePath || !verifySigPath}
                  onClick={() => void handleVerifyFile()}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-emerald-500 to-teal-600 px-4 py-2 text-xs font-bold text-white shadow disabled:opacity-50"
                >
                  <ShieldCheck className="h-3.5 w-3.5" />
                  {busy ? "Verificando…" : "Verificar Integridad y Firma"}
                </button>

                {fileVerifyResult && (
                  <div
                    className={`space-y-1 rounded-2xl border p-4 text-xs ${
                      fileVerifyResult.valid
                        ? "border-emerald-400/45 bg-emerald-500/15 text-emerald-300"
                        : "border-rose-400/45 bg-rose-500/15 text-rose-300"
                    }`}
                  >
                    <div className="font-bold">{fileVerifyResult.reason}</div>
                    <div className="font-mono text-[10px]">
                      Firmante: {fileVerifyResult.signer_label} · {fileVerifyResult.fingerprint}
                    </div>
                    <div className="font-mono text-[10px]">
                      Tamaño: {formatBytes(fileVerifyResult.file_size)} · {fileVerifyResult.timestamp_utc}
                    </div>
                  </div>
                )}
              </section>
            </div>
          )}

          {/* TAB 4: HASHES & SHA256SUMS */}
          {tab === "hashes" && (
            <section className="hub-glass-card space-y-4 rounded-3xl p-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="flex items-center gap-2 text-sm font-bold">
                    <Hash className="h-4 w-4 hub-accent-text" />
                    Verificador Streaming de Hashes (SHA-256 · SHA-512 · BLAKE3)
                  </h2>
                  <p className="hub-muted text-xs">
                    Calcula hashes en chunks de 64 KiB sin cargar archivos grandes en RAM y compara contra{" "}
                    <code>SHA256SUMS.txt</code>.
                  </p>
                </div>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleHashFile()}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-cyan-500 to-indigo-600 px-4 py-2 text-xs font-bold text-white shadow"
                >
                  <Hash className="h-3.5 w-3.5" />
                  {busy ? "Calculando…" : "Elegir Archivo"}
                </button>
              </div>

              {hashFilePath && (
                <div className="hub-glass-subtle truncate rounded-xl px-3 py-2 font-mono text-[11px]">
                  {hashFilePath} {hashReport ? `(${formatBytes(hashReport.file_size)})` : ""}
                </div>
              )}

              {hashReport && (
                <div className="space-y-2">
                  {(
                    [
                      { label: "SHA-256", val: hashReport.sha256_hex },
                      { label: "BLAKE3", val: hashReport.blake3_hex },
                      { label: "SHA-512", val: hashReport.sha512_hex },
                    ] as const
                  ).map((row) => (
                    <div
                      key={row.label}
                      className="hub-glass-subtle flex items-start justify-between gap-2 rounded-2xl p-3"
                    >
                      <div className="min-w-0">
                        <div className="text-[10px] font-bold uppercase tracking-wider hub-accent-text">
                          {row.label}
                        </div>
                        <div className="mt-0.5 break-all font-mono text-[11px]">{row.val}</div>
                      </div>
                      <button
                        type="button"
                        onClick={() => void handleCopy(row.val, row.label)}
                        className="hub-glass-pill shrink-0 rounded-lg p-1.5"
                      >
                        {copiedKey === row.label ? (
                          <Check className="h-3.5 w-3.5 text-emerald-400" />
                        ) : (
                          <Copy className="h-3.5 w-3.5" />
                        )}
                      </button>
                    </div>
                  ))}
                </div>
              )}

              <div className="space-y-2 border-t border-white/10 pt-3">
                <label className="text-xs font-semibold">
                  Comparar contra SHA256SUMS.txt o hash SHA-256 esperado
                </label>
                <textarea
                  rows={3}
                  placeholder="Pega un hash SHA-256 de 64 caracteres o el contenido completo de SHA256SUMS.txt..."
                  value={manifestText}
                  onChange={(e) => setManifestText(e.target.value)}
                  className="hub-glass-subtle w-full rounded-2xl p-3 font-mono text-[11px] outline-none"
                />
                <button
                  type="button"
                  disabled={busy || !hashFilePath || !manifestText.trim()}
                  onClick={() => void handleVerifyChecksums()}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-500 px-4 py-2 text-xs font-bold text-slate-950 disabled:opacity-50"
                >
                  <ShieldCheck className="h-3.5 w-3.5" />
                  Verificar Checksum
                </button>
                {checksumMatch && (
                  <div
                    className={`rounded-2xl border p-3.5 text-xs ${
                      checksumMatch.matched
                        ? "border-emerald-400/45 bg-emerald-500/15 text-emerald-300"
                        : "border-rose-400/45 bg-rose-500/15 text-rose-300"
                    }`}
                  >
                    <div className="font-bold">{checksumMatch.reason}</div>
                  </div>
                )}
              </div>
            </section>
          )}

          {/* TAB 5: SETTINGS (INDEPENDENT UI LAYOUT + THEMES + FACE ID LOCK) */}
          {tab === "settings" && (
            <div className="space-y-4">
              {onChangeUiLayout && (
                <section className="hub-glass-card space-y-3 rounded-3xl p-5">
                  <UiLayoutPicker
                    value={uiLayoutChoice}
                    hubLayout={hubUiLayout}
                    allowInherit
                    title="Interfaz de CipherSign (UI Independiente)"
                    subtitle="Personaliza botones grandes, vista clara estilo Bitwarden o Neo Studio solo para CipherSign sin tocar tu UI Base."
                    onChange={onChangeUiLayout}
                    surface="hub"
                  />
                </section>
              )}

              <section className="hub-glass-card space-y-3 rounded-3xl p-5">
                <h2 className="text-sm font-bold">Temas iOS Liquid Glass (Light &amp; Dark)</h2>
                <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3">
                  {HUB_THEMES.map((t) => (
                    <button
                      key={t.id}
                      type="button"
                      onClick={() => changeTheme(t.id)}
                      className={`rounded-2xl border p-3 text-left transition ${
                        theme === t.id
                          ? "border-cyan-400 bg-cyan-500/15"
                          : "hub-glass-subtle"
                      }`}
                    >
                      <div className="text-xs font-bold">{t.name}</div>
                      <div className="hub-muted mt-0.5 text-[10px]">{t.subtitle}</div>
                    </button>
                  ))}
                </div>
              </section>

              {onToggleBiometricGate && (
                <section className="hub-glass-card space-y-3 rounded-3xl p-5">
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <h2 className="flex items-center gap-2 text-sm font-bold">
                        <Fingerprint className="h-4 w-4 hub-accent-text" />
                        Bloqueo de Acceso a CipherSign ({biometricLabel})
                      </h2>
                      <p className="hub-muted mt-1 text-xs">
                        Solicita {biometricLabel} antes de abrir CipherSign desde el Master Hub.
                        Activar o desactivar requiere verificación biométrica.
                      </p>
                    </div>
                    <span className="hub-glass-pill rounded-full px-2.5 py-0.5 font-mono text-[10px] font-bold">
                      {biometricGateEnabled ? "ON" : "OFF"}
                    </span>
                  </div>
                  <div>
                    <button
                      type="button"
                      onClick={async () => {
                        setError(null);
                        setNotice(null);
                        try {
                          const ok = await onToggleBiometricGate(!biometricGateEnabled);
                          if (ok) {
                            setNotice(
                              !biometricGateEnabled
                                ? `Bloqueo con ${biometricLabel} activado para CipherSign.`
                                : `Bloqueo con ${biometricLabel} desactivado.`
                            );
                          }
                        } catch (err) {
                          setError(String(err));
                        }
                      }}
                      className={`inline-flex items-center gap-1.5 rounded-xl border px-4 py-2 text-xs font-bold transition ${
                        biometricGateEnabled
                          ? "border-rose-500/40 bg-rose-500/15 text-rose-300"
                          : "border-cyan-400/45 bg-cyan-500/20 text-cyan-300"
                      }`}
                    >
                      <Lock className="h-3.5 w-3.5" />
                      {biometricGateEnabled
                        ? `Desactivar ${biometricLabel}`
                        : `Activar bloqueo con ${biometricLabel}`}
                    </button>
                  </div>
                </section>
              )}
            </div>
          )}
        </div>
      </main>

      {/* Public Key QR Modal */}
      {qrModal && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4 backdrop-blur-md"
          onClick={() => setQrModal(null)}
        >
          <div
            className="hub-glass-card w-full max-w-sm space-y-4 rounded-3xl p-5 text-center"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between">
              <span className="text-sm font-bold">{qrModal.label}</span>
              <button
                type="button"
                onClick={() => setQrModal(null)}
                className="hub-glass-subtle rounded-full p-1.5"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <img
              src={qrModal.dataUrl}
              alt="QR Llave Pública Ed25519"
              className="mx-auto h-56 w-56 rounded-2xl bg-white p-2 shadow-xl"
            />
            <div className="font-mono text-xs font-bold hub-accent-text">{qrModal.fp}</div>
            <div className="hub-glass-subtle break-all rounded-xl p-2 font-mono text-[10px]">
              {qrModal.pub}
            </div>
          </div>
        </div>
      )}
      {/* Delete Identity Confirmation Modal (iOS WKWebView safe) */}
      {deleteIdentityTarget && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4 backdrop-blur-md"
          onClick={() => setDeleteIdentityTarget(null)}
        >
          <div
            className="hub-glass-card w-full max-w-sm space-y-4 rounded-3xl p-5"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between">
              <span className="text-sm font-bold text-rose-400">Eliminar Identidad Ed25519</span>
              <button
                type="button"
                onClick={() => setDeleteIdentityTarget(null)}
                className="hub-glass-subtle rounded-full p-1.5"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <p className="text-xs leading-relaxed opacity-85">
              ¿Eliminar permanentemente la llave{" "}
              <strong>{deleteIdentityTarget.label}</strong> (
              <code className="font-mono">{deleteIdentityTarget.fingerprint}</code>)? El archivo
              cifrado será sobrescrito con ceros antes de borrarse.
            </p>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setDeleteIdentityTarget(null)}
                className="hub-glass-pill rounded-xl px-3.5 py-2 text-xs font-semibold"
              >
                Cancelar
              </button>
              <button
                type="button"
                onClick={() => void confirmDeleteIdentity()}
                className="rounded-xl border border-rose-500/50 bg-rose-500/20 px-3.5 py-2 text-xs font-bold text-rose-300"
              >
                Eliminar definitivamente
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default CipherSignApp;
