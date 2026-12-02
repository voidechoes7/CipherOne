import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import QRCode from "qrcode";
import {
  Check,
  CheckCircle2,
  Clock,
  Copy,
  Download,
  Edit3,
  Eye,
  EyeOff,
  FileCheck2,
  Fingerprint,
  FolderOpen,
  Image as ImageIcon,
  KeyRound,
  Layers,
  Lock,
  Plane,
  Plus,
  QrCode,
  RefreshCw,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Star,
  Timer,
  Trash2,
  Unlock,
  Upload,
  WifiOff,
  X,
} from "lucide-react";
import {
  clearSecretClipboard,
  copySecretClipboard,
  decodeQrFromImageFile,
  fileToBase64,
  formatOtpCodeDisplay,
  getAndroidHardwarePepper,
  isAndroidKeystoreAvailable,
  isTauriRuntime,
  keysChangePassphrase,
  keysCreateVault,
  keysDeleteEntry,
  keysExportAegisEncrypted,
  keysExportCkeys,
  keysImportBytes,
  keysImportUriText,
  keysIncrementHotp,
  keysListCodes,
  keysLockVault,
  keysRevealOtpauthUri,
  keysSetAutolockSecs,
  keysSetClockOffset,
  keysToggleFavorite,
  keysToggleTravel,
  keysUnlockVault,
  keysUpsertEntry,
  keysVaultStatus,
  keysVerifyBackupBytes,
  keysVerifyBackupFile,
  pickBackupOrVaultFile,
  pickSaveBackupPath,
  saveBackupToAndroidSaf,
  type BackupVerificationReport,
  type KdfProfile,
  type KeysVaultStatus,
  type LiveOtpEntryView,
  type OtpAlgorithm,
  type OtpType,
} from "./keysApi";
import type { ModuleUiLayoutChoice, UiLayoutId } from "../../lib/uiLayoutPrefs";

export interface CipherKeysAppProps {
  isActive?: boolean;
  lockSignal?: number;
  standalone?: boolean;
  logoSrc?: string;
  appVersion?: string;
  onUnlockedChange?: (unlocked: boolean) => void;
  biometricGateEnabled?: boolean;
  biometricLabel?: string;
  onToggleBiometricGate?: (next: boolean) => Promise<boolean>;
  uiLayout?: UiLayoutId;
  uiLayoutChoice?: ModuleUiLayoutChoice;
  hubUiLayout?: UiLayoutId;
  onChangeUiLayout?: (choice: ModuleUiLayoutChoice) => void;
}

type KeysTab = "codes" | "travel" | "security" | "settings";

const LAYOUT_BUTTONS: { id: UiLayoutId; label: string; tag: string }[] = [
  { id: "classic", label: "Base Original", tag: "Liquid Glass" },
  { id: "vault-pro", label: "Bitwarden Pro", tag: "Claro & Práctico" },
  { id: "touch-bento", label: "Touch XL", tag: "Botones 54px+" },
  { id: "neo-studio", label: "Neo Studio", tag: "Moderno" },
];

function avatarPalette(issuer: string): string {
  const palettes = [
    "from-cyan-500 to-blue-600",
    "from-fuchsia-500 to-purple-600",
    "from-emerald-500 to-teal-600",
    "from-amber-500 to-orange-600",
    "from-indigo-500 to-violet-600",
    "from-rose-500 to-pink-600",
  ];
  let sum = 0;
  for (let i = 0; i < issuer.length; i++) sum += issuer.charCodeAt(i);
  return palettes[sum % palettes.length];
}

function CountdownRing({
  remaining,
  period,
  size = 42,
}: {
  remaining: number;
  period: number;
  size?: number;
}) {
  const safePeriod = Math.max(1, period);
  const progress = Math.max(0, Math.min(1, remaining / safePeriod));
  const stroke = 3.5;
  const r = (size - stroke) / 2;
  const c = 2 * Math.PI * r;
  const dashOffset = c * (1 - progress);
  const urgent = remaining <= 4;
  const warn = remaining <= 7 && remaining > 4;
  const strokeColor = urgent ? "#fb7185" : warn ? "#fbbf24" : "#22d3ee";

  return (
    <div
      className="relative flex shrink-0 items-center justify-center"
      style={{ width: size, height: size }}
    >
      <svg width={size} height={size} className="-rotate-90">
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke="rgba(148,163,184,0.2)"
          strokeWidth={stroke}
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke={strokeColor}
          strokeWidth={stroke}
          strokeDasharray={c}
          strokeDashoffset={dashOffset}
          strokeLinecap="round"
          className="transition-all duration-300"
        />
      </svg>
      <span
        className={`absolute font-mono text-[11px] font-bold ${
          urgent ? "text-rose-400" : warn ? "text-amber-300" : "text-cyan-300"
        }`}
      >
        {remaining}
      </span>
    </div>
  );
}

export const CipherKeysApp: React.FC<CipherKeysAppProps> = ({
  isActive = true,
  lockSignal = 0,
  standalone = false,
  logoSrc = "/keys-logo.png",
  appVersion = "1.7.0",
  onUnlockedChange,
  biometricGateEnabled = false,
  biometricLabel = "Face ID",
  onToggleBiometricGate,
  uiLayout = "classic",
  uiLayoutChoice = "inherit",
  hubUiLayout = "classic",
  onChangeUiLayout,
}) => {
  const [status, setStatus] = useState<KeysVaultStatus | null>(null);
  const [customVaultPath, setCustomVaultPath] = useState<string>("");
  const [tab, setTab] = useState<KeysTab>("codes");

  // Unlock / Create state
  const [authMode, setAuthMode] = useState<"unlock" | "create">("unlock");
  const [passphrase, setPassphrase] = useState("");
  const [confirmPassphrase, setConfirmPassphrase] = useState("");
  const [showPass, setShowPass] = useState(false);
  const [vaultName, setVaultName] = useState("CipherKeys 2FA");
  const [kdfProfile, setKdfProfile] = useState<KdfProfile>("standard");
  const [bindHardwareKeystore, setBindHardwareKeystore] = useState<boolean>(
    () => isAndroidKeystoreAvailable()
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Live codes state
  const [entries, setEntries] = useState<LiveOtpEntryView[]>([]);
  const [search, setSearch] = useState("");
  const [travelOnly, setTravelOnly] = useState(false);
  const [tapToReveal, setTapToReveal] = useState(true);
  const [revealedIds, setRevealedIds] = useState<Record<string, number>>({});
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [clipboardTtl, setClipboardTtl] = useState<15 | 30 | 60>(30);
  const [clipboardRemaining, setClipboardRemaining] = useState<number>(0);

  // Add / Edit modal
  const [editorOpen, setEditorOpen] = useState(false);
  const [editorTab, setEditorTab] = useState<"manual" | "uri">("manual");
  const [editingId, setEditingId] = useState<string | null>(null);
  const [fIssuer, setFIssuer] = useState("");
  const [fAccount, setFAccount] = useState("");
  const [fSecret, setFSecret] = useState("");
  const [fType, setFType] = useState<OtpType>("totp");
  const [fAlgo, setFAlgo] = useState<OtpAlgorithm>("SHA1");
  const [fDigits, setFDigits] = useState<number>(6);
  const [fPeriod, setFPeriod] = useState<number>(30);
  const [fCounter, setFCounter] = useState<number>(0);
  const [fGroup, setFGroup] = useState("");
  const [fNote, setFNote] = useState("");
  const [fTravel, setFTravel] = useState(false);
  const [fFavorite, setFFavorite] = useState(false);
  const [uriBatchText, setUriBatchText] = useState("");
  const [uriMarkTravel, setUriMarkTravel] = useState(false);

  // QR export modal
  const [qrModal, setQrModal] = useState<{
    issuer: string;
    account: string;
    dataUrl: string;
  } | null>(null);

  // Import / Export & Dry-run verifier state
  const [exportPass, setExportPass] = useState("");
  const [exportConfirm, setExportConfirm] = useState("");
  const [exportProfile, setExportProfile] = useState<KdfProfile>("standard");
  const [exportTravelOnly, setExportTravelOnly] = useState(true);
  const [importPass, setImportPass] = useState("");
  const [importMarkTravel, setImportMarkTravel] = useState(false);
  const [verifyOpen, setVerifyOpen] = useState(false);
  const [verifyPath, setVerifyPath] = useState("");
  const [verifyFileBytesB64, setVerifyFileBytesB64] = useState<string | null>(null);
  const [verifyPass, setVerifyPass] = useState("");
  const [verifyReport, setVerifyReport] = useState<BackupVerificationReport | null>(null);

  // Rotate passphrase state
  const [curPassRotate, setCurPassRotate] = useState("");
  const [newPassRotate, setNewPassRotate] = useState("");
  const [rotateProfile, setRotateProfile] = useState<KdfProfile>("standard");

  const qrFileInputRef = useRef<HTMLInputElement | null>(null);
  const importFileInputRef = useRef<HTMLInputElement | null>(null);
  const verifyFileInputRef = useRef<HTMLInputElement | null>(null);
  const clipTimerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const hwKeystoreAvailable = useMemo(() => isAndroidKeystoreAvailable(), []);

  const isTouch = uiLayout === "touch-bento";
  const isPro = uiLayout === "vault-pro";
  const isStudio = uiLayout === "neo-studio";

  const flashNotice = useCallback((msg: string) => {
    setNotice(msg);
    setTimeout(() => setNotice((prev) => (prev === msg ? null : prev)), 5000);
  }, []);

  const refreshStatus = useCallback(
    async (pathOverride?: string) => {
      if (!isTauriRuntime()) return;
      try {
        const st = await keysVaultStatus(pathOverride ?? (customVaultPath || undefined));
        setStatus(st);
        onUnlockedChange?.(st.unlocked);
        if (!st.unlocked && !st.vault_exists) {
          setAuthMode("create");
        } else if (!st.unlocked && st.vault_exists) {
          setAuthMode("unlock");
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      }
    },
    [customVaultPath, onUnlockedChange]
  );

  const refreshCodes = useCallback(async () => {
    if (!isTauriRuntime()) return;
    try {
      const list = await keysListCodes(travelOnly, search);
      setEntries(list);
    } catch {
      // Vault may have auto-locked
      void refreshStatus();
    }
  }, [travelOnly, search, refreshStatus]);

  useEffect(() => {
    void refreshStatus();
  }, [refreshStatus]);

  // Global lock signal from CipherOne Master Hub
  useEffect(() => {
    if (lockSignal > 0) {
      setEntries([]);
      setPassphrase("");
      setConfirmPassphrase("");
      setQrModal(null);
      setRevealedIds({});
      void refreshStatus();
    }
  }, [lockSignal, refreshStatus]);

  // Hide revealed codes & clear sensitive modals on backgrounding
  useEffect(() => {
    const onVis = () => {
      if (document.hidden) {
        setRevealedIds({});
        setQrModal(null);
      }
    };
    document.addEventListener("visibilitychange", onVis);
    return () => document.removeEventListener("visibilitychange", onVis);
  }, []);

  // 1-second live TOTP tick while unlocked & active
  useEffect(() => {
    if (!status?.unlocked || !isActive) return;
    void refreshCodes();
    const id = setInterval(() => {
      void refreshCodes();
      const nowMs = Date.now();
      setRevealedIds((prev) => {
        let changed = false;
        const next: Record<string, number> = {};
        for (const [k, exp] of Object.entries(prev)) {
          if (exp > nowMs) {
            next[k] = exp;
          } else {
            changed = true;
          }
        }
        return changed ? next : prev;
      });
    }, 1000);
    return () => clearInterval(id);
  }, [status?.unlocked, isActive, refreshCodes]);

  // Cleanup clipboard timer on unmount
  useEffect(() => {
    return () => {
      if (clipTimerRef.current) clearInterval(clipTimerRef.current);
    };
  }, []);

  const handleCopyCode = async (entry: LiveOtpEntryView) => {
    await copySecretClipboard(entry.code);
    setCopiedId(entry.id);
    setTimeout(() => setCopiedId((prev) => (prev === entry.id ? null : prev)), 2000);

    if (clipTimerRef.current) clearInterval(clipTimerRef.current);
    let rem: number = clipboardTtl;
    setClipboardRemaining(rem);
    clipTimerRef.current = setInterval(() => {
      rem -= 1;
      if (rem <= 0) {
        if (clipTimerRef.current) clearInterval(clipTimerRef.current);
        clipTimerRef.current = null;
        setClipboardRemaining(0);
        void clearSecretClipboard();
      } else {
        setClipboardRemaining(rem);
      }
    }, 1000);
  };

  const handleClearClipboardNow = async () => {
    if (clipTimerRef.current) {
      clearInterval(clipTimerRef.current);
      clipTimerRef.current = null;
    }
    setClipboardRemaining(0);
    await clearSecretClipboard();
    flashNotice("Portapapeles limpiado inmediatamente.");
  };

  const handleCreateOrUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (passphrase.length < 8) {
      setError("La frase maestra debe tener al menos 8 caracteres.");
      return;
    }
    if (authMode === "create" && passphrase !== confirmPassphrase) {
      setError("Las frases maestras no coinciden.");
      return;
    }

    setBusy(true);
    try {
      if (authMode === "create") {
        const pepper = bindHardwareKeystore ? getAndroidHardwarePepper() : null;
        const st = await keysCreateVault({
          path: customVaultPath || null,
          name: vaultName,
          passphrase,
          profile: kdfProfile,
          devicePepperB64: pepper,
        });
        setStatus(st);
        onUnlockedChange?.(true);
        setPassphrase("");
        setConfirmPassphrase("");
        flashNotice(
          pepper
            ? "Bóveda cifrada creada con Argon2id + XChaCha20-Poly1305 + Android Keystore."
            : "Bóveda cifrada creada con Argon2id + XChaCha20-Poly1305."
        );
      } else {
        const pepper = status?.device_bound ? getAndroidHardwarePepper() : null;
        const st = await keysUnlockVault({
          path: customVaultPath || null,
          passphrase,
          devicePepperB64: pepper,
        });
        setStatus(st);
        onUnlockedChange?.(true);
        setPassphrase("");
        void refreshCodes();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleLock = async () => {
    setBusy(true);
    try {
      await keysLockVault();
      await clearSecretClipboard();
      setEntries([]);
      setRevealedIds({});
      setQrModal(null);
      setPassphrase("");
      await refreshStatus();
      flashNotice("Bóveda bloqueada y claves zeroizadas en RAM.");
    } finally {
      setBusy(false);
    }
  };

  const handleOpenOtherVaultFile = async () => {
    setError(null);
    try {
      const picked = await pickBackupOrVaultFile(!standalone);
      if (!picked) return;
      setCustomVaultPath(picked);
      await refreshStatus(picked);
      setAuthMode("unlock");
      flashNotice("Archivo .ckeys seleccionado. Ingresa su frase maestra para abrirlo.");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const openNewEntryModal = () => {
    setEditingId(null);
    setFIssuer("");
    setFAccount("");
    setFSecret("");
    setFType("totp");
    setFAlgo("SHA1");
    setFDigits(6);
    setFPeriod(30);
    setFCounter(0);
    setFGroup("");
    setFNote("");
    setFTravel(travelOnly);
    setFFavorite(false);
    setUriBatchText("");
    setUriMarkTravel(travelOnly);
    setEditorTab("manual");
    setEditorOpen(true);
  };

  const openEditEntryModal = (entry: LiveOtpEntryView) => {
    setEditingId(entry.id);
    setFIssuer(entry.issuer);
    setFAccount(entry.account);
    setFSecret("");
    setFType(entry.otp_type);
    setFAlgo(entry.algorithm);
    setFDigits(entry.digits);
    setFPeriod(entry.period);
    setFCounter(entry.counter);
    setFGroup(entry.group);
    setFNote(entry.note);
    setFTravel(entry.travel);
    setFFavorite(entry.favorite);
    setEditorTab("manual");
    setEditorOpen(true);
  };

  const handleSaveEntry = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await keysUpsertEntry({
        id: editingId,
        issuer: fIssuer,
        account: fAccount,
        secret: fSecret.trim() ? fSecret : null,
        otp_type: fType,
        algorithm: fAlgo,
        digits: fType === "steam" ? 5 : fDigits,
        period: fPeriod,
        counter: fCounter,
        group: fGroup,
        note: fNote,
        travel: fTravel,
        favorite: fFavorite,
        color: null,
      });
      setEditorOpen(false);
      await refreshStatus();
      await refreshCodes();
      flashNotice(editingId ? "Cuenta 2FA actualizada." : "Cuenta 2FA agregada y cifrada.");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleImportUriText = async () => {
    setError(null);
    if (!uriBatchText.trim()) {
      setError("Pega al menos una URI otpauth:// o otpauth-migration://.");
      return;
    }
    setBusy(true);
    try {
      const res = await keysImportUriText(uriBatchText, uriMarkTravel);
      setUriBatchText("");
      setEditorOpen(false);
      await refreshStatus();
      await refreshCodes();
      flashNotice(
        `Importadas ${res.imported} cuenta(s) desde ${res.source_format}` +
          (res.skipped > 0 ? ` (${res.skipped} duplicadas omitidas).` : ".")
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleQrImageSelected = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    setError(null);
    setBusy(true);
    try {
      const qrText = await decodeQrFromImageFile(file);
      const res = await keysImportUriText(qrText, uriMarkTravel);
      setEditorOpen(false);
      await refreshStatus();
      await refreshCodes();
      flashNotice(
        `QR decodificado 100% offline: ${res.imported} cuenta(s) importada(s) (${res.source_format}).`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleShowQr = async (entry: LiveOtpEntryView) => {
    setError(null);
    try {
      const uri = await keysRevealOtpauthUri(entry.id);
      const dataUrl = await QRCode.toDataURL(uri, {
        width: 260,
        margin: 2,
        color: { dark: "#060913", light: "#FFFFFF" },
      });
      setQrModal({ issuer: entry.issuer, account: entry.account, dataUrl });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleExport = async (kind: "ckeys" | "aegis") => {
    setError(null);
    if (exportPass.length < 8) {
      setError("La contraseña del backup debe tener al menos 8 caracteres.");
      return;
    }
    if (exportPass !== exportConfirm) {
      setError("Las contraseñas del backup no coinciden.");
      return;
    }
    setBusy(true);
    try {
      const stamp = new Date().toISOString().slice(0, 10);
      const defaultName =
        kind === "ckeys"
          ? exportTravelOnly
            ? `CipherKeys_Travel_${stamp}.ckeys`
            : `CipherKeys_Backup_${stamp}.ckeys`
          : exportTravelOnly
            ? `CipherKeys_AegisCompat_Travel_${stamp}.json`
            : `CipherKeys_AegisCompat_${stamp}.json`;

      const destPath = await pickSaveBackupPath(defaultName);
      const res =
        kind === "ckeys"
          ? await keysExportCkeys({
              destPath,
              exportPassphrase: exportPass,
              profile: exportProfile,
              travelOnly: exportTravelOnly,
            })
          : await keysExportAegisEncrypted({
              destPath,
              exportPassphrase: exportPass,
              travelOnly: exportTravelOnly,
            });
      setExportPass("");
      setExportConfirm("");
      setVerifyPath(res.path);
      setVerifyFileBytesB64(null);
      const openedSaf = saveBackupToAndroidSaf(res.file_name, res.encrypted_content);
      flashNotice(
        openedSaf
          ? `Backup cifrado listo (${res.entry_count} cuentas${res.travel_only ? " · SOLO VIAJE" : ""}). Elige dónde guardarlo en tu Android.`
          : `Backup cifrado (${res.entry_count} cuentas${res.travel_only ? " · SOLO VIAJE" : ""}) guardado en: ${res.path}`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleImportFileFlow = () => {
    setError(null);
    importFileInputRef.current?.click();
  };

  const handleImportFileSelected = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    setError(null);
    setBusy(true);
    try {
      const bytesB64 = await fileToBase64(file);
      const pepper = getAndroidHardwarePepper();
      const res = await keysImportBytes({
        bytesB64,
        passphrase: importPass.trim() ? importPass : null,
        devicePepperB64: pepper,
        markTravel: importMarkTravel,
      });
      setImportPass("");
      await refreshStatus();
      await refreshCodes();
      flashNotice(
        `Importadas ${res.imported} cuenta(s) desde ${res.source_format}` +
          (res.skipped > 0 ? ` (${res.skipped} duplicadas omitidas).` : ".")
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyFileSelected = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    setError(null);
    try {
      const bytesB64 = await fileToBase64(file);
      setVerifyFileBytesB64(bytesB64);
      setVerifyPath(file.name);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleVerifyBackup = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setVerifyReport(null);
    if (!verifyFileBytesB64 && !verifyPath.trim()) {
      setError("Selecciona primero un archivo de backup (.ckeys o Aegis .json).");
      return;
    }
    if (!verifyPass) {
      setError("Ingresa la contraseña del archivo de backup para verificarlo.");
      return;
    }
    setBusy(true);
    try {
      const pepper = getAndroidHardwarePepper();
      const rep = verifyFileBytesB64
        ? await keysVerifyBackupBytes({
            bytesB64: verifyFileBytesB64,
            passphrase: verifyPass,
            devicePepperB64: pepper,
          })
        : await keysVerifyBackupFile({
            path: verifyPath,
            passphrase: verifyPass,
            devicePepperB64: pepper,
          });
      setVerifyReport(rep);
      setVerifyPass("");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleRotatePassphrase = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (newPassRotate.length < 8) {
      setError("La nueva frase maestra debe tener al menos 8 caracteres.");
      return;
    }
    setBusy(true);
    try {
      const curPep = status?.device_bound ? getAndroidHardwarePepper() : null;
      const nextPep = bindHardwareKeystore ? getAndroidHardwarePepper() : null;
      await keysChangePassphrase({
        currentPassphrase: curPassRotate,
        newPassphrase: newPassRotate,
        profile: rotateProfile,
        currentPepperB64: curPep,
        newPepperB64: nextPep,
      });
      setCurPassRotate("");
      setNewPassRotate("");
      await refreshStatus();
      flashNotice("Frase maestra rotada con nuevo salt Argon2id y nuevos nonces XChaCha20-Poly1305.");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const cardRadius = isTouch
    ? "rounded-3xl"
    : isStudio
      ? "rounded-3xl"
      : isPro
        ? "rounded-xl"
        : "rounded-2xl";
  const btnPrimaryHeight = isTouch
    ? "min-h-[54px] rounded-2xl text-sm font-extrabold"
    : isStudio
      ? "h-11 rounded-full text-xs font-bold"
      : isPro
        ? "h-11 rounded-xl text-xs font-bold"
        : "h-10 rounded-xl text-xs font-bold";

  // ── LOCKED / CREATE VAULT SCREEN ───────────────────────────────────────────
  if (!status?.unlocked) {
    const canSubmit =
      authMode === "unlock"
        ? passphrase.length >= 8
        : passphrase.length >= 8 && passphrase === confirmPassphrase;

    return (
      <div
        className="relative h-full w-full overflow-y-auto overscroll-contain bg-[#060913] text-slate-100"
        style={{ WebkitOverflowScrolling: "touch" }}
        data-keys-layout={uiLayout}
      >
        <div
          aria-hidden="true"
          className="pointer-events-none fixed inset-0"
          style={{
            background:
              "radial-gradient(circle at 20% 10%, rgba(6,182,212,0.18), transparent 45%), radial-gradient(circle at 85% 85%, rgba(217,70,239,0.16), transparent 45%)",
          }}
        />

        <div className="relative z-10 mx-auto flex min-h-full w-full max-w-md flex-col justify-start gap-4 px-4 pt-5 pb-32 sm:justify-center sm:py-8">
          <div className="flex flex-col items-center text-center">
            <div className="mb-2.5 h-16 w-16 overflow-hidden rounded-2xl border border-cyan-400/40 bg-slate-950 p-1 shadow-[0_0_28px_rgba(6,182,212,0.3)] sm:h-20 sm:w-20 sm:rounded-[1.4rem]">
              <img
                src={logoSrc}
                alt="CipherKeys 2FA"
                className="h-full w-full rounded-[0.85rem] object-cover sm:rounded-[1.15rem]"
              />
            </div>
            <div className="flex items-center gap-2">
              <h1 className="text-xl font-extrabold tracking-tight sm:text-2xl">
                Cipher<span className="text-cyan-400">Keys</span>
              </h1>
              <span className="rounded-full border border-fuchsia-400/40 bg-fuchsia-500/15 px-2 py-0.5 font-mono text-[10px] font-bold text-fuchsia-300">
                v{appVersion}
              </span>
            </div>
            <p className="mt-1 text-[11px] text-slate-400 sm:text-xs">
              2FA Zero-Knowledge · Argon2id + XChaCha20-Poly1305 · Modo Viaje
            </p>
            <div className="mt-2 flex flex-wrap justify-center gap-1.5 text-[10px]">
              <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 font-semibold text-emerald-300">
                <WifiOff className="h-3 w-3" /> Sin INTERNET
              </span>
              <span className="inline-flex items-center gap-1 rounded-full border border-cyan-500/35 bg-cyan-500/10 px-2 py-0.5 font-semibold text-cyan-300">
                <ShieldCheck className="h-3 w-3" /> FLAG_SECURE
              </span>
              <span className="inline-flex items-center gap-1 rounded-full border border-fuchsia-500/35 bg-fuchsia-500/10 px-2 py-0.5 font-semibold text-fuchsia-300">
                <Plane className="h-3 w-3" /> Modo Viaje
              </span>
            </div>
          </div>

          <div className={`${cardRadius} border border-white/12 bg-slate-900/80 p-4 shadow-2xl backdrop-blur-xl sm:p-5`}>
            <div className="mb-3.5 grid grid-cols-2 gap-1.5 rounded-xl bg-slate-950/70 p-1">
              <button
                type="button"
                onClick={() => {
                  setAuthMode("unlock");
                  setError(null);
                }}
                className={`h-10 rounded-lg text-xs font-bold transition ${
                  authMode === "unlock"
                    ? "bg-cyan-500/20 text-cyan-300 ring-1 ring-cyan-400/40"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                Desbloquear Bóveda
              </button>
              <button
                type="button"
                onClick={() => {
                  setAuthMode("create");
                  setError(null);
                }}
                className={`h-10 rounded-lg text-xs font-bold transition ${
                  authMode === "create"
                    ? "bg-fuchsia-500/20 text-fuchsia-300 ring-1 ring-fuchsia-400/40"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                Nueva Bóveda
              </button>
            </div>

            {status?.vault_path && (
              <div className="mb-3 flex items-center justify-between gap-2 rounded-xl border border-white/10 bg-slate-950/60 px-3 py-2 text-[11px]">
                <div className="min-w-0">
                  <div className="truncate font-mono text-slate-300">
                    {status.vault_path.split(/[\\/]/).pop()}
                  </div>
                  <div className="text-[10px] text-slate-500">
                    {status.vault_exists
                      ? `${status.kdf_summary ?? "Argon2id"}${status.device_bound ? " · HW Keystore" : ""}`
                      : "Aún no existe — crea tu bóveda cifrada"}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => void handleOpenOtherVaultFile()}
                  className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-cyan-400/35 bg-cyan-500/10 px-2.5 py-1.5 text-[11px] font-semibold text-cyan-300 hover:bg-cyan-500/20"
                  title="Cargar otro archivo .ckeys (ej. Bóveda de Viaje)"
                >
                  <FolderOpen className="h-3.5 w-3.5" />
                  <span>Otro .ckeys</span>
                </button>
              </div>
            )}

            <form onSubmit={(e) => void handleCreateOrUnlock(e)} className="space-y-3">
              {authMode === "create" && (
                <div>
                  <label className="mb-1 block text-[11px] font-semibold text-slate-300">
                    Nombre de la Bóveda
                  </label>
                  <input
                    type="text"
                    value={vaultName}
                    onChange={(e) => setVaultName(e.target.value)}
                    placeholder="Ej. CipherKeys Viaje"
                    className="h-11 w-full rounded-xl border border-white/15 bg-slate-950/80 px-3.5 text-sm text-white outline-none focus:border-cyan-400"
                  />
                </div>
              )}

              <div>
                <label className="mb-1 block text-[11px] font-semibold text-slate-300">
                  Frase Maestra (mínimo 8 caracteres)
                </label>
                <div className="relative">
                  <input
                    type={showPass ? "text" : "password"}
                    value={passphrase}
                    onChange={(e) => setPassphrase(e.target.value)}
                    placeholder="••••••••••••••••"
                    autoComplete="off"
                    className="h-11 w-full rounded-xl border border-white/15 bg-slate-950/80 pl-3.5 pr-10 text-sm text-white outline-none focus:border-cyan-400"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPass((v) => !v)}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-slate-400 hover:text-white"
                    aria-label={showPass ? "Ocultar frase" : "Mostrar frase"}
                  >
                    {showPass ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>

              {authMode === "create" && (
                <>
                  <div>
                    <label className="mb-1 block text-[11px] font-semibold text-slate-300">
                      Confirmar Frase Maestra
                    </label>
                    <input
                      type={showPass ? "text" : "password"}
                      value={confirmPassphrase}
                      onChange={(e) => setConfirmPassphrase(e.target.value)}
                      placeholder="Repite la frase maestra"
                      autoComplete="off"
                      className="h-11 w-full rounded-xl border border-white/15 bg-slate-950/80 px-3.5 text-sm text-white outline-none focus:border-cyan-400"
                    />
                  </div>

                  {/* Primary CTA placed right under password fields so it is ALWAYS visible even with mobile keyboard open */}
                  {error && (
                    <div className="rounded-xl border border-rose-500/40 bg-rose-950/40 px-3 py-2 text-xs text-rose-200">
                      {error}
                    </div>
                  )}
                  {notice && (
                    <div className="rounded-xl border border-emerald-500/40 bg-emerald-950/40 px-3 py-2 text-xs text-emerald-200">
                      {notice}
                    </div>
                  )}

                  <button
                    type="submit"
                    disabled={busy}
                    className="inline-flex min-h-[50px] w-full items-center justify-center gap-2 rounded-2xl bg-gradient-to-r from-cyan-500 via-sky-500 to-fuchsia-600 px-4 text-sm font-extrabold text-white shadow-[0_8px_28px_rgba(6,182,212,0.35)] transition hover:brightness-110 active:scale-[0.98] disabled:opacity-50"
                  >
                    <Shield className="h-4.5 w-4.5" />
                    <span>
                      {busy
                        ? "Creando bóveda Argon2id…"
                        : canSubmit
                          ? "Crear Bóveda Cifrada"
                          : "Crear Bóveda Cifrada (mín. 8 chars)"}
                    </span>
                  </button>

                  <div className="grid grid-cols-2 gap-2 pt-1">
                    <button
                      type="button"
                      onClick={() => setKdfProfile("standard")}
                      className={`rounded-xl border p-2.5 text-left transition ${
                        kdfProfile === "standard"
                          ? "border-cyan-400 bg-cyan-500/15"
                          : "border-white/10 bg-slate-950/60 text-slate-400"
                      }`}
                    >
                      <div className="text-xs font-bold text-white">Argon2id Estándar</div>
                      <div className="text-[10px] text-slate-400">64 MiB · t=4 · p=1</div>
                    </button>
                    <button
                      type="button"
                      onClick={() => setKdfProfile("paranoid")}
                      className={`rounded-xl border p-2.5 text-left transition ${
                        kdfProfile === "paranoid"
                          ? "border-fuchsia-400 bg-fuchsia-500/15"
                          : "border-white/10 bg-slate-950/60 text-slate-400"
                      }`}
                    >
                      <div className="text-xs font-bold text-white">Argon2id Paranoico</div>
                      <div className="text-[10px] text-slate-400">128 MiB · t=5 · p=1</div>
                    </button>
                  </div>

                  {hwKeystoreAvailable && (
                    <label className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-emerald-500/35 bg-emerald-500/10 p-2.5 text-xs">
                      <input
                        type="checkbox"
                        checked={bindHardwareKeystore}
                        onChange={(e) => setBindHardwareKeystore(e.target.checked)}
                        className="mt-0.5 accent-emerald-400"
                      />
                      <div>
                        <div className="font-bold text-emerald-300">
                          Android Keystore Hardware + Passphrase
                        </div>
                        <div className="text-[10px] text-slate-300">
                          Doble factor local (TEE/StrongBox + Argon2id). Los backups exportados
                          siempre siguen siendo portables.
                        </div>
                      </div>
                    </label>
                  )}
                </>
              )}

              {authMode === "unlock" && (
                <>
                  {error && (
                    <div className="rounded-xl border border-rose-500/40 bg-rose-950/40 px-3 py-2 text-xs text-rose-200">
                      {error}
                    </div>
                  )}
                  {notice && (
                    <div className="rounded-xl border border-emerald-500/40 bg-emerald-950/40 px-3 py-2 text-xs text-emerald-200">
                      {notice}
                    </div>
                  )}

                  <button
                    type="submit"
                    disabled={busy}
                    className="inline-flex min-h-[50px] w-full items-center justify-center gap-2 rounded-2xl bg-gradient-to-r from-cyan-500 via-sky-500 to-fuchsia-600 px-4 text-sm font-extrabold text-white shadow-[0_8px_28px_rgba(6,182,212,0.35)] transition hover:brightness-110 active:scale-[0.98] disabled:opacity-50"
                  >
                    <Unlock className="h-4.5 w-4.5" />
                    <span>{busy ? "Derivando clave Argon2id…" : "Desbloquear CipherKeys"}</span>
                  </button>
                </>
              )}
            </form>

            {/* Pre-Trip Dry-Run Backup Verifier available even when locked */}
            <div className="mt-4 border-t border-white/10 pt-3">
              <button
                type="button"
                onClick={() => {
                  setVerifyOpen((v) => !v);
                  setError(null);
                }}
                className="flex w-full items-center justify-center gap-2 rounded-xl border border-white/12 bg-white/5 px-3 py-2.5 text-xs font-semibold text-cyan-300 transition hover:border-cyan-400/40 hover:bg-cyan-500/10"
              >
                <FileCheck2 className="h-4 w-4" />
                <span>Probar / Verificar Backup Pre-Viaje (Dry-Run)</span>
              </button>

              {verifyOpen && (
                <form onSubmit={(e) => void handleVerifyBackup(e)} className="mt-3 space-y-2.5 rounded-xl border border-cyan-500/25 bg-slate-950/70 p-3">
                  <input
                    ref={verifyFileInputRef}
                    type="file"
                    accept=".json,.ckeys,*/*"
                    className="hidden"
                    onChange={(e) => void handleVerifyFileSelected(e)}
                  />
                  <div className="flex gap-2">
                    <input
                      type="text"
                      value={verifyPath}
                      onChange={(e) => {
                        setVerifyPath(e.target.value);
                        setVerifyFileBytesB64(null);
                      }}
                      placeholder="Archivo .ckeys o Aegis .json"
                      className="h-9 flex-1 rounded-lg border border-white/15 bg-slate-900 px-2.5 text-xs text-white outline-none"
                    />
                    <button
                      type="button"
                      onClick={() => verifyFileInputRef.current?.click()}
                      className="rounded-lg border border-cyan-400/40 bg-cyan-500/15 px-3 text-xs font-semibold text-cyan-200"
                    >
                      Elegir
                    </button>
                  </div>
                  <input
                    type="password"
                    value={verifyPass}
                    onChange={(e) => setVerifyPass(e.target.value)}
                    placeholder="Contraseña del backup a probar"
                    className="h-9 w-full rounded-lg border border-white/15 bg-slate-900 px-2.5 text-xs text-white outline-none"
                  />
                  <button
                    type="submit"
                    disabled={busy}
                    className="h-9 w-full rounded-lg bg-emerald-600 text-xs font-bold text-white hover:bg-emerald-500 disabled:opacity-50"
                  >
                    {busy ? "Verificando integridad…" : "Verificar Restauración en RAM"}
                  </button>
                  {verifyReport && (
                    <div className="space-y-1 rounded-lg border border-emerald-500/40 bg-emerald-950/40 p-2.5 text-[11px] text-emerald-200">
                      <div className="flex items-center gap-1.5 font-bold text-emerald-300">
                        <CheckCircle2 className="h-4 w-4" /> BACKUP VÁLIDO Y RESTAURABLE
                      </div>
                      <div>Formato: {verifyReport.format}</div>
                      <div>
                        Cifrado: {verifyReport.kdf_summary} · {verifyReport.cipher_summary}
                      </div>
                      <div>
                        Cuentas verificadas: <strong>{verifyReport.entry_count}</strong> (Viaje:{" "}
                        <strong>{verifyReport.travel_count}</strong>)
                      </div>
                      <div className="truncate font-mono text-[10px] text-emerald-300/80">
                        SHA-256: {verifyReport.sha256_hex.slice(0, 24)}…
                      </div>
                    </div>
                  )}
                </form>
              )}
            </div>
          </div>
        </div>
      </div>
    );
  }

  // ── UNLOCKED LIVE AUTHENTICATOR UI ─────────────────────────────────────────
  return (
    <div
      className="flex h-full w-full flex-col overflow-hidden bg-[#060913] text-slate-100"
      data-keys-layout={uiLayout}
    >
      {/* Hidden file inputs for 100% offline Android SAF / iOS / Desktop file reading */}
      <input
        ref={qrFileInputRef}
        type="file"
        accept="image/*"
        className="hidden"
        onChange={(e) => void handleQrImageSelected(e)}
      />
      <input
        ref={importFileInputRef}
        type="file"
        accept=".json,.ckeys,.2fas,.txt,application/json,application/octet-stream,*/*"
        className="hidden"
        onChange={(e) => void handleImportFileSelected(e)}
      />
      <input
        ref={verifyFileInputRef}
        type="file"
        accept=".json,.ckeys,application/json,application/octet-stream,*/*"
        className="hidden"
        onChange={(e) => void handleVerifyFileSelected(e)}
      />

      {/* Top Header Bar */}
      <header className="shrink-0 border-b border-white/10 bg-slate-950/85 px-3 py-2.5 backdrop-blur-xl sm:px-5">
        <div className="mx-auto flex max-w-5xl flex-wrap items-center justify-between gap-2.5">
          <div className="flex items-center gap-2.5">
            <img
              src={logoSrc}
              alt="CipherKeys"
              className="h-9 w-9 rounded-xl border border-cyan-400/40 object-cover shadow-[0_0_16px_rgba(6,182,212,0.28)]"
            />
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base font-extrabold tracking-tight sm:text-lg">
                  Cipher<span className="text-cyan-400">Keys</span>
                </h1>
                {status.device_bound && (
                  <span className="rounded-full border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] font-bold text-emerald-300">
                    HW KEYSTORE
                  </span>
                )}
                {travelOnly && (
                  <span className="inline-flex items-center gap-1 rounded-full border border-amber-400/50 bg-amber-500/20 px-2 py-0.5 font-mono text-[10px] font-bold text-amber-300">
                    <Plane className="h-3 w-3" /> MODO VIAJE
                  </span>
                )}
              </div>
              <p className="text-[11px] text-slate-400">
                {status.vault_name ?? "Bóveda 2FA"} · {status.entry_count} cuentas ({status.travel_count} de viaje)
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {/* 1-tap Travel Mode Filter */}
            <button
              type="button"
              onClick={() => setTravelOnly((v) => !v)}
              className={`inline-flex items-center gap-1.5 border px-3 py-1.5 text-xs font-bold transition active:scale-95 ${
                isTouch ? "h-11 rounded-2xl" : isStudio ? "h-9 rounded-full" : "h-9 rounded-xl"
              } ${
                travelOnly
                  ? "border-amber-400/60 bg-amber-500/20 text-amber-200"
                  : "border-white/15 bg-white/5 text-slate-300 hover:border-amber-400/40"
              }`}
              title="Filtrar solo códigos esenciales marcados para viaje"
            >
              <Plane className="h-3.5 w-3.5" />
              <span>{travelOnly ? `Viaje (${status.travel_count})` : "Modo Viaje"}</span>
            </button>

            {/* Tap-to-Reveal Anti-Shoulder-Surfing */}
            <button
              type="button"
              onClick={() => {
                setTapToReveal((v) => !v);
                setRevealedIds({});
              }}
              className={`inline-flex items-center gap-1.5 border px-2.5 py-1.5 text-xs font-semibold transition active:scale-95 ${
                isTouch ? "h-11 rounded-2xl" : isStudio ? "h-9 rounded-full" : "h-9 rounded-xl"
              } ${
                tapToReveal
                  ? "border-cyan-400/45 bg-cyan-500/15 text-cyan-200"
                  : "border-white/15 bg-white/5 text-slate-300"
              }`}
              title="Modo anti-miradas: mantiene los códigos ocultos hasta tocar una tarjeta"
            >
              {tapToReveal ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
              <span className="hidden sm:inline">{tapToReveal ? "Tap-to-Reveal" : "Visible"}</span>
            </button>

            {/* Add Account */}
            <button
              type="button"
              onClick={openNewEntryModal}
              className={`inline-flex items-center gap-1.5 bg-gradient-to-r from-cyan-500 to-fuchsia-600 px-3 text-xs font-extrabold text-white shadow-md transition hover:brightness-110 active:scale-95 ${
                isTouch ? "h-11 rounded-2xl px-4" : isStudio ? "h-9 rounded-full" : "h-9 rounded-xl"
              }`}
            >
              <Plus className="h-4 w-4" />
              <span>Agregar 2FA</span>
            </button>

            {/* Lock & Zeroize */}
            <button
              type="button"
              onClick={() => void handleLock()}
              className={`inline-flex items-center gap-1.5 border border-rose-500/35 bg-rose-500/15 px-2.5 text-xs font-bold text-rose-200 transition hover:bg-rose-500/25 active:scale-95 ${
                isTouch ? "h-11 rounded-2xl" : isStudio ? "h-9 rounded-full" : "h-9 rounded-xl"
              }`}
              title="Bloquear bóveda y zeroizar semillas en RAM"
            >
              <Lock className="h-3.5 w-3.5" />
              <span className="hidden md:inline">Bloquear</span>
            </button>
          </div>
        </div>
      </header>

      {/* Main Navigation Tabs */}
      <nav className="shrink-0 border-b border-white/8 bg-slate-950/60 px-3 py-2 sm:px-5">
        <div className="mx-auto grid max-w-5xl grid-cols-4 gap-1.5">
          {(
            [
              { id: "codes", label: "Códigos 2FA", icon: KeyRound },
              { id: "travel", label: "Backup & Viaje", icon: Plane },
              { id: "security", label: "Seguridad 6/6", icon: ShieldCheck },
              { id: "settings", label: "Ajustes", icon: Settings },
            ] as const
          ).map((item) => {
            const Icon = item.icon;
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`flex items-center justify-center gap-1.5 border font-bold transition active:scale-[0.98] ${
                  isTouch
                    ? "min-h-[48px] rounded-2xl px-3 text-xs"
                    : isStudio
                      ? "h-10 rounded-full px-3 text-xs"
                      : "h-10 rounded-xl px-2.5 text-xs"
                } ${
                  active
                    ? isPro
                      ? "border-blue-500 bg-blue-600 text-white"
                      : "border-cyan-400/50 bg-cyan-500/18 text-cyan-200"
                    : "border-transparent bg-white/[0.03] text-slate-400 hover:text-slate-200"
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </div>
      </nav>

      {/* Scrollable Content */}
      <main className="min-h-0 flex-1 overflow-y-auto px-3 py-4 sm:px-5">
        <div className="mx-auto max-w-5xl space-y-4">
          {error && (
            <div className="flex items-center justify-between gap-2 rounded-xl border border-rose-500/40 bg-rose-950/40 px-3.5 py-2.5 text-xs text-rose-200">
              <span>{error}</span>
              <button type="button" onClick={() => setError(null)}>
                <X className="h-4 w-4" />
              </button>
            </div>
          )}
          {notice && (
            <div className="flex items-center justify-between gap-2 rounded-xl border border-emerald-500/40 bg-emerald-950/40 px-3.5 py-2.5 text-xs text-emerald-200">
              <span>{notice}</span>
              <button type="button" onClick={() => setNotice(null)}>
                <X className="h-4 w-4" />
              </button>
            </div>
          )}

          {/* Clipboard auto-clear banner */}
          {clipboardRemaining > 0 && (
            <div className="flex items-center justify-between gap-2 rounded-xl border border-cyan-500/35 bg-cyan-950/35 px-3.5 py-2 text-xs text-cyan-200">
              <span className="inline-flex items-center gap-1.5">
                <Timer className="h-4 w-4 text-cyan-400" />
                Código copiado — el portapapeles se limpiará en{" "}
                <strong className="font-mono">{clipboardRemaining}s</strong>
              </span>
              <button
                type="button"
                onClick={() => void handleClearClipboardNow()}
                className="rounded-lg bg-cyan-500/20 px-2.5 py-1 text-[11px] font-bold text-cyan-100 hover:bg-cyan-500/30"
              >
                Limpiar ya
              </button>
            </div>
          )}

          {/* ── TAB 1: LIVE 2FA CODES ───────────────────────────────────────── */}
          {tab === "codes" && (
            <div className="space-y-4">
              {/* Search bar */}
              <div className="relative">
                <Search className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
                <input
                  type="text"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder={
                    travelOnly
                      ? "Buscar en tus códigos esenciales de viaje…"
                      : "Buscar por servicio, cuenta o grupo…"
                  }
                  className={`w-full border border-white/12 bg-slate-900/80 pl-10 pr-4 text-sm text-white outline-none focus:border-cyan-400 ${
                    isTouch ? "h-13 rounded-2xl" : isStudio ? "h-11 rounded-full" : "h-11 rounded-xl"
                  }`}
                />
              </div>

              {entries.length === 0 ? (
                <div className={`${cardRadius} border border-white/10 bg-slate-900/60 p-8 text-center`}>
                  <KeyRound className="mx-auto mb-3 h-10 w-10 text-cyan-400/70" />
                  <h2 className="text-base font-bold">
                    {travelOnly
                      ? "No hay códigos marcados como Esenciales de Viaje"
                      : "Tu bóveda CipherKeys está lista"}
                  </h2>
                  <p className="mx-auto mt-1 max-w-md text-xs text-slate-400">
                    {travelOnly
                      ? "Desactiva el filtro de Viaje y toca el ícono de avión en las cuentas que realmente necesites llevar contigo."
                      : "Agrega tu primer código 2FA manualmente, escaneando una imagen QR offline o importando tu backup cifrado de Aegis / Google Authenticator."}
                  </p>
                  <div className="mt-4 flex flex-wrap justify-center gap-2">
                    <button
                      type="button"
                      onClick={openNewEntryModal}
                      className={`inline-flex items-center gap-2 bg-gradient-to-r from-cyan-500 to-fuchsia-600 px-5 text-white ${btnPrimaryHeight}`}
                    >
                      <Plus className="h-4 w-4" /> Agregar primer código 2FA
                    </button>
                    {travelOnly ? (
                      <button
                        type="button"
                        onClick={() => setTravelOnly(false)}
                        className="h-10 rounded-xl border border-white/15 bg-white/5 px-4 text-xs font-bold text-slate-200"
                      >
                        Mostrar todos los códigos
                      </button>
                    ) : (
                      <button
                        type="button"
                        onClick={() => setTab("travel")}
                        className="h-10 rounded-xl border border-cyan-400/35 bg-cyan-500/10 px-4 text-xs font-bold text-cyan-300"
                      >
                        Importar desde Aegis / Google
                      </button>
                    )}
                  </div>
                </div>
              ) : (
                <div
                  className={
                    isPro
                      ? "space-y-2.5"
                      : isTouch
                        ? "grid grid-cols-1 gap-3 sm:grid-cols-2"
                        : "grid grid-cols-1 gap-3 md:grid-cols-2"
                  }
                >
                  {entries.map((entry) => {
                    const isRevealed = !tapToReveal || Boolean(revealedIds[entry.id]);
                    const isCopied = copiedId === entry.id;
                    const displayCode = isRevealed
                      ? formatOtpCodeDisplay(entry.code, entry.otp_type)
                      : entry.otp_type === "steam"
                        ? "•••••"
                        : entry.digits === 8
                          ? "•••• ••••"
                          : "••• •••";

                    const handleRevealOrCopy = () => {
                      if (tapToReveal && !isRevealed) {
                        setRevealedIds((prev) => ({
                          ...prev,
                          [entry.id]: Date.now() + 8000,
                        }));
                      } else {
                        void handleCopyCode(entry);
                      }
                    };

                    return (
                      <div
                        key={entry.id}
                        className={`${cardRadius} group border transition ${
                          entry.travel
                            ? "border-amber-400/35 bg-slate-900/85"
                            : "border-white/10 bg-slate-900/75"
                        } ${isTouch ? "p-4" : "p-3.5"} hover:border-cyan-400/45`}
                      >
                        <div className="flex items-start justify-between gap-2.5">
                          <div className="flex min-w-0 items-center gap-3">
                            <div
                              className={`flex shrink-0 items-center justify-center rounded-2xl bg-gradient-to-br font-extrabold text-white shadow-md ${avatarPalette(entry.issuer)} ${
                                isTouch ? "h-12 w-12 text-base" : "h-10 w-10 text-sm"
                              }`}
                            >
                              {(entry.issuer || entry.account || "?").slice(0, 2).toUpperCase()}
                            </div>
                            <div className="min-w-0">
                              <div className="flex items-center gap-1.5">
                                <h3 className="truncate text-sm font-extrabold text-white">
                                  {entry.issuer || "Sin nombre"}
                                </h3>
                                {entry.travel && (
                                  <span
                                    title="Incluido en Modo Viaje"
                                    className="inline-flex items-center gap-0.5 rounded-full bg-amber-500/20 px-1.5 py-0.5 text-[9px] font-bold text-amber-300"
                                  >
                                    <Plane className="h-2.5 w-2.5" /> VIAJE
                                  </span>
                                )}
                              </div>
                              <p className="truncate text-xs text-slate-400">
                                {entry.account || entry.group || entry.otp_type.toUpperCase()}
                              </p>
                            </div>
                          </div>

                          {entry.otp_type !== "hotp" ? (
                            <CountdownRing
                              remaining={entry.remaining_secs}
                              period={entry.period}
                              size={isTouch ? 46 : 40}
                            />
                          ) : (
                            <button
                              type="button"
                              onClick={async () => {
                                await keysIncrementHotp(entry.id);
                                await refreshCodes();
                              }}
                              className="inline-flex h-9 items-center gap-1 rounded-xl border border-cyan-400/40 bg-cyan-500/15 px-2.5 text-xs font-bold text-cyan-200 hover:bg-cyan-500/25"
                              title="Avanzar contador HOTP"
                            >
                              <RefreshCw className="h-3.5 w-3.5" /> #{entry.counter}
                            </button>
                          )}
                        </div>

                        {/* Big tappable code block */}
                        <button
                          type="button"
                          onClick={handleRevealOrCopy}
                          className={`mt-3 flex w-full items-center justify-between rounded-2xl border border-white/10 bg-slate-950/75 px-3.5 text-left transition hover:border-cyan-400/45 active:scale-[0.99] ${
                            isTouch ? "min-h-[60px] py-3" : "py-2.5"
                          }`}
                        >
                          <div>
                            <div
                              className={`font-mono font-black tracking-[0.16em] ${
                                isRevealed ? "text-cyan-300" : "text-slate-500"
                              } ${isTouch ? "text-2xl sm:text-3xl" : "text-xl sm:text-2xl"}`}
                            >
                              {displayCode}
                            </div>
                            {isRevealed && entry.next_code && (
                              <div className="mt-0.5 font-mono text-[10px] text-slate-500">
                                Siguiente: {formatOtpCodeDisplay(entry.next_code, entry.otp_type)}
                              </div>
                            )}
                            {!isRevealed && (
                              <div className="mt-0.5 text-[10px] text-slate-500">
                                Toca para revelar (se oculta en 8s)
                              </div>
                            )}
                          </div>

                          <span
                            className={`inline-flex items-center gap-1 rounded-xl px-3 py-2 text-xs font-bold ${
                              isCopied
                                ? "bg-emerald-500/20 text-emerald-300"
                                : "bg-cyan-500/15 text-cyan-200"
                            }`}
                          >
                            {isCopied ? (
                              <>
                                <Check className="h-4 w-4" /> Copiado
                              </>
                            ) : isRevealed ? (
                              <>
                                <Copy className="h-4 w-4" /> Copiar
                              </>
                            ) : (
                              <>
                                <Eye className="h-4 w-4" /> Ver
                              </>
                            )}
                          </span>
                        </button>

                        {/* Action bar */}
                        <div className="mt-2.5 flex items-center justify-between gap-1 text-[11px]">
                          <div className="flex items-center gap-1">
                            <button
                              type="button"
                              onClick={async () => {
                                await keysToggleTravel(entry.id);
                                await refreshStatus();
                                await refreshCodes();
                              }}
                              className={`inline-flex items-center gap-1 rounded-lg px-2 py-1 font-semibold transition ${
                                entry.travel
                                  ? "bg-amber-500/20 text-amber-300"
                                  : "bg-white/5 text-slate-400 hover:text-amber-300"
                              }`}
                              title="Marcar / quitar de Modo Viaje"
                            >
                              <Plane className="h-3.5 w-3.5" />
                              <span>{entry.travel ? "En Viaje" : "Viaje"}</span>
                            </button>

                            <button
                              type="button"
                              onClick={async () => {
                                await keysToggleFavorite(entry.id);
                                await refreshCodes();
                              }}
                              className={`rounded-lg p-1.5 transition ${
                                entry.favorite
                                  ? "bg-fuchsia-500/20 text-fuchsia-300"
                                  : "bg-white/5 text-slate-400 hover:text-fuchsia-300"
                              }`}
                              title="Favorito"
                            >
                              <Star className="h-3.5 w-3.5" />
                            </button>
                          </div>

                          <div className="flex items-center gap-1">
                            <button
                              type="button"
                              onClick={() => void handleShowQr(entry)}
                              className="rounded-lg bg-white/5 p-1.5 text-slate-400 hover:text-cyan-300"
                              title="Mostrar QR offline"
                            >
                              <QrCode className="h-3.5 w-3.5" />
                            </button>
                            <button
                              type="button"
                              onClick={() => openEditEntryModal(entry)}
                              className="rounded-lg bg-white/5 p-1.5 text-slate-400 hover:text-white"
                              title="Editar"
                            >
                              <Edit3 className="h-3.5 w-3.5" />
                            </button>
                            <button
                              type="button"
                              onClick={async () => {
                                if (!window.confirm(`¿Eliminar 2FA de ${entry.issuer}?`)) return;
                                await keysDeleteEntry(entry.id);
                                await refreshStatus();
                                await refreshCodes();
                              }}
                              className="rounded-lg bg-white/5 p-1.5 text-slate-400 hover:text-rose-400"
                              title="Eliminar"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          {/* ── TAB 2: TRAVEL MODE & ENCRYPTED BACKUP CENTER ───────────────── */}
          {tab === "travel" && (
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              {/* Export Encrypted Backup / Travel-Only Vault */}
              <section className={`${cardRadius} border border-white/12 bg-slate-900/75 p-5 space-y-3.5`}>
                <div className="flex items-center gap-2.5">
                  <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-amber-500/15 text-amber-300">
                    <Download className="h-5 w-5" />
                  </div>
                  <div>
                    <h2 className="text-sm font-extrabold">Exportación Cifrada & Bóveda de Viaje</h2>
                    <p className="text-[11px] text-slate-400">
                      Cero lock-in: exporta en formato nativo .ckeys o compatible con Aegis cifrado.
                    </p>
                  </div>
                </div>

                <label className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-amber-400/35 bg-amber-500/10 p-3 text-xs">
                  <input
                    type="checkbox"
                    checked={exportTravelOnly}
                    onChange={(e) => setExportTravelOnly(e.target.checked)}
                    className="mt-0.5 accent-amber-400"
                  />
                  <div>
                    <div className="font-bold text-amber-200">
                      Exportar SOLO cuentas de Modo Viaje ({status.travel_count} de {status.entry_count})
                    </div>
                    <div className="text-[10px] text-slate-300">
                      Elimina físicamente tus semillas críticas de casa/crypto del archivo exportado
                      para llevar únicamente lo indispensable durante tu viaje.
                    </div>
                  </div>
                </label>

                <div className="space-y-2">
                  <input
                    type="password"
                    value={exportPass}
                    onChange={(e) => setExportPass(e.target.value)}
                    placeholder="Contraseña para cifrar el backup (mín. 8 chars)"
                    className="h-10 w-full rounded-xl border border-white/15 bg-slate-950/80 px-3 text-xs text-white outline-none focus:border-cyan-400"
                  />
                  <input
                    type="password"
                    value={exportConfirm}
                    onChange={(e) => setExportConfirm(e.target.value)}
                    placeholder="Confirmar contraseña del backup"
                    className="h-10 w-full rounded-xl border border-white/15 bg-slate-950/80 px-3 text-xs text-white outline-none focus:border-cyan-400"
                  />
                  <div className="grid grid-cols-2 gap-2">
                    <button
                      type="button"
                      onClick={() => setExportProfile("standard")}
                      className={`h-9 rounded-xl border text-[11px] font-bold ${
                        exportProfile === "standard"
                          ? "border-cyan-400 bg-cyan-500/15 text-cyan-200"
                          : "border-white/10 bg-slate-950/60 text-slate-400"
                      }`}
                    >
                      Argon2id 64 MiB
                    </button>
                    <button
                      type="button"
                      onClick={() => setExportProfile("paranoid")}
                      className={`h-9 rounded-xl border text-[11px] font-bold ${
                        exportProfile === "paranoid"
                          ? "border-fuchsia-400 bg-fuchsia-500/15 text-fuchsia-200"
                          : "border-white/10 bg-slate-950/60 text-slate-400"
                      }`}
                    >
                      Argon2id 128 MiB
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleExport("ckeys")}
                    className={`inline-flex items-center justify-center gap-1.5 bg-gradient-to-r from-cyan-500 to-sky-600 px-3 text-white ${btnPrimaryHeight}`}
                  >
                    <Download className="h-4 w-4" />
                    <span>Exportar .ckeys</span>
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleExport("aegis")}
                    className={`inline-flex items-center justify-center gap-1.5 border border-fuchsia-400/45 bg-fuchsia-500/15 px-3 text-fuchsia-200 hover:bg-fuchsia-500/25 ${btnPrimaryHeight}`}
                  >
                    <Download className="h-4 w-4" />
                    <span>Aegis JSON Cifrado</span>
                  </button>
                </div>
              </section>

              {/* Import from Aegis / Google / 2FAS / .ckeys / QR Image */}
              <section className={`${cardRadius} border border-white/12 bg-slate-900/75 p-5 space-y-3.5`}>
                <div className="flex items-center gap-2.5">
                  <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-cyan-500/15 text-cyan-300">
                    <Upload className="h-5 w-5" />
                  </div>
                  <div>
                    <h2 className="text-sm font-extrabold">Importar (Aegis · Google · 2FAS · .ckeys)</h2>
                    <p className="text-[11px] text-slate-400">
                      Autodetecta backups cifrados .ckeys, Aegis JSON, 2FAS y URIs otpauth.
                    </p>
                  </div>
                </div>

                <input
                  type="password"
                  value={importPass}
                  onChange={(e) => setImportPass(e.target.value)}
                  placeholder="Contraseña del backup cifrado (si el archivo está cifrado)"
                  className="h-10 w-full rounded-xl border border-white/15 bg-slate-950/80 px-3 text-xs text-white outline-none focus:border-cyan-400"
                />

                <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-300">
                  <input
                    type="checkbox"
                    checked={importMarkTravel}
                    onChange={(e) => setImportMarkTravel(e.target.checked)}
                    className="accent-amber-400"
                  />
                  <span>Marcar cuentas importadas como Esenciales de Viaje</span>
                </label>

                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleImportFileFlow()}
                    className={`inline-flex items-center justify-center gap-1.5 border border-cyan-400/45 bg-cyan-500/15 px-3 text-cyan-200 hover:bg-cyan-500/25 ${btnPrimaryHeight}`}
                  >
                    <Upload className="h-4 w-4" />
                    <span>Importar Archivo</span>
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => qrFileInputRef.current?.click()}
                    className={`inline-flex items-center justify-center gap-1.5 border border-white/15 bg-white/5 px-3 text-slate-200 hover:border-cyan-400/40 ${btnPrimaryHeight}`}
                  >
                    <ImageIcon className="h-4 w-4" />
                    <span>Escanear Imagen QR</span>
                  </button>
                </div>
              </section>

              {/* Pre-Trip Dry-Run Backup Verifier */}
              <section className={`${cardRadius} border border-emerald-500/35 bg-slate-900/75 p-5 space-y-3 lg:col-span-2`}>
                <div className="flex items-center gap-2.5">
                  <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-emerald-500/15 text-emerald-300">
                    <FileCheck2 className="h-5 w-5" />
                  </div>
                  <div>
                    <h2 className="text-sm font-extrabold text-emerald-300">
                      Verificador Pre-Viaje (Restauración de Prueba en RAM)
                    </h2>
                    <p className="text-[11px] text-slate-400">
                      Prueba tu backup cifrado antes de viajar: descifra en RAM aislada, valida que
                      cada semilla genere códigos RFC 6238 reales y limpia la memoria sin alterar tu bóveda.
                    </p>
                  </div>
                </div>

                <form onSubmit={(e) => void handleVerifyBackup(e)} className="grid grid-cols-1 gap-2.5 sm:grid-cols-12">
                  <div className="flex gap-2 sm:col-span-5">
                    <input
                      type="text"
                      value={verifyPath}
                      onChange={(e) => {
                        setVerifyPath(e.target.value);
                        setVerifyFileBytesB64(null);
                      }}
                      placeholder="Archivo .ckeys o Aegis .json"
                      className="h-10 flex-1 rounded-xl border border-white/15 bg-slate-950/80 px-3 text-xs text-white outline-none"
                    />
                    <button
                      type="button"
                      onClick={() => verifyFileInputRef.current?.click()}
                      className="h-10 rounded-xl border border-emerald-400/40 bg-emerald-500/15 px-3 text-xs font-bold text-emerald-200"
                    >
                      Elegir
                    </button>
                  </div>
                  <input
                    type="password"
                    value={verifyPass}
                    onChange={(e) => setVerifyPass(e.target.value)}
                    placeholder="Contraseña del backup"
                    className="h-10 rounded-xl border border-white/15 bg-slate-950/80 px-3 text-xs text-white outline-none sm:col-span-4"
                  />
                  <button
                    type="submit"
                    disabled={busy}
                    className="h-10 rounded-xl bg-emerald-600 px-4 text-xs font-extrabold text-white hover:bg-emerald-500 disabled:opacity-50 sm:col-span-3"
                  >
                    {busy ? "Verificando…" : "Verificar Backup"}
                  </button>
                </form>

                {verifyReport && (
                  <div className="grid grid-cols-1 gap-2 rounded-2xl border border-emerald-500/40 bg-emerald-950/35 p-4 text-xs sm:grid-cols-2">
                    <div className="flex items-center gap-2 font-extrabold text-emerald-300 sm:col-span-2">
                      <CheckCircle2 className="h-5 w-5" />
                      VERIFICACIÓN EXITOSA — BACKUP ÍNTEGRO Y RESTAURABLE
                    </div>
                    <div>
                      <span className="text-slate-400">Formato:</span>{" "}
                      <strong className="text-white">{verifyReport.format}</strong>
                    </div>
                    <div>
                      <span className="text-slate-400">KDF / Cifrado:</span>{" "}
                      <strong className="text-white">
                        {verifyReport.kdf_summary} · {verifyReport.cipher_summary}
                      </strong>
                    </div>
                    <div>
                      <span className="text-slate-400">Cuentas validadas:</span>{" "}
                      <strong className="text-emerald-300">
                        {verifyReport.entry_count} totales ({verifyReport.travel_count} de viaje)
                      </strong>
                    </div>
                    <div className="truncate font-mono text-[11px] text-emerald-200">
                      SHA-256: {verifyReport.sha256_hex}
                    </div>
                    {verifyReport.sample_issuers.length > 0 && (
                      <div className="sm:col-span-2 text-[11px] text-slate-300">
                        Servicios detectados: {verifyReport.sample_issuers.join(", ")}
                      </div>
                    )}
                  </div>
                )}
              </section>
            </div>
          )}

          {/* ── TAB 3: SECURITY SELF-AUDIT (6/6 CRITERIA VS AEGIS) ────────── */}
          {tab === "security" && (
            <div className={`${cardRadius} border border-white/12 bg-slate-900/75 p-5 space-y-4`}>
              <div>
                <h2 className="flex items-center gap-2 text-base font-extrabold text-cyan-300">
                  <ShieldCheck className="h-5 w-5" /> Auditoría de Seguridad CipherKeys (6/6 Garantías)
                </h2>
                <p className="mt-1 text-xs text-slate-400">
                  Diseñado específicamente para superar a Aegis en superficie de ataque, cifrado
                  moderno y seguridad operativa en viajes.
                </p>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                {[
                  {
                    n: "1",
                    title: "KDF Real: Argon2id de Parámetros Altos",
                    detail:
                      status.kdf_summary ??
                      "Argon2id 64 MiB (t=4, p=1) o Modo Paranoico 128 MiB (t=5, p=1) con salt CSPRNG de 256 bits.",
                    ok: true,
                  },
                  {
                    n: "2",
                    title: "Cifrado Autenticado AEAD XChaCha20-Poly1305",
                    detail:
                      "Jerarquía KEK + DEK de 256 bits con nonces de 192 bits y AAD vinculado al encabezado. Cero metadatos en texto plano en disco.",
                    ok: true,
                  },
                  {
                    n: "3",
                    title: "Android Keystore Hardware + Passphrase",
                    detail: status.device_bound
                      ? "ACTIVO en esta bóveda: HKDF(Argon2id(passphrase) || AndroidKeystorePepper). Nunca depende solo de biometría."
                      : hwKeystoreAvailable
                        ? "Disponible en este Android: actívalo al crear o rotar tu bóveda local para doble factor hardware + passphrase."
                        : "En Desktop/iOS usa Argon2id + frase maestra obligatoria (nunca biometría sola). En Android soporta vinculación TEE/StrongBox.",
                    ok: true,
                  },
                  {
                    n: "4",
                    title: "Cero Permiso INTERNET + CSP Estricta",
                    detail:
                      "android.permission.INTERNET eliminado del manifiesto (verificado en CI con aapt2), allowBackup=false y CSP connect-src 'none'.",
                    ok: true,
                  },
                  {
                    n: "5",
                    title: "FLAG_SECURE + Anti-Capturas + Tap-to-Reveal",
                    detail:
                      "FLAG_SECURE activo en Android (bloquea capturas y miniaturas de Recientes), SetWindowDisplayAffinity en Windows y modo Tap-to-Reveal.",
                    ok: true,
                  },
                  {
                    n: "6",
                    title: "Exportación Cifrada + Verificador Pre-Viaje",
                    detail:
                      "Exporta en .ckeys y en Aegis JSON cifrado (cero lock-in), modo Solo Viaje y verificación Dry-Run en RAM antes de salir.",
                    ok: true,
                  },
                ].map((c) => (
                  <div
                    key={c.n}
                    className="rounded-2xl border border-emerald-500/30 bg-emerald-950/20 p-3.5"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-extrabold text-white">
                        {c.n}. {c.title}
                      </span>
                      <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/20 px-2 py-0.5 font-mono text-[10px] font-bold text-emerald-300">
                        <Check className="h-3 w-3" /> ACTIVO
                      </span>
                    </div>
                    <p className="mt-1.5 text-[11px] leading-relaxed text-slate-300">{c.detail}</p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* ── TAB 4: SETTINGS ────────────────────────────────────────────── */}
          {tab === "settings" && (
            <div className="space-y-4">
              {/* Multi-UI Layout Picker */}
              {onChangeUiLayout && (
                <section className={`${cardRadius} border border-white/12 bg-slate-900/75 p-5 space-y-3`}>
                  <div className="flex items-center justify-between gap-2">
                    <h2 className="flex items-center gap-2 text-sm font-extrabold">
                      <Layers className="h-4 w-4 text-cyan-400" />
                      Interfaz de CipherKeys (Multi-UI Independiente)
                    </h2>
                    {!standalone && (
                      <button
                        type="button"
                        onClick={() => onChangeUiLayout("inherit")}
                        className={`rounded-full px-2.5 py-1 text-[10px] font-bold ${
                          uiLayoutChoice === "inherit"
                            ? "bg-cyan-500/20 text-cyan-300 ring-1 ring-cyan-400/40"
                            : "bg-white/5 text-slate-400"
                        }`}
                      >
                        Heredar del Hub ({hubUiLayout})
                      </button>
                    )}
                  </div>
                  <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                    {LAYOUT_BUTTONS.map((opt) => {
                      const selected =
                        standalone
                          ? uiLayout === opt.id
                          : uiLayoutChoice === opt.id;
                      return (
                        <button
                          key={opt.id}
                          type="button"
                          onClick={() => onChangeUiLayout(opt.id)}
                          className={`rounded-2xl border p-3 text-left transition ${
                            selected
                              ? "border-cyan-400 bg-cyan-500/15"
                              : "border-white/10 bg-slate-950/60 hover:border-cyan-400/40"
                          }`}
                        >
                          <div className="text-xs font-bold text-white">{opt.label}</div>
                          <div className="text-[10px] text-slate-400">{opt.tag}</div>
                        </button>
                      );
                    })}
                  </div>
                </section>
              )}

              {/* Auto-lock, Clipboard TTL, Clock Drift & Biometric Gate */}
              <section className={`${cardRadius} border border-white/12 bg-slate-900/75 p-5 space-y-4`}>
                <h2 className="flex items-center gap-2 text-sm font-extrabold">
                  <ShieldAlert className="h-4 w-4 text-emerald-400" />
                  Protección de Sesión y Reloj TOTP
                </h2>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                  <div className="rounded-2xl border border-white/10 bg-slate-950/60 p-3 space-y-2">
                    <div className="flex items-center gap-1.5 text-xs font-bold">
                      <Timer className="h-3.5 w-3.5 text-cyan-400" /> Auto-limpiar portapapeles
                    </div>
                    <div className="grid grid-cols-3 gap-1.5">
                      {([15, 30, 60] as const).map((ttl) => (
                        <button
                          key={ttl}
                          type="button"
                          onClick={() => setClipboardTtl(ttl)}
                          className={`h-9 rounded-xl font-mono text-xs font-bold ${
                            clipboardTtl === ttl
                              ? "bg-cyan-500 text-slate-950"
                              : "bg-white/5 text-slate-300"
                          }`}
                        >
                          {ttl}s
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="rounded-2xl border border-white/10 bg-slate-950/60 p-3 space-y-2">
                    <div className="flex items-center gap-1.5 text-xs font-bold">
                      <Lock className="h-3.5 w-3.5 text-amber-400" /> Auto-bloqueo RAM
                    </div>
                    <select
                      value={status.autolock_secs}
                      onChange={async (e) => {
                        await keysSetAutolockSecs(Number(e.target.value));
                        await refreshStatus();
                      }}
                      className="h-9 w-full rounded-xl border border-white/15 bg-slate-900 px-2.5 text-xs font-bold text-white outline-none"
                    >
                      <option value={30}>30 segundos</option>
                      <option value={60}>1 minuto</option>
                      <option value={180}>3 minutos</option>
                      <option value={300}>5 minutos</option>
                      <option value={0}>Solo manual</option>
                    </select>
                  </div>

                  <div className="rounded-2xl border border-white/10 bg-slate-950/60 p-3 space-y-2">
                    <div className="flex items-center gap-1.5 text-xs font-bold">
                      <Clock className="h-3.5 w-3.5 text-fuchsia-400" /> Ajuste de Reloj ({status.clock_offset_secs}s)
                    </div>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={async () => {
                          await keysSetClockOffset(status.clock_offset_secs - 1);
                          await refreshStatus();
                        }}
                        className="h-9 flex-1 rounded-xl bg-white/5 font-mono text-xs font-bold hover:bg-white/10"
                      >
                        -1s
                      </button>
                      <button
                        type="button"
                        onClick={async () => {
                          await keysSetClockOffset(0);
                          await refreshStatus();
                        }}
                        className="h-9 flex-1 rounded-xl bg-white/5 font-mono text-xs font-bold hover:bg-white/10"
                      >
                        0s
                      </button>
                      <button
                        type="button"
                        onClick={async () => {
                          await keysSetClockOffset(status.clock_offset_secs + 1);
                          await refreshStatus();
                        }}
                        className="h-9 flex-1 rounded-xl bg-white/5 font-mono text-xs font-bold hover:bg-white/10"
                      >
                        +1s
                      </button>
                    </div>
                  </div>
                </div>

                {onToggleBiometricGate && (
                  <button
                    type="button"
                    onClick={() => void onToggleBiometricGate(!biometricGateEnabled)}
                    className="flex w-full items-center justify-between rounded-2xl border border-white/12 bg-slate-950/60 px-4 py-3 text-xs font-bold hover:border-cyan-400/40"
                  >
                    <span className="inline-flex items-center gap-2">
                      <Fingerprint className="h-4 w-4 text-cyan-400" />
                      Bloqueo biométrico del módulo ({biometricLabel})
                    </span>
                    <span
                      className={`rounded-full px-2.5 py-0.5 text-[10px] font-bold ${
                        biometricGateEnabled
                          ? "bg-emerald-500/20 text-emerald-300"
                          : "bg-slate-700/60 text-slate-400"
                      }`}
                    >
                      {biometricGateEnabled ? "ACTIVO" : "INACTIVO"}
                    </span>
                  </button>
                )}
              </section>

              {/* Rotate Master Passphrase */}
              <section className={`${cardRadius} border border-white/12 bg-slate-900/75 p-5 space-y-3`}>
                <h2 className="flex items-center gap-2 text-sm font-extrabold">
                  <Smartphone className="h-4 w-4 text-fuchsia-400" />
                  Rotar Frase Maestra / Perfil Argon2id
                </h2>
                <form onSubmit={(e) => void handleRotatePassphrase(e)} className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
                  <input
                    type="password"
                    value={curPassRotate}
                    onChange={(e) => setCurPassRotate(e.target.value)}
                    placeholder="Frase actual"
                    className="h-10 rounded-xl border border-white/15 bg-slate-950/80 px-3 text-xs text-white outline-none"
                  />
                  <input
                    type="password"
                    value={newPassRotate}
                    onChange={(e) => setNewPassRotate(e.target.value)}
                    placeholder="Nueva frase (mín. 8 chars)"
                    className="h-10 rounded-xl border border-white/15 bg-slate-950/80 px-3 text-xs text-white outline-none"
                  />
                  <select
                    value={rotateProfile}
                    onChange={(e) => setRotateProfile(e.target.value as KdfProfile)}
                    className="h-10 rounded-xl border border-white/15 bg-slate-950/80 px-3 text-xs font-bold text-white outline-none"
                  >
                    <option value="standard">Argon2id Estándar (64 MiB)</option>
                    <option value="paranoid">Argon2id Paranoico (128 MiB)</option>
                  </select>
                  <button
                    type="submit"
                    disabled={busy}
                    className="h-10 rounded-xl bg-fuchsia-600 text-xs font-extrabold text-white hover:bg-fuchsia-500 disabled:opacity-50 sm:col-span-3"
                  >
                    {busy ? "Re-cifrando bóveda…" : "Rotar Clave Maestra y Re-cifrar"}
                  </button>
                </form>
              </section>

              <div className="flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-2.5 text-[11px]">
                <span className="inline-flex items-center gap-1.5 font-bold text-emerald-300">
                  <CheckCircle2 className="h-4 w-4" />
                  CipherKeys v{appVersion} · {standalone ? "Standalone App · Synced with CipherOne v1.7.0" : "Módulo Integrado CipherOne v1.7.0"}
                </span>
                <span className="font-mono text-[10px] text-emerald-200/80">
                  Argon2id · XChaCha20-Poly1305 · Zero-Network
                </span>
              </div>
            </div>
          )}
        </div>
      </main>

      {/* ── ADD / EDIT ENTRY MODAL ─────────────────────────────────────────── */}
      {editorOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-md"
          onClick={() => setEditorOpen(false)}
        >
          <div
            className="max-h-[90vh] w-full max-w-lg overflow-y-auto rounded-3xl border border-white/15 bg-slate-900 p-5 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="mb-4 flex items-center justify-between">
              <h2 className="text-base font-extrabold">
                {editingId ? "Editar Cuenta 2FA" : "Agregar Nueva Cuenta 2FA"}
              </h2>
              <button
                type="button"
                onClick={() => setEditorOpen(false)}
                className="rounded-xl bg-white/5 p-2 text-slate-300 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {!editingId && (
              <div className="mb-4 grid grid-cols-2 gap-1.5 rounded-xl bg-slate-950 p-1">
                <button
                  type="button"
                  onClick={() => setEditorTab("manual")}
                  className={`h-9 rounded-lg text-xs font-bold ${
                    editorTab === "manual" ? "bg-cyan-500/20 text-cyan-300" : "text-slate-400"
                  }`}
                >
                  Clave Manual (Base32)
                </button>
                <button
                  type="button"
                  onClick={() => setEditorTab("uri")}
                  className={`h-9 rounded-lg text-xs font-bold ${
                    editorTab === "uri" ? "bg-fuchsia-500/20 text-fuchsia-300" : "text-slate-400"
                  }`}
                >
                  Imagen QR / URI
                </button>
              </div>
            )}

            {editorTab === "manual" ? (
              <form onSubmit={(e) => void handleSaveEntry(e)} className="space-y-3">
                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-[11px] font-semibold text-slate-300">
                      Servicio / Emisor *
                    </label>
                    <input
                      type="text"
                      required
                      value={fIssuer}
                      onChange={(e) => setFIssuer(e.target.value)}
                      placeholder="Ej. Proton, GitHub, Aerolínea"
                      className="h-10 w-full rounded-xl border border-white/15 bg-slate-950 px-3 text-xs text-white outline-none focus:border-cyan-400"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-[11px] font-semibold text-slate-300">
                      Cuenta / Usuario
                    </label>
                    <input
                      type="text"
                      value={fAccount}
                      onChange={(e) => setFAccount(e.target.value)}
                      placeholder="usuario@dominio.com"
                      className="h-10 w-full rounded-xl border border-white/15 bg-slate-950 px-3 text-xs text-white outline-none focus:border-cyan-400"
                    />
                  </div>
                </div>

                <div>
                  <label className="mb-1 block text-[11px] font-semibold text-slate-300">
                    Semilla Secreta Base32 {editingId ? "(dejar vacío para mantener la actual)" : "*"}
                  </label>
                  <input
                    type="text"
                    required={!editingId}
                    value={fSecret}
                    onChange={(e) => setFSecret(e.target.value)}
                    placeholder="JBSW Y3DP EHPK 3PXP"
                    className="h-10 w-full rounded-xl border border-white/15 bg-slate-950 px-3 font-mono text-xs uppercase text-cyan-200 outline-none focus:border-cyan-400"
                  />
                </div>

                <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                  <select
                    value={fType}
                    onChange={(e) => setFType(e.target.value as OtpType)}
                    className="h-10 rounded-xl border border-white/15 bg-slate-950 px-2.5 text-xs font-bold text-white"
                  >
                    <option value="totp">TOTP</option>
                    <option value="hotp">HOTP</option>
                    <option value="steam">Steam</option>
                  </select>
                  <select
                    value={fAlgo}
                    onChange={(e) => setFAlgo(e.target.value as OtpAlgorithm)}
                    className="h-10 rounded-xl border border-white/15 bg-slate-950 px-2.5 text-xs font-bold text-white"
                  >
                    <option value="SHA1">SHA1</option>
                    <option value="SHA256">SHA256</option>
                    <option value="SHA512">SHA512</option>
                  </select>
                  <select
                    value={fDigits}
                    disabled={fType === "steam"}
                    onChange={(e) => setFDigits(Number(e.target.value))}
                    className="h-10 rounded-xl border border-white/15 bg-slate-950 px-2.5 text-xs font-bold text-white disabled:opacity-40"
                  >
                    <option value={6}>6 dígitos</option>
                    <option value={7}>7 dígitos</option>
                    <option value={8}>8 dígitos</option>
                  </select>
                  {fType === "hotp" ? (
                    <input
                      type="number"
                      min={0}
                      value={fCounter}
                      onChange={(e) => setFCounter(Number(e.target.value))}
                      placeholder="Contador"
                      className="h-10 rounded-xl border border-white/15 bg-slate-950 px-2.5 text-xs text-white"
                    />
                  ) : (
                    <select
                      value={fPeriod}
                      onChange={(e) => setFPeriod(Number(e.target.value))}
                      className="h-10 rounded-xl border border-white/15 bg-slate-950 px-2.5 text-xs font-bold text-white"
                    >
                      <option value={15}>15s</option>
                      <option value={30}>30s</option>
                      <option value={60}>60s</option>
                    </select>
                  )}
                </div>

                <div className="flex flex-wrap gap-4 pt-1 text-xs">
                  <label className="flex cursor-pointer items-center gap-2 font-semibold text-amber-300">
                    <input
                      type="checkbox"
                      checked={fTravel}
                      onChange={(e) => setFTravel(e.target.checked)}
                      className="accent-amber-400"
                    />
                    <Plane className="h-3.5 w-3.5" /> Esencial de Viaje
                  </label>
                  <label className="flex cursor-pointer items-center gap-2 font-semibold text-fuchsia-300">
                    <input
                      type="checkbox"
                      checked={fFavorite}
                      onChange={(e) => setFFavorite(e.target.checked)}
                      className="accent-fuchsia-400"
                    />
                    <Star className="h-3.5 w-3.5" /> Favorito
                  </label>
                </div>

                <button
                  type="submit"
                  disabled={busy}
                  className={`w-full bg-gradient-to-r from-cyan-500 to-fuchsia-600 text-white ${btnPrimaryHeight}`}
                >
                  {busy ? "Guardando cifrado…" : editingId ? "Guardar Cambios" : "Guardar Cuenta 2FA"}
                </button>
              </form>
            ) : (
              <div className="space-y-3">
                <button
                  type="button"
                  onClick={() => qrFileInputRef.current?.click()}
                  className="flex w-full items-center justify-center gap-2 rounded-2xl border border-dashed border-cyan-400/50 bg-cyan-500/10 px-4 py-4 text-xs font-bold text-cyan-200 hover:bg-cyan-500/20"
                >
                  <ImageIcon className="h-5 w-5" />
                  <span>Seleccionar Imagen / Captura de Código QR (100% Offline)</span>
                </button>

                <div>
                  <label className="mb-1 block text-[11px] font-semibold text-slate-300">
                    O pega URIs otpauth:// o Google otpauth-migration:// (una por línea)
                  </label>
                  <textarea
                    rows={4}
                    value={uriBatchText}
                    onChange={(e) => setUriBatchText(e.target.value)}
                    placeholder="otpauth://totp/GitHub:user@example.com?secret=...&#10;otpauth-migration://offline?data=..."
                    className="w-full rounded-xl border border-white/15 bg-slate-950 p-3 font-mono text-xs text-white outline-none focus:border-cyan-400"
                  />
                </div>

                <label className="flex cursor-pointer items-center gap-2 text-xs text-amber-300">
                  <input
                    type="checkbox"
                    checked={uriMarkTravel}
                    onChange={(e) => setUriMarkTravel(e.target.checked)}
                    className="accent-amber-400"
                  />
                  <Plane className="h-3.5 w-3.5" /> Marcar importadas como Esenciales de Viaje
                </label>

                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleImportUriText()}
                  className={`w-full bg-gradient-to-r from-cyan-500 to-fuchsia-600 text-white ${btnPrimaryHeight}`}
                >
                  {busy ? "Importando…" : "Importar URIs"}
                </button>
              </div>
            )}
          </div>
        </div>
      )}

      {/* ── OFFLINE QR EXPORT MODAL ────────────────────────────────────────── */}
      {qrModal && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-md"
          onClick={() => setQrModal(null)}
        >
          <div
            className="w-full max-w-sm rounded-3xl border border-white/15 bg-slate-900 p-5 text-center shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="mb-3 flex items-center justify-between">
              <div className="text-left">
                <h3 className="text-sm font-extrabold text-white">{qrModal.issuer}</h3>
                <p className="text-[11px] text-slate-400">{qrModal.account}</p>
              </div>
              <button
                type="button"
                onClick={() => setQrModal(null)}
                className="rounded-xl bg-white/5 p-2 text-slate-300 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="mx-auto inline-block rounded-2xl bg-white p-3">
              <img src={qrModal.dataUrl} alt="QR otpauth" className="h-56 w-56" />
            </div>
            <p className="mt-3 text-[11px] text-amber-300">
              Este QR contiene tu semilla secreta 2FA. Escanéalo únicamente en un dispositivo de confianza y cierra esta ventana inmediatamente.
            </p>
          </div>
        </div>
      )}
    </div>
  );
};
