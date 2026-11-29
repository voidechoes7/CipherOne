import React, { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { open as openDialog, save as saveDialog } from "@tauri-apps/plugin-dialog";
import {
  CheckCircle2,
  Eraser,
  FileDown,
  FileText,
  Fingerprint,
  FolderOpen,
  Lock,
  Printer,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { HUB_THEMES, type HubThemeId } from "../../lib/hubPrefs";
import { UiLayoutPicker } from "../../components/UiLayoutPicker";
import type { ModuleUiLayoutChoice, UiLayoutId } from "../../lib/uiLayoutPrefs";

export interface CipherKitModuleProps {
  isActive?: boolean;
  lockSignal?: number;
  biometricGateEnabled?: boolean;
  biometricLabel?: string;
  onToggleBiometricGate?: (enabled: boolean) => Promise<boolean>;
  uiLayout?: UiLayoutId;
  uiLayoutChoice?: ModuleUiLayoutChoice;
  hubUiLayout?: UiLayoutId;
  onChangeUiLayout?: (choice: ModuleUiLayoutChoice) => void;
}

type PaperSize = "letter" | "a4";
type KitTab = "builder" | "settings";

interface RecoveryKitRequest {
  title: string;
  owner_label: string;
  paper_size: PaperSize;
  vault_name: string;
  vault_location: string;
  recovery_key: string;
  public_key_or_fingerprint: string;
  include_bip39_grid: boolean;
  include_master_password_box: boolean;
  include_custody_tracker: boolean;
  emergency_notes: string;
}

interface GeneratedKitMeta {
  document_id: string;
  generated_utc: string;
  byte_len: number;
  paper_size: PaperSize;
}

interface KitSavedResult {
  saved_path: string;
  meta: GeneratedKitMeta;
}

const THEME_KEY = "cipherone_kit_theme_v1";

function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

function isIos(): boolean {
  return typeof navigator !== "undefined" && /iPhone|iPad|iPod/i.test(navigator.userAgent);
}

function isMobile(): boolean {
  return typeof navigator !== "undefined" && /Android|iPhone|iPad|iPod/i.test(navigator.userAgent);
}

function loadKitTheme(): HubThemeId {
  try {
    const raw = localStorage.getItem(THEME_KEY);
    if (raw && HUB_THEMES.some((t) => t.id === raw)) return raw as HubThemeId;
  } catch {
    // ignore
  }
  return "liquid-obsidian";
}

const INITIAL_FORM: RecoveryKitRequest = {
  title: "CipherOne Cold-Storage Emergency Recovery Kit",
  owner_label: "",
  paper_size: "letter",
  vault_name: "",
  vault_location: "En mi iPhone -> CipherOne / Respaldo SSD USB",
  recovery_key: "",
  public_key_or_fingerprint: "",
  include_bip39_grid: true,
  include_master_password_box: true,
  include_custody_tracker: true,
  emergency_notes:
    "Instalar CipherOne offline (iOS/Android/Windows/Linux) para abrir bovedas CVZ/KDBX o verificar firmas Ed25519. Guardar esta hoja en caja fuerte ignifuga.",
};

export const CipherKitApp: React.FC<CipherKitModuleProps> = ({
  lockSignal = 0,
  biometricGateEnabled = false,
  biometricLabel = "Face ID",
  onToggleBiometricGate,
  uiLayout = "classic",
  uiLayoutChoice = "inherit",
  hubUiLayout = "classic",
  onChangeUiLayout,
}) => {
  const [tab, setTab] = useState<KitTab>("builder");
  const [theme, setTheme] = useState<HubThemeId>(loadKitTheme);
  const [form, setForm] = useState<RecoveryKitRequest>(INITIAL_FORM);
  const [customOutputFolder, setCustomOutputFolder] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [savedResult, setSavedResult] = useState<KitSavedResult | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const changeTheme = (next: HubThemeId) => {
    setTheme(next);
    try {
      localStorage.setItem(THEME_KEY, next);
    } catch {
      // ignore
    }
  };

  // Wipe ephemeral form secrets immediately on Lock All / Zeroize
  useEffect(() => {
    if (lockSignal > 0) {
      setForm(INITIAL_FORM);
      setSavedResult(null);
      setNotice(null);
    }
  }, [lockSignal]);

  const handleClearRam = () => {
    setForm(INITIAL_FORM);
    setSavedResult(null);
    setError(null);
    setNotice("Formulario limpiado de memoria RAM.");
  };

  const applyPreset = (preset: "master" | "bip39" | "vault") => {
    setError(null);
    setSavedResult(null);
    if (preset === "master") {
      setForm({
        ...INITIAL_FORM,
        title: "CipherOne Master Security Recovery Kit",
        include_bip39_grid: true,
        include_master_password_box: true,
        include_custody_tracker: true,
      });
    } else if (preset === "bip39") {
      setForm({
        ...INITIAL_FORM,
        title: "BIP-39 / Diceware 24-Word Cold-Storage Plate",
        vault_name: "Hardware Wallet / Seed Phrase",
        include_bip39_grid: true,
        include_master_password_box: true,
        include_custody_tracker: true,
      });
    } else {
      setForm({
        ...INITIAL_FORM,
        title: "CipherVault + CipherPass Recovery Sheet",
        vault_name: "Personal Fortress + KDBX 4.1",
        include_bip39_grid: false,
        include_master_password_box: true,
        include_custody_tracker: true,
      });
    }
  };

  const handlePickOutputFolder = async () => {
    setError(null);
    if (!isTauriRuntime()) return;
    try {
      if (isIos()) {
        const picked = await invoke<string | null>("cipherone_pick_ios_folder");
        if (picked) setCustomOutputFolder(picked);
      } else if (!isMobile()) {
        const picked = await openDialog({
          directory: true,
          multiple: false,
          title: "Seleccionar carpeta para guardar el PDF de CipherKit",
        });
        if (typeof picked === "string") setCustomOutputFolder(picked);
      }
    } catch (err) {
      setError(String(err));
    }
  };

  const handleGenerateAndSavePdf = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setSavedResult(null);
    if (!form.title.trim()) {
      setError("El título del Recovery Kit no puede estar vacío.");
      return;
    }
    setBusy(true);
    try {
      let dstPath: string | null = customOutputFolder.trim() || null;
      if (!dstPath && !isMobile() && isTauriRuntime()) {
        const chosen = await saveDialog({
          defaultPath: "CipherOne-Recovery-Kit.pdf",
          title: "Guardar Emergency Recovery Kit PDF",
          filters: [{ name: "PDF Document", extensions: ["pdf"] }],
        });
        if (typeof chosen !== "string") {
          setBusy(false);
          return;
        }
        dstPath = chosen;
      }

      const res = await invoke<KitSavedResult>("kit_save_pdf", {
        req: form,
        dstPath,
      });
      setSavedResult(res);
      setNotice(
        `PDF vectorial generado 100% offline (${(res.meta.byte_len / 1024).toFixed(1)} KiB) → ${res.saved_path}`
      );
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleSecureDeleteSavedPdf = async () => {
    if (!savedResult || !isTauriRuntime()) return;
    setError(null);
    setBusy(true);
    try {
      await invoke<boolean>("kit_secure_delete_pdf", {
        path: savedResult.saved_path,
      });
      setSavedResult(null);
      setNotice("PDF sobrescrito con ceros y eliminado de forma segura del dispositivo.");
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const isTouch = uiLayout === "touch-bento";
  const isPro = uiLayout === "vault-pro";
  const isStudio = uiLayout === "neo-studio";

  return (
    <div
      className="mod-hub mod-kit relative flex h-full w-full flex-col overflow-hidden"
      data-hub-theme={theme}
      data-module-layout={uiLayout}
    >
      <div aria-hidden="true" className="hub-mesh-bg pointer-events-none fixed inset-0" />

      {/* Header */}
      <header className="hub-glass-bar relative z-10 shrink-0 border-b px-4 py-3">
        <div className="mx-auto flex max-w-4xl items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <img
              src="/kit-logo.png"
              alt="CipherKit"
              className={isTouch ? "h-11 w-11 rounded-2xl object-cover ring-1 ring-white/20" : "h-10 w-10 rounded-xl object-cover ring-1 ring-white/20"}
            />
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base font-extrabold tracking-tight sm:text-lg">
                  Cipher<span className="hub-accent-text">Kit</span>
                </h1>
                <span className="hub-glass-pill rounded-full px-2 py-0.5 font-mono text-[10px] font-bold">
                  PDF 1.4 Offline
                </span>
              </div>
              <p className="hub-muted text-[11px]">
                Hojas Imprimibles Cold-Storage con QR Vectorial · Solo RAM
              </p>
            </div>
          </div>

          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => setTab(tab === "settings" ? "builder" : "settings")}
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
              title="Ajustes y Face ID de CipherKit"
            >
              <Settings className="h-4 w-4" />
              <span className="hidden sm:inline">Ajustes</span>
            </button>
            <button
              type="button"
              onClick={handleClearRam}
              className={`hub-glass-pill inline-flex items-center gap-1.5 font-semibold transition active:scale-95 ${
                isTouch
                  ? "h-11 rounded-2xl px-3.5 text-xs"
                  : isStudio
                    ? "h-9 rounded-full px-3.5 text-xs"
                    : "rounded-xl px-3 py-1.5 text-xs"
              }`}
              title="Borrar todos los campos del formulario en RAM"
            >
              <Eraser className="h-4 w-4" />
              <span className="hidden sm:inline">Limpiar RAM</span>
            </button>
          </div>
        </div>

        <nav
          className={`mx-auto mt-3 flex max-w-4xl ${
            isTouch
              ? "grid grid-cols-2 gap-2"
              : isStudio
                ? "inline-flex gap-1 rounded-full border border-white/12 bg-black/20 p-1"
                : "gap-1.5"
          }`}
        >
          <button
            type="button"
            onClick={() => setTab("builder")}
            className={`inline-flex items-center justify-center gap-1.5 border font-semibold transition active:scale-95 ${
              isTouch
                ? "h-12 rounded-2xl px-4 text-xs font-bold"
                : isStudio
                  ? "rounded-full px-4 py-2 text-xs"
                  : isPro
                    ? "h-10 rounded-xl px-4 text-xs font-bold"
                    : "rounded-xl px-3 py-1.5 text-xs"
            } ${
              tab === "builder"
                ? isPro
                  ? "border-blue-500 bg-blue-600 text-white shadow-sm"
                  : "border-cyan-400/50 bg-cyan-500/20 text-cyan-400"
                : "hub-glass-subtle opacity-80"
            }`}
          >
            <Printer className={isTouch ? "h-4.5 w-4.5" : "h-3.5 w-3.5"} />
            Constructor PDF
          </button>
          <button
            type="button"
            onClick={() => setTab("settings")}
            className={`inline-flex items-center justify-center gap-1.5 border font-semibold transition active:scale-95 ${
              isTouch
                ? "h-12 rounded-2xl px-4 text-xs font-bold"
                : isStudio
                  ? "rounded-full px-4 py-2 text-xs"
                  : isPro
                    ? "h-10 rounded-xl px-4 text-xs font-bold"
                    : "rounded-xl px-3 py-1.5 text-xs"
            } ${
              tab === "settings"
                ? isPro
                  ? "border-blue-500 bg-blue-600 text-white shadow-sm"
                  : "border-cyan-400/50 bg-cyan-500/20 text-cyan-400"
                : "hub-glass-subtle opacity-80"
            }`}
          >
            <Settings className={isTouch ? "h-4.5 w-4.5" : "h-3.5 w-3.5"} />
            Ajustes
          </button>
        </nav>
      </header>

      <main className="cipherone-safe-bottom relative z-10 flex-1 overflow-y-auto px-4 py-4">
        <div className="mx-auto max-w-4xl space-y-4">
          {error && (
            <div className="flex items-start gap-2 rounded-2xl border border-rose-500/40 bg-rose-500/15 px-4 py-3 text-xs text-rose-300">
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}
          {notice && (
            <div className="flex items-start gap-2 rounded-2xl border border-emerald-500/40 bg-emerald-500/15 px-4 py-3 text-xs text-emerald-300">
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
              <span className="break-all">{notice}</span>
            </div>
          )}

          {tab === "builder" && (
            <form
              onSubmit={(e) => void handleGenerateAndSavePdf(e)}
              className="space-y-4"
            >
              {/* OPSEC Notice + Presets */}
              <div className="hub-glass-card space-y-3 rounded-3xl p-5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-xs font-bold">
                    <Sparkles className="h-4 w-4 hub-accent-text" />
                    <span>Plantillas Rápidas</span>
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    <button
                      type="button"
                      onClick={() => applyPreset("master")}
                      className="hub-glass-pill rounded-xl px-2.5 py-1 text-[11px] font-semibold"
                    >
                      Master Suite
                    </button>
                    <button
                      type="button"
                      onClick={() => applyPreset("bip39")}
                      className="hub-glass-pill rounded-xl px-2.5 py-1 text-[11px] font-semibold"
                    >
                      BIP-39 24 Palabras
                    </button>
                    <button
                      type="button"
                      onClick={() => applyPreset("vault")}
                      className="hub-glass-pill rounded-xl px-2.5 py-1 text-[11px] font-semibold"
                    >
                      CipherVault / Pass
                    </button>
                  </div>
                </div>
                <p className="hub-muted text-[11px] leading-relaxed">
                  <strong>OPSEC Cold-Storage:</strong> deja vacíos los campos más críticos para
                  escribir tu Master Password o semilla de 24 palabras <strong>a mano con pluma</strong>{" "}
                  después de imprimir. El PDF se construye en Rust 100% offline en RAM.
                </p>
              </div>

              {/* Form Fields */}
              <div className="hub-glass-card space-y-3.5 rounded-3xl p-5">
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                  <div className="sm:col-span-2 space-y-1">
                    <label className="text-[11px] font-semibold">Título del Documento</label>
                    <input
                      type="text"
                      value={form.title}
                      onChange={(e) => setForm({ ...form, title: e.target.value })}
                      className="hub-glass-subtle w-full rounded-xl px-3 py-2 text-xs outline-none focus:border-cyan-400"
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="text-[11px] font-semibold">Tamaño de Papel</label>
                    <select
                      value={form.paper_size}
                      onChange={(e) =>
                        setForm({ ...form, paper_size: e.target.value as PaperSize })
                      }
                      className="hub-glass-subtle w-full rounded-xl px-3 py-2 text-xs outline-none"
                    >
                      <option value="letter" className="bg-slate-900 text-white">
                        US Letter (Carta)
                      </option>
                      <option value="a4" className="bg-slate-900 text-white">
                        ISO A4
                      </option>
                    </select>
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div className="space-y-1">
                    <label className="text-[11px] font-semibold">Propietario / Alias</label>
                    <input
                      type="text"
                      placeholder="Opcional (o llenar a mano)"
                      value={form.owner_label}
                      onChange={(e) => setForm({ ...form, owner_label: e.target.value })}
                      className="hub-glass-subtle w-full rounded-xl px-3 py-2 text-xs outline-none"
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="text-[11px] font-semibold">Nombre de Bóveda</label>
                    <input
                      type="text"
                      placeholder="Ej. Personal Fortress Vault"
                      value={form.vault_name}
                      onChange={(e) => setForm({ ...form, vault_name: e.target.value })}
                      className="hub-glass-subtle w-full rounded-xl px-3 py-2 text-xs outline-none"
                    />
                  </div>
                </div>

                <div className="space-y-1">
                  <label className="text-[11px] font-semibold">Ubicación Física / Digital</label>
                  <input
                    type="text"
                    value={form.vault_location}
                    onChange={(e) => setForm({ ...form, vault_location: e.target.value })}
                    className="hub-glass-subtle w-full rounded-xl px-3 py-2 font-mono text-[11px] outline-none"
                  />
                </div>

                <div className="space-y-1">
                  <label className="text-[11px] font-semibold">
                    Llave Pública o Fingerprint (dibuja QR vectorial en el PDF)
                  </label>
                  <input
                    type="text"
                    placeholder="Ej. CSIGN-XXXX-XXXX-XXXX-XXXX o llave pública Ed25519 / ML-KEM-1024"
                    value={form.public_key_or_fingerprint}
                    onChange={(e) =>
                      setForm({ ...form, public_key_or_fingerprint: e.target.value })
                    }
                    className="hub-glass-subtle w-full rounded-xl px-3 py-2 font-mono text-[11px] outline-none"
                  />
                </div>

                <div className="space-y-1">
                  <label className="text-[11px] font-semibold">
                    Recovery Key (opcional — déjalo vacío para línea punteada manuscrita)
                  </label>
                  <input
                    type="text"
                    placeholder="Opcional: pegar Recovery Key o dejar en blanco para escribir con pluma"
                    value={form.recovery_key}
                    onChange={(e) => setForm({ ...form, recovery_key: e.target.value })}
                    className="hub-glass-subtle w-full rounded-xl px-3 py-2 font-mono text-[11px] outline-none"
                  />
                </div>

                {/* Section Toggles */}
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                  <label className="hub-glass-subtle flex cursor-pointer items-center gap-2 rounded-2xl px-3 py-2.5 text-xs">
                    <input
                      type="checkbox"
                      checked={form.include_bip39_grid}
                      onChange={(e) =>
                        setForm({ ...form, include_bip39_grid: e.target.checked })
                      }
                    />
                    <span>Cuadrícula BIP-39 (24 palabras)</span>
                  </label>
                  <label className="hub-glass-subtle flex cursor-pointer items-center gap-2 rounded-2xl px-3 py-2.5 text-xs">
                    <input
                      type="checkbox"
                      checked={form.include_master_password_box}
                      onChange={(e) =>
                        setForm({ ...form, include_master_password_box: e.target.checked })
                      }
                    />
                    <span>Caja Master Password (pluma)</span>
                  </label>
                  <label className="hub-glass-subtle flex cursor-pointer items-center gap-2 rounded-2xl px-3 py-2.5 text-xs">
                    <input
                      type="checkbox"
                      checked={form.include_custody_tracker}
                      onChange={(e) =>
                        setForm({ ...form, include_custody_tracker: e.target.checked })
                      }
                    />
                    <span>Checklist de Custodia</span>
                  </label>
                </div>

                <div className="space-y-1">
                  <label className="text-[11px] font-semibold">Instrucciones de Emergencia</label>
                  <textarea
                    rows={3}
                    value={form.emergency_notes}
                    onChange={(e) => setForm({ ...form, emergency_notes: e.target.value })}
                    className="hub-glass-subtle w-full rounded-2xl p-3 text-xs outline-none"
                  />
                </div>

                {/* Output folder (iOS native folder picker supported!) */}
                <div className="space-y-1.5 border-t border-white/10 pt-3">
                  <label className="text-[11px] font-semibold">
                    Carpeta Destino ({isIos() ? "iOS Files → CipherOne → CipherKit por defecto" : "Opcional"})
                  </label>
                  <div className="flex gap-2">
                    <input
                      type="text"
                      readOnly
                      value={customOutputFolder}
                      placeholder={
                        isIos()
                          ? "Por defecto: En mi iPhone → CipherOne → CipherKit"
                          : "Preguntar al guardar"
                      }
                      className="hub-glass-subtle flex-1 truncate rounded-xl px-3 py-2 font-mono text-[11px]"
                    />
                    <button
                      type="button"
                      onClick={() => void handlePickOutputFolder()}
                      className="hub-glass-pill inline-flex shrink-0 items-center gap-1.5 rounded-xl px-3 py-2 text-xs font-semibold"
                    >
                      <FolderOpen className="h-3.5 w-3.5" />
                      <span>Elegir Carpeta</span>
                    </button>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 pt-1">
                  <button
                    type="submit"
                    disabled={busy}
                    className="inline-flex items-center gap-2 rounded-2xl bg-gradient-to-r from-emerald-500 via-teal-500 to-cyan-600 px-5 py-3 text-xs font-bold text-white shadow-lg transition hover:brightness-110 active:scale-95 disabled:opacity-50"
                  >
                    <FileDown className="h-4 w-4" />
                    <span>{busy ? "Generando PDF…" : "Generar y Guardar Kit PDF"}</span>
                  </button>
                </div>

                {savedResult && (
                  <div className="hub-glass-subtle flex flex-col gap-2.5 rounded-2xl p-3.5 text-xs">
                    <div className="flex items-start gap-2.5">
                      <FileText className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                      <div className="min-w-0 space-y-0.5">
                        <div className="font-bold text-emerald-400">
                          Documento {savedResult.meta.document_id} listo para imprimir
                        </div>
                        <div className="break-all font-mono text-[10px] hub-muted">
                          {savedResult.saved_path}
                        </div>
                        <div className="text-[10px] hub-muted">
                          Ábrelo desde la app <strong>Archivos</strong> para visualizarlo o enviarlo a
                          una impresora local por cable/AirPrint. Cuando termines de imprimir, bórralo
                          con el botón seguro de abajo.
                        </div>
                      </div>
                    </div>
                    <div className="flex justify-end">
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => void handleSecureDeleteSavedPdf()}
                        className="inline-flex items-center gap-1.5 rounded-xl border border-rose-400/40 bg-rose-500/15 px-3 py-1.5 text-[11px] font-bold text-rose-300 transition hover:bg-rose-500/25 active:scale-95 disabled:opacity-50"
                      >
                        <Eraser className="h-3.5 w-3.5" />
                        <span>Borrar PDF de forma segura (0x00)</span>
                      </button>
                    </div>
                  </div>
                )}
              </div>
            </form>
          )}

          {tab === "settings" && (
            <div className="space-y-4">
              {onChangeUiLayout && (
                <section className="hub-glass-card space-y-3 rounded-3xl p-5">
                  <UiLayoutPicker
                    value={uiLayoutChoice}
                    hubLayout={hubUiLayout}
                    allowInherit
                    title="Interfaz de CipherKit (UI Independiente)"
                    subtitle="Personaliza botones grandes, vista clara Bitwarden Pro o Neo Studio solo para CipherKit sin tocar tu UI Base."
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
                        Bloqueo de Acceso a CipherKit ({biometricLabel})
                      </h2>
                      <p className="hub-muted mt-1 text-xs">
                        Solicita {biometricLabel} antes de entrar a CipherKit desde el Master Hub.
                        Activar o desactivar requiere verificación biométrica.
                      </p>
                    </div>
                    <span className="hub-glass-pill rounded-full px-2.5 py-0.5 font-mono text-[10px] font-bold">
                      {biometricGateEnabled ? "ON" : "OFF"}
                    </span>
                  </div>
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
                              ? `Bloqueo con ${biometricLabel} activado para CipherKit.`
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
                </section>
              )}

              <section className="hub-glass-card flex items-start gap-2.5 rounded-3xl p-4 text-xs hub-muted">
                <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                <span>
                  CipherKit genera PDF 1.4 puro en Rust con códigos QR vectoriales sin librerías
                  externas ni acceso a internet. Ningún campo del formulario se guarda en localStorage.
                </span>
              </section>
            </div>
          )}
        </div>
      </main>
    </div>
  );
};

export default CipherKitApp;
