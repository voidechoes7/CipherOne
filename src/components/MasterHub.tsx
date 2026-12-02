import React, { useState } from "react";
import {
  ArrowRight,
  Check,
  ChevronRight,
  Cpu,
  FileSignature,
  Fingerprint,
  HardDrive,
  KeyRound,
  Layers,
  Lock,
  Moon,
  Palette,
  Printer,
  ScanFace,
  Shield,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Sun,
  WifiOff,
  X,
} from "lucide-react";
import {
  getHubLogoOption,
  getHubThemeOption,
  getHubUiStyleOption,
  HUB_LOGOS,
  HUB_THEMES,
  HUB_UI_STYLES,
  type BiometricGateMap,
  type HubBiometricCapability,
  type HubLogoId,
  type HubThemeId,
  type HubUiStyleId,
} from "../lib/hubPrefs";
import {
  getUiLayoutOption,
  resolveUiLayout,
  UI_LAYOUT_OPTIONS,
  UI_MODULE_LABELS,
  type ModuleUiLayoutChoice,
  type UiLayoutId,
  type UiLayoutMap,
} from "../lib/uiLayoutPrefs";
import { UiLayoutPicker } from "./UiLayoutPicker";

export type CipherOneModule = "vault" | "pass" | "keys" | "genx" | "sign" | "kit";

interface MasterHubProps {
  vaultUnlockedCount: number;
  passUnlocked: boolean;
  signUnlockedCount: number;
  keysUnlocked: boolean;
  lockingAll: boolean;
  hubLogo: HubLogoId;
  hubTheme: HubThemeId;
  hubUiStyle: HubUiStyleId;
  uiLayoutMap: UiLayoutMap;
  iconStatus?: string | null;
  biometricGates: BiometricGateMap;
  biometricCap: HubBiometricCapability;
  showIntro: boolean;
  onChangeLogo: (id: HubLogoId) => void;
  onChangeTheme: (id: HubThemeId) => void;
  onChangeUiStyle: (id: HubUiStyleId) => void;
  onChangeHubUiLayout: (layout: UiLayoutId) => void;
  onChangeModuleUiLayout: (mod: CipherOneModule, choice: ModuleUiLayoutChoice) => void;
  onApplyUiLayoutAll: (layout: UiLayoutId) => void;
  onToggleShowIntro: (show: boolean) => void;
  onSelectModule: (mod: CipherOneModule) => void;
  onLockAll: () => void;
}

const MODULE_LIST: CipherOneModule[] = ["vault", "pass", "keys", "genx", "sign", "kit"];

export const MasterHub: React.FC<MasterHubProps> = ({
  vaultUnlockedCount,
  passUnlocked,
  signUnlockedCount,
  keysUnlocked,
  lockingAll,
  hubLogo,
  hubTheme,
  hubUiStyle,
  uiLayoutMap,
  iconStatus = null,
  biometricGates,
  biometricCap,
  showIntro,
  onChangeLogo,
  onChangeTheme,
  onChangeUiStyle,
  onChangeHubUiLayout,
  onChangeModuleUiLayout,
  onApplyUiLayoutAll,
  onToggleShowIntro,
  onSelectModule,
  onLockAll,
}) => {
  const [prefsOpen, setPrefsOpen] = useState(false);
  const [appliedAllNotice, setAppliedAllNotice] = useState<string | null>(null);
  const anyUnlocked =
    vaultUnlockedCount > 0 || passUnlocked || signUnlockedCount > 0 || keysUnlocked;
  const activeLogo = getHubLogoOption(hubLogo);
  const activeTheme = getHubThemeOption(hubTheme);
  const activeUiStyle = getHubUiStyleOption(hubUiStyle);
  const hubLayout = uiLayoutMap.hub;
  const activeLayoutOpt = getUiLayoutOption(hubLayout);
  const isLight = activeTheme.mode === "light";
  const BioIcon = biometricCap.label.toLowerCase().includes("face") ? ScanFace : Fingerprint;

  const toggleLightDarkQuick = () => {
    if (isLight) {
      onChangeTheme("liquid-obsidian");
    } else {
      onChangeTheme("liquid-porcelain");
    }
  };

  const handleApplyAll = (layout: UiLayoutId) => {
    onApplyUiLayoutAll(layout);
    const opt = getUiLayoutOption(layout);
    setAppliedAllNotice(`Interfaz "${opt.name}" aplicada al Hub y a las 6 apps.`);
    setTimeout(() => setAppliedAllNotice(null), 3500);
  };

  const cards: {
    id: CipherOneModule;
    name: string;
    edition: string;
    shortDesc: string;
    subtitle: string;
    logo: string;
    accentText: string;
    accentGlow: string;
    accentBg: string;
    statusLabel: string;
    statusActive: boolean;
    icon: React.FC<{ className?: string }>;
    chips: string[];
  }[] = [
    {
      id: "vault",
      name: "CipherVault",
      edition: "Fortress · Full Edition",
      shortDesc: "Bóvedas cifradas, Move-to-Vault y ZIP/7z AES-256",
      subtitle:
        "Bóveda Zero-Knowledge de carpetas y archivos con Move-to-Vault, selector nativo en iOS Files, Cryptomator Format 8, .cvxenc y motor ZIP / 7z.",
      logo: "/vault-logo.png",
      accentText: isLight ? "text-sky-600" : "text-cyan-300",
      accentGlow: isLight
        ? "from-sky-400/18 via-cyan-300/8 to-transparent"
        : "from-cyan-500/20 via-sky-500/8 to-transparent",
      accentBg: isLight ? "bg-blue-600 text-white" : "bg-cyan-500 text-slate-950",
      statusLabel:
        vaultUnlockedCount > 0
          ? `${vaultUnlockedCount} bóveda${vaultUnlockedCount > 1 ? "s" : ""} abierta${vaultUnlockedCount > 1 ? "s" : ""}`
          : "Bloqueado",
      statusActive: vaultUnlockedCount > 0,
      icon: HardDrive,
      chips: ["iOS Files", "Move-to-Vault", "ZIP & 7z", ".cvxenc", "Argon2id"],
    },
    {
      id: "pass",
      name: "CipherPass",
      edition: "KDBX 4.1 · Post-Quantum",
      shortDesc: "Contraseñas KDBX 4.1, 2FA/TOTP y ML-KEM-1024",
      subtitle:
        "Gestor offline de contraseñas, códigos 2FA/TOTP, carpetas dedicadas, selector de carpetas iOS, Bitwarden y ML-KEM-1024.",
      logo: "/pass-logo.png",
      accentText: isLight ? "text-violet-600" : "text-violet-300",
      accentGlow: isLight
        ? "from-violet-400/18 via-indigo-300/8 to-transparent"
        : "from-violet-500/20 via-indigo-500/8 to-transparent",
      accentBg: isLight ? "bg-indigo-600 text-white" : "bg-violet-500 text-white",
      statusLabel: passUnlocked ? "Sesión abierta" : "Bloqueado",
      statusActive: passUnlocked,
      icon: KeyRound,
      chips: ["KDBX 4/4.1", "ML-KEM-1024", "TOTP 2FA", "Bitwarden", "iOS Files"],
    },
    {
      id: "keys",
      name: "CipherKeys",
      edition: "2FA TOTP/HOTP · Modo Viaje",
      shortDesc: "Autenticador 2FA Argon2id + XChaCha20, Modo Viaje y Aegis",
      subtitle:
        "Autenticador 2FA ultra seguro superior a Aegis: Argon2id 64/128 MiB + XChaCha20-Poly1305, exportación Solo Viaje, Aegis cifrado, QR offline y verificación Dry-Run.",
      logo: "/keys-logo.png",
      accentText: isLight ? "text-fuchsia-600" : "text-fuchsia-300",
      accentGlow: isLight
        ? "from-fuchsia-400/18 via-cyan-300/8 to-transparent"
        : "from-fuchsia-500/22 via-cyan-500/10 to-transparent",
      accentBg: isLight ? "bg-fuchsia-600 text-white" : "bg-fuchsia-500 text-white",
      statusLabel: keysUnlocked ? "2FA abierto" : "Bloqueado",
      statusActive: keysUnlocked,
      icon: ShieldCheck,
      chips: ["Argon2id", "XChaCha20", "Modo Viaje", "Aegis JSON", "Dry-Run"],
    },
    {
      id: "genx",
      name: "CipherGenX",
      edition: "CSPRNG Suite · Solo RAM",
      shortDesc: "Generador CSPRNG, Diceware, BIP-39 y QR",
      subtitle:
        "Generador criptográfico CSPRNG Rust, Diceware ES/EN, semillas BIP-39, bóveda Argon2id stateless y QR offline.",
      logo: "/genx-logo.png",
      accentText: isLight ? "text-emerald-600" : "text-emerald-300",
      accentGlow: isLight
        ? "from-emerald-400/18 via-teal-300/8 to-transparent"
        : "from-emerald-500/20 via-teal-500/8 to-transparent",
      accentBg: isLight ? "bg-emerald-600 text-white" : "bg-emerald-500 text-slate-950",
      statusLabel: "Memoria RAM efímera",
      statusActive: false,
      icon: Sparkles,
      chips: ["CSPRNG Rust", "Diceware", "BIP-39", "Argon2id", "QR Offline"],
    },
    {
      id: "sign",
      name: "CipherSign",
      edition: "Ed25519 · Digital Signatures",
      shortDesc: "Firmas Ed25519, .csig y hashes SHA/BLAKE3",
      subtitle:
        "Firma y verifica mensajes y archivos (.csig) con Ed25519 + Argon2id, calcula hashes streaming SHA-256/SHA-512/BLAKE3 y valida SHA256SUMS.",
      logo: "/sign-logo.png",
      accentText: isLight ? "text-amber-600" : "text-amber-300",
      accentGlow: isLight
        ? "from-amber-400/18 via-orange-300/8 to-transparent"
        : "from-amber-500/20 via-cyan-500/8 to-transparent",
      accentBg: isLight ? "bg-amber-600 text-white" : "bg-amber-400 text-slate-950",
      statusLabel:
        signUnlockedCount > 0
          ? `${signUnlockedCount} llave${signUnlockedCount > 1 ? "s" : ""} activa${signUnlockedCount > 1 ? "s" : ""}`
          : "Bloqueado",
      statusActive: signUnlockedCount > 0,
      icon: FileSignature,
      chips: ["Ed25519", "Mensajes", "Archivos .csig", "BLAKE3", "SHA256SUMS"],
    },
    {
      id: "kit",
      name: "CipherKit",
      edition: "Cold-Storage · PDF 1.4 Offline",
      shortDesc: "Hojas imprimibles PDF + QR vectorial BIP-39",
      subtitle:
        "Genera hojas imprimibles de recuperación en papel (Carta/A4) con QR vectorial, cuadrícula manuscrita BIP-39 de 24 palabras y checklist físico.",
      logo: "/kit-logo.png",
      accentText: isLight ? "text-teal-600" : "text-teal-300",
      accentGlow: isLight
        ? "from-teal-400/18 via-sky-300/8 to-transparent"
        : "from-teal-500/20 via-emerald-500/8 to-transparent",
      accentBg: isLight ? "bg-teal-600 text-white" : "bg-teal-400 text-slate-950",
      statusLabel: "Solo RAM · PDF Vectorial",
      statusActive: false,
      icon: Printer,
      chips: ["PDF Offline", "QR Vectorial", "BIP-39 Grid", "Carta / A4", "iOS Files"],
    },
  ];

  const vaultCard = cards[0];
  const secondaryCards = cards.slice(1);

  return (
    <div
      className={`mod-hub relative flex h-full w-full flex-col overflow-y-auto ${
        hubLayout === "vault-pro"
          ? "hub-layout-pro"
          : hubLayout === "touch-bento"
            ? "hub-layout-bento"
            : hubLayout === "neo-studio"
              ? "hub-layout-studio"
              : ""
      }`}
      data-hub-theme={hubTheme}
      data-hub-layout={hubLayout}
    >
      {/* Ambient backdrop (subdued in Bitwarden Pro) */}
      <div aria-hidden="true" className="hub-mesh-bg pointer-events-none fixed inset-0" />

      <div className="cipherone-safe-top cipherone-safe-bottom relative z-10 mx-auto flex w-full max-w-6xl flex-1 flex-col px-4 sm:px-6">
        {/* Top Header */}
        <header className="flex items-center justify-between gap-3 py-4 sm:py-6">
          <div className="flex items-center gap-3.5">
            <button
              type="button"
              onClick={() => setPrefsOpen(true)}
              title="Cambiar interfaz, logo o tema"
              className={`group relative shrink-0 overflow-hidden p-0.5 shadow-xl ring-1 ring-white/25 transition active:scale-95 ${
                hubLayout === "vault-pro"
                  ? "h-12 w-12 rounded-xl"
                  : hubLayout === "touch-bento"
                    ? "h-14 w-14 rounded-2xl"
                    : "h-13 w-13 rounded-[1.15rem]"
              }`}
            >
              <img
                src={activeLogo.src}
                alt="CipherOne"
                className="h-full w-full rounded-[inherit] object-cover transition duration-300 group-hover:scale-105"
              />
            </button>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-xl font-extrabold tracking-tight sm:text-2xl">
                  Cipher<span className="hub-accent-text">One</span>
                </h1>
                <span className="hub-glass-pill rounded-full px-2 py-0.5 font-mono text-[10px] font-bold">
                  v1.7.2
                </span>
              </div>
              <p className="hub-muted text-xs">
                {hubLayout === "classic"
                  ? `Master Suite Offline-First · ${activeUiStyle.name} · ${activeTheme.name}`
                  : `${activeLayoutOpt.name} · ${activeTheme.name}`}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {/* Quick Light/Dark Toggle */}
            <button
              type="button"
              onClick={toggleLightDarkQuick}
              className={`hub-glass-pill inline-flex items-center justify-center transition active:scale-95 ${
                hubLayout === "touch-bento"
                  ? "h-11 w-11 rounded-2xl"
                  : hubLayout === "vault-pro"
                    ? "h-10 w-10 rounded-xl"
                    : "h-9 w-9 rounded-2xl"
              }`}
              title={isLight ? "Cambiar a modo oscuro" : "Cambiar a modo claro"}
              aria-label="Cambiar modo claro/oscuro"
            >
              {isLight ? <Moon className="h-4 w-4" /> : <Sun className="h-4 w-4" />}
            </button>

            {/* Customize Hub (Interfaces, Logos & Themes) */}
            <button
              type="button"
              onClick={() => setPrefsOpen(true)}
              className={`hub-glass-pill inline-flex items-center gap-1.5 font-semibold transition active:scale-95 ${
                hubLayout === "touch-bento"
                  ? "h-11 rounded-2xl px-4 text-xs"
                  : hubLayout === "vault-pro"
                    ? "h-10 rounded-xl px-3.5 text-xs"
                    : "rounded-2xl px-3 py-2 text-xs"
              }`}
              title="Cambiar interfaz UI, logos y temas"
            >
              <SlidersHorizontal className="h-4 w-4 hub-accent-text" />
              <span>{hubLayout === "classic" ? "Estilo" : "UI & Ajustes"}</span>
            </button>

            {/* Global Lock All / Zeroize */}
            {hubLayout !== "touch-bento" && (
              <button
                type="button"
                onClick={onLockAll}
                disabled={lockingAll}
                className={`inline-flex items-center gap-1.5 border font-semibold transition active:scale-95 ${
                  hubLayout === "vault-pro"
                    ? "h-10 rounded-xl px-3.5 text-xs"
                    : "rounded-2xl px-3 py-2 text-xs"
                } ${
                  anyUnlocked
                    ? "border-amber-400/50 bg-amber-500/20 text-amber-300 shadow-[0_0_20px_rgba(245,158,11,0.22)] hover:bg-amber-500/30"
                    : "hub-glass-pill"
                }`}
                title="Bloquear todas las bóvedas, limpiar RAM y vaciar portapapeles"
              >
                <Lock className="h-3.5 w-3.5" />
                <span>{anyUnlocked ? "Lock All" : "Zeroize"}</span>
              </button>
            )}
          </div>
        </header>

        {/* ================================================================
            LAYOUT 1: BASE ORIGINAL (CLASSIC LIQUID GLASS — 100% UNTOUCHED)
           ================================================================ */}
        {hubLayout === "classic" && (
          <>
            {/* Security Status Pill Strip */}
            <div className="mb-5 flex flex-wrap items-center gap-2 text-[11px]">
              <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/12 px-3 py-1 font-medium text-emerald-400">
                <WifiOff className="h-3 w-3" />
                100% Offline
              </span>
              <span className="hub-glass-pill inline-flex items-center gap-1.5 rounded-full px-3 py-1 font-medium">
                <Cpu className="h-3 w-3 hub-accent-text" />
                5 Motores Rust Nativos
              </span>
              <span className="hub-glass-pill inline-flex items-center gap-1.5 rounded-full px-3 py-1 font-medium">
                <ShieldCheck className="h-3 w-3 text-violet-400" />
                Liquid Glass · RAM Zeroize
              </span>
            </div>

            {/* 5 Main Module Liquid Glass Cards */}
            <main className="grid flex-1 grid-cols-1 gap-4 pb-6 md:grid-cols-2 lg:grid-cols-3">
              {cards.map((card) => {
                const Icon = card.icon;
                const gateOn = biometricGates[card.id];
                return (
                  <button
                    key={card.id}
                    type="button"
                    onClick={() => onSelectModule(card.id)}
                    className="hub-glass-card group relative flex cursor-pointer flex-col justify-between overflow-hidden rounded-[1.85rem] p-5 text-left transition-all duration-200 hover:-translate-y-0.5 active:scale-[0.985]"
                  >
                    <div
                      aria-hidden="true"
                      className="pointer-events-none absolute inset-x-5 top-0 h-px bg-gradient-to-r from-transparent via-white/45 to-transparent"
                    />
                    <div
                      aria-hidden="true"
                      className={`pointer-events-none absolute inset-0 bg-gradient-to-br opacity-85 transition-opacity group-hover:opacity-100 ${card.accentGlow}`}
                    />

                    <div className="relative z-10 space-y-4">
                      <div className="flex items-start justify-between gap-2">
                        <div className="flex items-center gap-3">
                          <div className="h-14 w-14 shrink-0 overflow-hidden rounded-2xl shadow-lg ring-1 ring-white/20">
                            <img
                              src={card.logo}
                              alt={card.name}
                              className="h-full w-full object-cover transition duration-300 group-hover:scale-105"
                            />
                          </div>
                          <div>
                            <h2 className="text-lg font-bold tracking-tight">{card.name}</h2>
                            <div className={`text-[11px] font-semibold ${card.accentText}`}>
                              {card.edition}
                            </div>
                          </div>
                        </div>

                        <span className="hub-glass-subtle flex h-9 w-9 shrink-0 items-center justify-center rounded-xl transition group-hover:translate-x-0.5">
                          <ChevronRight className="h-4 w-4" />
                        </span>
                      </div>

                      <p className="hub-muted text-xs leading-relaxed sm:text-[13px]">
                        {card.subtitle}
                      </p>

                      <div className="flex flex-wrap gap-1.5">
                        {card.chips.map((chip) => (
                          <span
                            key={chip}
                            className="hub-glass-subtle rounded-lg px-2 py-0.5 font-mono text-[10px]"
                          >
                            {chip}
                          </span>
                        ))}
                      </div>
                    </div>

                    <div className="relative z-10 mt-5 flex items-center justify-between border-t border-white/10 pt-3.5">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span
                          className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${
                            card.statusActive
                              ? "border-emerald-400/40 bg-emerald-500/15 text-emerald-400"
                              : "hub-glass-subtle"
                          }`}
                        >
                          <span
                            className={`h-1.5 w-1.5 rounded-full ${
                              card.statusActive ? "animate-pulse bg-emerald-400" : "bg-slate-400"
                            }`}
                          />
                          {card.statusLabel}
                        </span>

                        {gateOn && (
                          <span
                            className="inline-flex items-center gap-1 rounded-full border border-cyan-400/35 bg-cyan-500/15 px-2 py-0.5 text-[10px] font-semibold text-cyan-400"
                            title={`Protegido con ${biometricCap.label} (configurado en Ajustes del módulo)`}
                          >
                            <BioIcon className="h-2.5 w-2.5" />
                            {biometricCap.label}
                          </span>
                        )}
                      </div>

                      <span
                        className={`inline-flex items-center gap-1 text-xs font-semibold ${card.accentText}`}
                      >
                        <Icon className="h-3.5 w-3.5" />
                        Abrir
                      </span>
                    </div>
                  </button>
                );
              })}
            </main>
          </>
        )}

        {/* ================================================================
            LAYOUT 2: BITWARDEN PRO (CLARO, DISTINGUIBLE, ENTERPRISE ROWS)
           ================================================================ */}
        {hubLayout === "vault-pro" && (
          <main className="flex flex-1 flex-col gap-4 pb-6">
            {/* Clean Security Overview Bar */}
            <section
              className={`grid grid-cols-3 gap-2.5 rounded-2xl border p-3.5 sm:p-4 ${
                isLight
                  ? "border-slate-200 bg-white shadow-sm"
                  : "border-slate-700/80 bg-slate-900/95 shadow-md"
              }`}
            >
              <div className="flex flex-col">
                <span className="hub-muted text-[11px] font-semibold uppercase tracking-wide">
                  Estado
                </span>
                <span className="mt-0.5 flex items-center gap-1.5 text-sm font-bold text-emerald-500">
                  <WifiOff className="h-4 w-4 shrink-0" />
                  100% Offline
                </span>
              </div>
              <div className="flex flex-col border-l border-current/10 pl-3">
                <span className="hub-muted text-[11px] font-semibold uppercase tracking-wide">
                  Sesiones
                </span>
                <span className="mt-0.5 text-sm font-bold">
                  {vaultUnlockedCount + (passUnlocked ? 1 : 0) + signUnlockedCount} activas
                </span>
              </div>
              <div className="flex flex-col border-l border-current/10 pl-3">
                <span className="hub-muted text-[11px] font-semibold uppercase tracking-wide">
                  Seguridad
                </span>
                <span className="mt-0.5 flex items-center gap-1 text-sm font-bold">
                  <ShieldCheck className="h-4 w-4 shrink-0 text-blue-500" />
                  Zero-Know
                </span>
              </div>
            </section>

            {/* Structured Clear Bitwarden-style Module List */}
            <div className="space-y-3">
              {cards.map((card) => {
                const gateOn = biometricGates[card.id];
                const resolvedMod = resolveUiLayout(uiLayoutMap, card.id);
                return (
                  <div
                    key={card.id}
                    onClick={() => onSelectModule(card.id)}
                    role="button"
                    tabIndex={0}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        onSelectModule(card.id);
                      }
                    }}
                    className={`group flex cursor-pointer flex-col gap-3.5 rounded-2xl border p-4 transition-all sm:flex-row sm:items-center sm:justify-between sm:p-5 ${
                      isLight
                        ? "border-slate-200 bg-white shadow-sm hover:border-blue-400 hover:shadow-md"
                        : "border-slate-700/80 bg-slate-900/95 shadow-sm hover:border-blue-500/70"
                    }`}
                  >
                    <div className="flex min-w-0 items-center gap-3.5">
                      <img
                        src={card.logo}
                        alt={card.name}
                        className="h-14 w-14 shrink-0 rounded-2xl border border-current/15 object-cover shadow-sm"
                      />
                      <div className="min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <h2 className="text-base font-extrabold tracking-tight sm:text-lg">
                            {card.name}
                          </h2>
                          <span
                            className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-[11px] font-bold ${
                              card.statusActive
                                ? "bg-emerald-500/15 text-emerald-500"
                                : isLight
                                  ? "bg-slate-100 text-slate-600"
                                  : "bg-slate-800 text-slate-300"
                            }`}
                          >
                            <span
                              className={`h-1.5 w-1.5 rounded-full ${
                                card.statusActive ? "bg-emerald-500" : "bg-slate-400"
                              }`}
                            />
                            {card.statusLabel}
                          </span>
                          {gateOn && (
                            <span className="inline-flex items-center gap-1 rounded-full bg-blue-500/15 px-2 py-0.5 text-[10px] font-bold text-blue-500">
                              <BioIcon className="h-3 w-3" />
                              {biometricCap.label}
                            </span>
                          )}
                        </div>
                        <p className="hub-muted text-xs leading-snug sm:text-sm">
                          {card.shortDesc}
                        </p>
                        {uiLayoutMap[card.id] !== "inherit" && (
                          <div className="text-[10px] font-semibold text-blue-500">
                            UI propia: {getUiLayoutOption(resolvedMod).shortName}
                          </div>
                        )}
                      </div>
                    </div>

                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        onSelectModule(card.id);
                      }}
                      className={`inline-flex h-12 shrink-0 items-center justify-center gap-2 rounded-xl px-5 text-sm font-bold shadow-sm transition active:scale-95 ${
                        isLight
                          ? "bg-blue-600 text-white hover:bg-blue-700"
                          : "bg-blue-600 text-white hover:bg-blue-500"
                      }`}
                    >
                      <span>Abrir {card.name.replace("Cipher", "")}</span>
                      <ArrowRight className="h-4 w-4" />
                    </button>
                  </div>
                );
              })}
            </div>
          </main>
        )}

        {/* ================================================================
            LAYOUT 3: TOUCH PRO — BENTO XL (BOTONES GRANDES & 1 MANO)
           ================================================================ */}
        {hubLayout === "touch-bento" && (
          <main className="flex flex-1 flex-col gap-3.5 pb-6">
            {/* Hero Full-Width CipherVault Bento Tile */}
            <button
              type="button"
              onClick={() => onSelectModule("vault")}
              className={`group relative flex w-full cursor-pointer flex-col justify-between gap-4 overflow-hidden rounded-[2rem] border p-5 text-left transition active:scale-[0.98] sm:flex-row sm:items-center sm:p-6 ${
                isLight
                  ? "border-sky-300 bg-white shadow-md"
                  : "border-cyan-400/35 bg-gradient-to-br from-slate-900 via-slate-900 to-cyan-950/70 shadow-xl"
              }`}
            >
              <div className="flex items-center gap-4">
                <img
                  src={vaultCard.logo}
                  alt={vaultCard.name}
                  className="h-16 w-16 shrink-0 rounded-2xl object-cover shadow-lg ring-2 ring-cyan-400/35"
                />
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <h2 className="text-xl font-extrabold tracking-tight">CipherVault</h2>
                    <span
                      className={`rounded-full px-2.5 py-0.5 text-xs font-bold ${
                        vaultCard.statusActive
                          ? "bg-emerald-500/20 text-emerald-400"
                          : "bg-cyan-500/15 text-cyan-400"
                      }`}
                    >
                      {vaultCard.statusLabel}
                    </span>
                  </div>
                  <p className="hub-muted text-xs sm:text-sm">{vaultCard.shortDesc}</p>
                </div>
              </div>

              <span className="inline-flex h-13 w-full items-center justify-center gap-2 rounded-2xl bg-cyan-500 px-6 text-sm font-extrabold text-slate-950 shadow-lg sm:w-auto">
                <HardDrive className="h-5 w-5" />
                <span>Abrir Bóveda</span>
              </span>
            </button>

            {/* 2x2 Big Ergonomic Bento Grid for the other 4 apps */}
            <div className="grid flex-1 grid-cols-2 gap-3.5">
              {secondaryCards.map((card) => {
                const gateOn = biometricGates[card.id];
                return (
                  <button
                    key={card.id}
                    type="button"
                    onClick={() => onSelectModule(card.id)}
                    className={`group relative flex min-h-[170px] cursor-pointer flex-col justify-between overflow-hidden rounded-[1.85rem] border p-4 text-left transition active:scale-[0.97] sm:p-5 ${
                      isLight
                        ? "border-slate-200 bg-white shadow-sm hover:border-sky-400"
                        : "border-white/14 bg-slate-900/90 shadow-lg hover:border-cyan-400/45"
                    }`}
                  >
                    <div
                      aria-hidden="true"
                      className={`pointer-events-none absolute inset-0 bg-gradient-to-br opacity-50 ${card.accentGlow}`}
                    />
                    <div className="relative z-10 flex items-start justify-between gap-2">
                      <img
                        src={card.logo}
                        alt={card.name}
                        className="h-14 w-14 rounded-2xl object-cover shadow-md ring-1 ring-white/20"
                      />
                      <div className="flex flex-col items-end gap-1">
                        <span
                          className={`h-3 w-3 rounded-full ${
                            card.statusActive
                              ? "bg-emerald-400 shadow-[0_0_10px_#34d399]"
                              : "bg-slate-500/45"
                          }`}
                        />
                        {gateOn && <BioIcon className="h-4 w-4 hub-accent-text" />}
                      </div>
                    </div>

                    <div className="relative z-10 mt-3 space-y-1">
                      <h2 className="text-base font-extrabold tracking-tight sm:text-lg">
                        {card.name}
                      </h2>
                      <p className="hub-muted line-clamp-2 text-[11px] leading-snug sm:text-xs">
                        {card.shortDesc}
                      </p>
                      <div className={`pt-1 text-xs font-bold ${card.accentText}`}>
                        {card.statusLabel} →
                      </div>
                    </div>
                  </button>
                );
              })}
            </div>

            {/* Oversized Thumb-Zone Lock All / Zeroize Panic Bar */}
            <button
              type="button"
              onClick={onLockAll}
              disabled={lockingAll}
              className={`flex h-14 w-full items-center justify-center gap-2.5 rounded-2xl border text-sm font-extrabold transition active:scale-[0.98] ${
                anyUnlocked
                  ? "border-amber-400/60 bg-amber-500/20 text-amber-300 shadow-lg"
                  : isLight
                    ? "border-slate-300 bg-white text-slate-800 shadow-sm"
                    : "border-white/15 bg-slate-900/85 text-slate-100"
              }`}
            >
              <Lock className="h-5 w-5" />
              <span>
                {anyUnlocked
                  ? "Bloquear Todas las Bóvedas y Limpiar RAM"
                  : "Zeroize · Limpiar Memoria RAM y Portapapeles"}
              </span>
            </button>
          </main>
        )}

        {/* ================================================================
            LAYOUT 4: NEO STUDIO (MODERNO, STYLISH, QUICK DOCK + SPOTLIGHT)
           ================================================================ */}
        {hubLayout === "neo-studio" && (
          <main className="flex flex-1 flex-col gap-5 pb-6">
            {/* Floating Quick-Launch Capsule Dock */}
            <section
              className={`flex items-center justify-between gap-2 overflow-x-auto rounded-full border p-2 shadow-lg ${
                isLight
                  ? "border-slate-200/90 bg-white/95"
                  : "border-white/15 bg-slate-900/90"
              }`}
            >
              {cards.map((card) => (
                <button
                  key={card.id}
                  type="button"
                  onClick={() => onSelectModule(card.id)}
                  className={`flex shrink-0 items-center gap-2 rounded-full px-3.5 py-2 text-xs font-bold transition active:scale-95 ${
                    isLight
                      ? "hover:bg-slate-100"
                      : "hover:bg-white/10"
                  }`}
                >
                  <img
                    src={card.logo}
                    alt={card.name}
                    className="h-7 w-7 rounded-full object-cover ring-1 ring-white/25"
                  />
                  <span>{card.name.replace("Cipher", "")}</span>
                  {card.statusActive && (
                    <span className="h-2 w-2 rounded-full bg-emerald-400" />
                  )}
                </button>
              ))}
            </section>

            {/* Sleek Studio Cards */}
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              {cards.map((card, index) => {
                const gateOn = biometricGates[card.id];
                return (
                  <button
                    key={card.id}
                    type="button"
                    onClick={() => onSelectModule(card.id)}
                    className={`group relative flex cursor-pointer flex-col justify-between gap-4 overflow-hidden rounded-3xl border p-5 text-left transition-all hover:-translate-y-0.5 active:scale-[0.985] ${
                      index === 0 ? "md:col-span-2" : ""
                    } ${
                      isLight
                        ? "border-slate-200/90 bg-white shadow-[0_10px_30px_rgba(15,23,42,0.06)] hover:border-slate-300"
                        : "border-white/12 bg-slate-900/85 shadow-[0_16px_40px_rgba(0,0,0,0.4)] hover:border-white/25"
                    }`}
                  >
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex items-center gap-3.5">
                        <img
                          src={card.logo}
                          alt={card.name}
                          className="h-14 w-14 rounded-2xl object-cover shadow-md ring-1 ring-white/15"
                        />
                        <div>
                          <div className="flex items-center gap-2">
                            <h2 className="text-lg font-extrabold tracking-tight">{card.name}</h2>
                            {gateOn && (
                              <span className="rounded-full bg-cyan-500/15 px-2 py-0.5 text-[10px] font-bold text-cyan-400">
                                {biometricCap.label}
                              </span>
                            )}
                          </div>
                          <p className="hub-muted mt-0.5 text-xs">{card.shortDesc}</p>
                        </div>
                      </div>
                      <span
                        className={`inline-flex h-10 shrink-0 items-center gap-1.5 rounded-full px-4 text-xs font-bold transition group-hover:translate-x-0.5 ${card.accentBg}`}
                      >
                        Abrir
                        <ArrowRight className="h-3.5 w-3.5" />
                      </span>
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-2 border-t border-current/10 pt-3">
                      <div className="flex flex-wrap gap-1.5">
                        {card.chips.slice(0, 4).map((chip) => (
                          <span
                            key={chip}
                            className={`rounded-full px-2.5 py-0.5 text-[10px] font-semibold ${
                              isLight
                                ? "bg-slate-100 text-slate-600"
                                : "bg-white/8 text-slate-300"
                            }`}
                          >
                            {chip}
                          </span>
                        ))}
                      </div>
                      <span
                        className={`text-xs font-bold ${
                          card.statusActive ? "text-emerald-400" : "hub-muted"
                        }`}
                      >
                        ● {card.statusLabel}
                      </span>
                    </div>
                  </button>
                );
              })}
            </div>
          </main>
        )}

        {/* Bottom Zero-Knowledge Footer */}
        <footer className="hub-muted flex flex-wrap items-center justify-between gap-2 border-t border-white/10 py-3 text-[11px]">
          <div className="flex items-center gap-1.5">
            <Shield className="h-3.5 w-3.5 hub-accent-text" />
            <span>Zero-Knowledge · Sin telemetría · Criptografía local</span>
          </div>
          <span className="font-mono text-[10px]">
            UI: {activeLayoutOpt.shortName} · Logo: {activeLogo.name}
          </span>
        </footer>
      </div>

      {/* Personalization & Multi-UI Settings Modal */}
      {prefsOpen && (
        <div
          className="fixed inset-0 z-50 flex items-end justify-center bg-black/60 p-3 backdrop-blur-md sm:items-center"
          onClick={() => setPrefsOpen(false)}
        >
          <div
            className="hub-glass-card relative max-h-[90dvh] w-full max-w-xl overflow-y-auto rounded-[2rem] p-5 shadow-2xl sm:p-6"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="mb-5 flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <Palette className="h-5 w-5 hub-accent-text" />
                <div>
                  <h2 className="text-base font-bold">Personalizar CipherOne</h2>
                  <p className="hub-muted text-[11px]">
                    Elige una interfaz independiente para el Hub y cada app, además de logos y temas
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setPrefsOpen(false)}
                className="hub-glass-subtle flex h-9 w-9 items-center justify-center rounded-full transition active:scale-90"
                aria-label="Cerrar"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {/* 1. Structural Multi-UI Layout Switcher for Hub */}
            <section className="space-y-3">
              <UiLayoutPicker
                value={uiLayoutMap.hub}
                hubLayout={uiLayoutMap.hub}
                allowInherit={false}
                title="Interfaz de Usuario (UI) del Master Hub"
                subtitle="La UI Base original queda intacta. Prueba Bitwarden Pro, Touch XL o Neo Studio sin perder tus temas."
                onApplyAll={handleApplyAll}
                onChange={(next) => {
                  if (next !== "inherit") onChangeHubUiLayout(next);
                }}
                surface="hub"
              />
              {appliedAllNotice && (
                <p className="rounded-xl border border-emerald-400/40 bg-emerald-500/15 px-3 py-2 text-xs font-semibold text-emerald-300">
                  {appliedAllNotice}
                </p>
              )}
            </section>

            {/* 2. Per-App Independent UI Customizer */}
            <section className="mt-5 space-y-2.5 rounded-2xl border border-white/10 p-3.5">
              <div className="flex items-center gap-2">
                <Layers className="h-4 w-4 hub-accent-text" />
                <div>
                  <h3 className="text-xs font-bold uppercase tracking-wider">
                    UI Independiente por Aplicación
                  </h3>
                  <p className="hub-muted text-[10px]">
                    Personaliza cada módulo aparte (también editable dentro de Ajustes de cada app).
                  </p>
                </div>
              </div>
              <div className="space-y-2">
                {MODULE_LIST.map((mod) => {
                  const choice = uiLayoutMap[mod];
                  return (
                    <div
                      key={mod}
                      className="hub-glass-subtle flex flex-wrap items-center justify-between gap-2 rounded-xl px-3 py-2"
                    >
                      <span className="text-xs font-bold">{UI_MODULE_LABELS[mod]}</span>
                      <select
                        aria-label={`Interfaz para ${UI_MODULE_LABELS[mod]}`}
                        value={choice}
                        onChange={(e) =>
                          onChangeModuleUiLayout(mod, e.target.value as ModuleUiLayoutChoice)
                        }
                        className="rounded-lg border border-white/15 bg-slate-900/90 px-2.5 py-1.5 text-xs font-semibold text-slate-100 outline-none"
                      >
                        <option value="inherit">
                          Seguir al Hub ({getUiLayoutOption(uiLayoutMap.hub).shortName})
                        </option>
                        {UI_LAYOUT_OPTIONS.map((opt) => (
                          <option key={opt.id} value={opt.id}>
                            {opt.name}
                          </option>
                        ))}
                      </select>
                    </div>
                  );
                })}
              </div>
            </section>

            {/* 3. In-App & iOS Home Screen Logo Switcher */}
            <section className="mt-5 space-y-2.5">
              <h3 className="text-xs font-bold uppercase tracking-wider opacity-80">
                Logo de CipherOne
              </h3>
              <div className="grid grid-cols-3 gap-2.5 sm:grid-cols-5">
                {HUB_LOGOS.map((logo) => {
                  const selected = logo.id === hubLogo;
                  return (
                    <button
                      key={logo.id}
                      type="button"
                      onClick={() => onChangeLogo(logo.id)}
                      className={`relative flex flex-col items-center gap-1.5 rounded-2xl border p-2 text-center transition active:scale-95 ${
                        selected
                          ? "border-cyan-400 bg-cyan-500/15 shadow-[0_0_18px_rgba(6,182,212,0.28)]"
                          : "hub-glass-subtle"
                      }`}
                    >
                      <div className="relative h-12 w-12 overflow-hidden rounded-xl ring-1 ring-white/20">
                        <img
                          src={logo.src}
                          alt={logo.name}
                          className="h-full w-full object-cover"
                        />
                        {selected && (
                          <span className="absolute right-0.5 bottom-0.5 flex h-4 w-4 items-center justify-center rounded-full bg-cyan-500 text-white shadow">
                            <Check className="h-2.5 w-2.5" />
                          </span>
                        )}
                      </div>
                      <span className="line-clamp-1 text-[10px] font-semibold">{logo.tag}</span>
                    </button>
                  );
                })}
              </div>
              {iconStatus && (
                <p className="rounded-xl border border-cyan-400/35 bg-cyan-500/12 px-3 py-2 text-[11px] font-medium text-cyan-300">
                  {iconStatus}
                </p>
              )}
              <p className="hub-muted text-[10px]">
                En iOS, cambiar el logo también actualiza el ícono nativo de CipherOne en tu pantalla
                de inicio (SpringBoard).
              </p>
            </section>

            {/* 4. Legacy Base Glass Style Tweaks (visible when Base Original is active) */}
            {hubLayout === "classic" && (
              <section className="mt-5 space-y-2.5">
                <h3 className="text-xs font-bold uppercase tracking-wider opacity-80">
                  Acabado de la UI Base
                </h3>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  {HUB_UI_STYLES.map((style) => {
                    const selected = style.id === hubUiStyle;
                    return (
                      <button
                        key={style.id}
                        type="button"
                        onClick={() => onChangeUiStyle(style.id)}
                        className={`flex flex-col gap-1 rounded-2xl border px-3 py-2.5 text-left transition active:scale-95 ${
                          selected
                            ? "border-cyan-400 bg-cyan-500/15 shadow-[0_0_16px_rgba(6,182,212,0.22)]"
                            : "hub-glass-subtle"
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-bold">{style.name}</span>
                          <span className="rounded-full border border-white/15 px-1.5 py-0.5 font-mono text-[9px] font-bold opacity-80">
                            {style.badge}
                          </span>
                        </div>
                        <span className="hub-muted text-[10px] leading-snug">{style.subtitle}</span>
                      </button>
                    );
                  })}
                </div>
              </section>
            )}

            {/* 5. Color Themes (Dark & Light) */}
            <section className="mt-5 space-y-2.5">
              <h3 className="text-xs font-bold uppercase tracking-wider opacity-80">
                Temas de Color (Light &amp; Dark)
              </h3>
              <div className="grid grid-cols-2 gap-2.5">
                {HUB_THEMES.map((theme) => {
                  const selected = theme.id === hubTheme;
                  return (
                    <button
                      key={theme.id}
                      type="button"
                      onClick={() => onChangeTheme(theme.id)}
                      className={`flex items-center justify-between gap-2 rounded-2xl border px-3 py-2.5 text-left transition active:scale-95 ${
                        selected
                          ? "border-cyan-400 bg-cyan-500/15 shadow-[0_0_16px_rgba(6,182,212,0.24)]"
                          : "hub-glass-subtle"
                      }`}
                    >
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5 text-xs font-bold">
                          <span className="truncate">{theme.name}</span>
                          {theme.mode === "light" ? (
                            <Sun className="h-3 w-3 shrink-0 text-amber-400" />
                          ) : (
                            <Moon className="h-3 w-3 shrink-0 text-sky-400" />
                          )}
                        </div>
                        <div className="hub-muted truncate text-[10px]">{theme.subtitle}</div>
                      </div>
                      <div className="flex shrink-0 -space-x-1">
                        {theme.swatch.map((hex, i) => (
                          <span
                            key={i}
                            className="h-4 w-4 rounded-full ring-1 ring-white/40"
                            style={{ backgroundColor: hex }}
                          />
                        ))}
                      </div>
                    </button>
                  );
                })}
              </div>
            </section>

            {/* 6. Presentation Preference & Read-Only Biometric Security Note */}
            <section className="mt-5 space-y-2.5">
              <h3 className="text-xs font-bold uppercase tracking-wider opacity-80">
                Presentación y Seguridad Biométrica
              </h3>

              <div className="hub-glass-subtle flex items-center justify-between gap-3 rounded-2xl px-3.5 py-2.5">
                <div>
                  <div className="text-xs font-semibold">Pantalla de presentación por app</div>
                  <div className="hub-muted text-[10px]">
                    Muestra la tarjeta de bienvenida de cada módulo al abrirlo
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={showIntro}
                  onClick={() => onToggleShowIntro(!showIntro)}
                  className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full border transition-colors ${
                    showIntro
                      ? "border-cyan-400/50 bg-cyan-500"
                      : "border-white/15 bg-slate-600/50"
                  }`}
                >
                  <span
                    className={`inline-block h-4.5 w-4.5 transform rounded-full bg-white shadow transition-transform ${
                      showIntro ? "translate-x-5" : "translate-x-0.5"
                    }`}
                  />
                </button>
              </div>

              <div className="hub-glass-subtle flex items-start gap-2.5 rounded-2xl px-3.5 py-3 text-[11px] leading-relaxed">
                <BioIcon className="mt-0.5 h-4 w-4 shrink-0 hub-accent-text" />
                <div>
                  <div className="font-semibold">
                    Bloqueo {biometricCap.label} protegido dentro de cada módulo
                  </div>
                  <p className="hub-muted mt-0.5 text-[10px]">
                    Por seguridad, el bloqueo biométrico no puede desactivarse desde el Hub.
                    Actívalo o revócalo dentro de <strong>Ajustes</strong> en cada módulo previa
                    verificación con {biometricCap.label}.
                  </p>
                </div>
              </div>
            </section>
          </div>
        </div>
      )}
    </div>
  );
};
