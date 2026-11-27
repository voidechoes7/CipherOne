import React, { useState } from "react";
import {
  Check,
  ChevronRight,
  Cpu,
  FileSignature,
  Fingerprint,
  HardDrive,
  KeyRound,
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

export type CipherOneModule = "vault" | "pass" | "genx" | "sign" | "kit";

interface MasterHubProps {
  vaultUnlockedCount: number;
  passUnlocked: boolean;
  signUnlockedCount: number;
  lockingAll: boolean;
  hubLogo: HubLogoId;
  hubTheme: HubThemeId;
  hubUiStyle: HubUiStyleId;
  iconStatus?: string | null;
  biometricGates: BiometricGateMap;
  biometricCap: HubBiometricCapability;
  showIntro: boolean;
  onChangeLogo: (id: HubLogoId) => void;
  onChangeTheme: (id: HubThemeId) => void;
  onChangeUiStyle: (id: HubUiStyleId) => void;
  onToggleShowIntro: (show: boolean) => void;
  onSelectModule: (mod: CipherOneModule) => void;
  onLockAll: () => void;
}

export const MasterHub: React.FC<MasterHubProps> = ({
  vaultUnlockedCount,
  passUnlocked,
  signUnlockedCount,
  lockingAll,
  hubLogo,
  hubTheme,
  hubUiStyle,
  iconStatus = null,
  biometricGates,
  biometricCap,
  showIntro,
  onChangeLogo,
  onChangeTheme,
  onChangeUiStyle,
  onToggleShowIntro,
  onSelectModule,
  onLockAll,
}) => {
  const [prefsOpen, setPrefsOpen] = useState(false);
  const anyUnlocked = vaultUnlockedCount > 0 || passUnlocked || signUnlockedCount > 0;
  const activeLogo = getHubLogoOption(hubLogo);
  const activeTheme = getHubThemeOption(hubTheme);
  const activeUiStyle = getHubUiStyleOption(hubUiStyle);
  const isLight = activeTheme.mode === "light";
  const BioIcon = biometricCap.label.toLowerCase().includes("face") ? ScanFace : Fingerprint;

  const toggleLightDarkQuick = () => {
    if (isLight) {
      onChangeTheme("liquid-obsidian");
    } else {
      onChangeTheme("liquid-porcelain");
    }
  };

  const cards: {
    id: CipherOneModule;
    name: string;
    edition: string;
    subtitle: string;
    logo: string;
    accentText: string;
    accentGlow: string;
    statusLabel: string;
    statusActive: boolean;
    icon: React.FC<{ className?: string }>;
    chips: string[];
  }[] = [
    {
      id: "vault",
      name: "CipherVault",
      edition: "Fortress · Full Edition",
      subtitle:
        "Bóveda Zero-Knowledge de carpetas y archivos con selector nativo en iOS Files, Cryptomator Format 8, .cvxenc y motor ZIP / 7z.",
      logo: "/vault-logo.png",
      accentText: isLight ? "text-sky-600" : "text-cyan-300",
      accentGlow: isLight
        ? "from-sky-400/18 via-cyan-300/8 to-transparent"
        : "from-cyan-500/20 via-sky-500/8 to-transparent",
      statusLabel:
        vaultUnlockedCount > 0
          ? `${vaultUnlockedCount} bóveda${vaultUnlockedCount > 1 ? "s" : ""} abierta${vaultUnlockedCount > 1 ? "s" : ""}`
          : "Bloqueado",
      statusActive: vaultUnlockedCount > 0,
      icon: HardDrive,
      chips: ["iOS Files", "ZIP & 7z", "Liquid Glass", ".cvxenc", "Argon2id"],
    },
    {
      id: "pass",
      name: "CipherPass",
      edition: "KDBX 4.1 · Post-Quantum",
      subtitle:
        "Gestor offline de contraseñas, códigos 2FA/TOTP, carpetas dedicadas, selector de carpetas iOS, Bitwarden y ML-KEM-1024.",
      logo: "/pass-logo.png",
      accentText: isLight ? "text-violet-600" : "text-violet-300",
      accentGlow: isLight
        ? "from-violet-400/18 via-indigo-300/8 to-transparent"
        : "from-violet-500/20 via-indigo-500/8 to-transparent",
      statusLabel: passUnlocked ? "Sesión abierta" : "Bloqueado",
      statusActive: passUnlocked,
      icon: KeyRound,
      chips: ["KDBX 4/4.1", "ML-KEM-1024", "TOTP 2FA", "Liquid Glass", "iOS Files"],
    },
    {
      id: "genx",
      name: "CipherGenX",
      edition: "CSPRNG Suite · Solo RAM",
      subtitle:
        "Generador criptográfico CSPRNG Rust, Diceware ES/EN, semillas BIP-39, bóveda Argon2id stateless y QR offline.",
      logo: "/genx-logo.png",
      accentText: isLight ? "text-emerald-600" : "text-emerald-300",
      accentGlow: isLight
        ? "from-emerald-400/18 via-teal-300/8 to-transparent"
        : "from-emerald-500/20 via-teal-500/8 to-transparent",
      statusLabel: "Memoria RAM efímera",
      statusActive: false,
      icon: Sparkles,
      chips: ["CSPRNG Rust", "Diceware", "BIP-39", "Liquid Glass", "QR Offline"],
    },
    {
      id: "sign",
      name: "CipherSign",
      edition: "Ed25519 · Digital Signatures",
      subtitle:
        "Firma y verifica mensajes y archivos (.csig) con Ed25519 + Argon2id, calcula hashes streaming SHA-256/SHA-512/BLAKE3 y valida SHA256SUMS.",
      logo: "/sign-logo.png",
      accentText: isLight ? "text-amber-600" : "text-amber-300",
      accentGlow: isLight
        ? "from-amber-400/18 via-orange-300/8 to-transparent"
        : "from-amber-500/20 via-cyan-500/8 to-transparent",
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
      subtitle:
        "Genera hojas imprimibles de recuperación en papel (Carta/A4) con QR vectorial, cuadrícula manuscrita BIP-39 de 24 palabras y checklist físico.",
      logo: "/kit-logo.png",
      accentText: isLight ? "text-teal-600" : "text-teal-300",
      accentGlow: isLight
        ? "from-teal-400/18 via-sky-300/8 to-transparent"
        : "from-teal-500/20 via-emerald-500/8 to-transparent",
      statusLabel: "Solo RAM · PDF Vectorial",
      statusActive: false,
      icon: Printer,
      chips: ["PDF Offline", "QR Vectorial", "BIP-39 Grid", "Carta / A4", "iOS Files"],
    },
  ];

  return (
    <div
      className="mod-hub relative flex h-full w-full flex-col overflow-y-auto"
      data-hub-theme={hubTheme}
    >
      {/* Liquid Glass ambient mesh backdrop */}
      <div aria-hidden="true" className="hub-mesh-bg pointer-events-none fixed inset-0" />

      <div className="cipherone-safe-top cipherone-safe-bottom relative z-10 mx-auto flex w-full max-w-6xl flex-1 flex-col px-4 sm:px-6">
        {/* Top Liquid Glass Header */}
        <header className="flex items-center justify-between gap-3 py-4 sm:py-6">
          <div className="flex items-center gap-3.5">
            <button
              type="button"
              onClick={() => setPrefsOpen(true)}
              title="Cambiar logo o tema Liquid Glass"
              className="group relative h-13 w-13 shrink-0 overflow-hidden rounded-[1.15rem] p-0.5 shadow-xl ring-1 ring-white/25 transition active:scale-95"
            >
              <img
                src={activeLogo.src}
                alt="CipherOne"
                className="h-full w-full rounded-[1rem] object-cover transition duration-300 group-hover:scale-105"
              />
            </button>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-xl font-extrabold tracking-tight sm:text-2xl">
                  Cipher<span className="hub-accent-text">One</span>
                </h1>
                <span className="hub-glass-pill rounded-full px-2 py-0.5 font-mono text-[10px] font-bold">
                  v1.4.0
                </span>
              </div>
              <p className="hub-muted text-xs">
                Master Suite Offline-First · {activeUiStyle.name} · {activeTheme.name}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {/* Quick Light/Dark Toggle */}
            <button
              type="button"
              onClick={toggleLightDarkQuick}
              className="hub-glass-pill inline-flex h-9 w-9 items-center justify-center rounded-2xl transition active:scale-95"
              title={isLight ? "Cambiar a modo oscuro" : "Cambiar a modo claro"}
              aria-label="Cambiar modo claro/oscuro"
            >
              {isLight ? <Moon className="h-4 w-4" /> : <Sun className="h-4 w-4" />}
            </button>

            {/* Customize Hub (Logos & Liquid Glass Themes) */}
            <button
              type="button"
              onClick={() => setPrefsOpen(true)}
              className="hub-glass-pill inline-flex items-center gap-1.5 rounded-2xl px-3 py-2 text-xs font-semibold transition active:scale-95"
              title="Logos y temas Liquid Glass"
            >
              <SlidersHorizontal className="h-3.5 w-3.5 hub-accent-text" />
              <span className="hidden sm:inline">Estilo</span>
            </button>

            {/* Global Lock All / Zeroize */}
            <button
              type="button"
              onClick={onLockAll}
              disabled={lockingAll}
              className={`inline-flex items-center gap-1.5 rounded-2xl border px-3 py-2 text-xs font-semibold transition active:scale-95 ${
                anyUnlocked
                  ? "border-amber-400/50 bg-amber-500/20 text-amber-300 shadow-[0_0_20px_rgba(245,158,11,0.22)] hover:bg-amber-500/30"
                  : "hub-glass-pill"
              }`}
              title="Bloquear todas las bóvedas, limpiar RAM y vaciar portapapeles"
            >
              <Lock className="h-3.5 w-3.5" />
              <span>{anyUnlocked ? "Lock All" : "Zeroize"}</span>
            </button>
          </div>
        </header>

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
                {/* Specular glass edge highlight */}
                <div
                  aria-hidden="true"
                  className="pointer-events-none absolute inset-x-5 top-0 h-px bg-gradient-to-r from-transparent via-white/45 to-transparent"
                />
                {/* Soft color tint */}
                <div
                  aria-hidden="true"
                  className={`pointer-events-none absolute inset-0 bg-gradient-to-br opacity-85 transition-opacity group-hover:opacity-100 ${card.accentGlow}`}
                />

                <div className="relative z-10 space-y-4">
                  {/* Card Header */}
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

                  {/* Description */}
                  <p className="hub-muted text-xs leading-relaxed sm:text-[13px]">
                    {card.subtitle}
                  </p>

                  {/* Feature Chips */}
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

                {/* Card Footer Status — Read-Only Biometric Indicator */}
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

        {/* Bottom Zero-Knowledge Footer */}
        <footer className="hub-muted flex flex-wrap items-center justify-between gap-2 border-t border-white/10 py-3 text-[11px]">
          <div className="flex items-center gap-1.5">
            <Shield className="h-3.5 w-3.5 hub-accent-text" />
            <span>Zero-Knowledge · Sin telemetría · Criptografía local</span>
          </div>
          <span className="font-mono text-[10px]">
            Logo: {activeLogo.name} · {activeTheme.mode === "light" ? "Light" : "Dark"} Glass
          </span>
        </footer>
      </div>

      {/* Liquid Glass Personalization Modal */}
      {prefsOpen && (
        <div
          className="fixed inset-0 z-50 flex items-end justify-center bg-black/55 p-3 backdrop-blur-md sm:items-center"
          onClick={() => setPrefsOpen(false)}
        >
          <div
            className="hub-glass-card relative max-h-[88dvh] w-full max-w-lg overflow-y-auto rounded-[2rem] p-5 shadow-2xl sm:p-6"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="mb-5 flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <Palette className="h-5 w-5 hub-accent-text" />
                <div>
                  <h2 className="text-base font-bold">Personalizar CipherOne</h2>
                  <p className="hub-muted text-[11px]">
                    Logo de la app y temas iOS Liquid Glass del Master Hub
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setPrefsOpen(false)}
                className="hub-glass-subtle flex h-8 w-8 items-center justify-center rounded-full transition active:scale-90"
                aria-label="Cerrar"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {/* 1. In-App Logo Switcher */}
            <section className="space-y-2.5">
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

            {/* 1.5. Complete UI Design Style Redesign (Applies across ALL 5 modules + Hub) */}
            <section className="mt-5 space-y-2.5">
              <h3 className="text-xs font-bold uppercase tracking-wider opacity-80">
                Estilo de Interfaz Global (Todas las Apps)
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

            {/* 2. Liquid Glass Themes (Dark & Light) */}
            <section className="mt-5 space-y-2.5">
              <h3 className="text-xs font-bold uppercase tracking-wider opacity-80">
                Temas iOS Liquid Glass (Light &amp; Dark)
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

            {/* 3. Presentation Preference & Read-Only Biometric Security Note */}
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
