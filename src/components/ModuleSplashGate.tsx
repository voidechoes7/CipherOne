import React, { useState } from "react";
import {
  ArrowLeft,
  ArrowRight,
  Cpu,
  FileArchive,
  Fingerprint,
  HardDrive,
  KeyRound,
  Lock,
  ScanFace,
  ShieldCheck,
  Sparkles,
  Unlock,
  WifiOff,
} from "lucide-react";
import type { CipherOneModule } from "./MasterHub";
import {
  authenticateHubBiometric,
  type HubBiometricCapability,
  type HubThemeId,
} from "../lib/hubPrefs";

interface ModuleSplashGateProps {
  moduleId: CipherOneModule;
  hubTheme: HubThemeId;
  biometricLocked: boolean;
  biometricGateEnabled: boolean;
  biometricCap: HubBiometricCapability;
  onToggleBiometricGate: (mod: CipherOneModule, enabled: boolean) => void;
  onEnter: (mod: CipherOneModule) => void;
  onBackToHub: () => void;
}

interface ModuleSpec {
  name: string;
  tagline: string;
  badge: string;
  description: string;
  logo: string;
  accentColor: string;
  glowStyle: string;
  pillClass: string;
  buttonGradient: string;
  highlights: { icon: React.FC<{ className?: string }>; label: string }[];
}

const MODULE_SPECS: Record<CipherOneModule, ModuleSpec> = {
  vault: {
    name: "CipherVault",
    tagline: "Fortress · Full Edition",
    badge: "ZERO-KNOWLEDGE FILES",
    description:
      "Bóveda cifrada local de carpetas y archivos compatible con Archivos de iOS, Cryptomator Format 8, .cvxenc y motor ZIP / 7z multiplataforma.",
    logo: "/vault-logo.png",
    accentColor: "#06B6D4",
    glowStyle:
      "radial-gradient(circle at 50% 30%, rgba(6, 182, 212, 0.28), transparent 62%)",
    pillClass: "border-cyan-400/35 bg-cyan-500/15 text-cyan-400",
    buttonGradient:
      "from-cyan-500 via-sky-500 to-blue-600 shadow-[0_10px_32px_rgba(6,182,212,0.35)]",
    highlights: [
      { icon: HardDrive, label: "Carpetas en Archivos de iOS" },
      { icon: FileArchive, label: "Compresión .zip & .7z" },
      { icon: ShieldCheck, label: "XChaCha20 / AES-256-GCM" },
      { icon: WifiOff, label: "100% Offline · Sin Trial" },
    ],
  },
  pass: {
    name: "CipherPass",
    tagline: "KDBX 4.1 · Post-Quantum",
    badge: "NIST FIPS 203 ML-KEM-1024",
    description:
      "Gestor de contraseñas Zero-Knowledge con códigos 2FA/TOTP, menú dedicado de carpetas, importación Bitwarden y blindaje Post-Cuántico.",
    logo: "/pass-logo.png",
    accentColor: "#A855F7",
    glowStyle:
      "radial-gradient(circle at 50% 30%, rgba(168, 85, 247, 0.28), transparent 62%)",
    pillClass: "border-violet-400/35 bg-violet-500/15 text-violet-400",
    buttonGradient:
      "from-violet-500 via-purple-500 to-indigo-600 shadow-[0_10px_32px_rgba(168,85,247,0.35)]",
    highlights: [
      { icon: KeyRound, label: "KDBX 4 / 4.1 Estándar" },
      { icon: ShieldCheck, label: "Blindaje ML-KEM-1024" },
      { icon: Cpu, label: "TOTP 2FA & Bitwarden" },
      { icon: Lock, label: "RAM Zeroize Automático" },
    ],
  },
  genx: {
    name: "CipherGenX",
    tagline: "CSPRNG Suite · Solo RAM",
    badge: "ENTROPÍA CRIPTOGRÁFICA RUST",
    description:
      "Generador criptográfico CSPRNG nativo en Rust con Diceware ES/EN, frases semilla BIP-39, bóveda Argon2id stateless y códigos QR offline.",
    logo: "/genx-logo.png",
    accentColor: "#10B981",
    glowStyle:
      "radial-gradient(circle at 50% 30%, rgba(16, 185, 129, 0.28), transparent 62%)",
    pillClass: "border-emerald-400/35 bg-emerald-500/15 text-emerald-400",
    buttonGradient:
      "from-emerald-500 via-teal-500 to-cyan-600 shadow-[0_10px_32px_rgba(16,185,129,0.35)]",
    highlights: [
      { icon: Sparkles, label: "CSPRNG Nativo en Rust" },
      { icon: ShieldCheck, label: "Diceware ES/EN & BIP-39" },
      { icon: Cpu, label: "Bóveda Argon2id Stateless" },
      { icon: WifiOff, label: "Historial Efímero en RAM" },
    ],
  },
};

export const ModuleSplashGate: React.FC<ModuleSplashGateProps> = ({
  moduleId,
  hubTheme,
  biometricLocked,
  biometricGateEnabled,
  biometricCap,
  onToggleBiometricGate,
  onEnter,
  onBackToHub,
}) => {
  const spec = MODULE_SPECS[moduleId];
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const isFaceId = biometricCap.label.toLowerCase().includes("face");
  const BioIcon = isFaceId ? ScanFace : Fingerprint;

  const handlePrimaryAction = async () => {
    setError(null);
    if (!biometricLocked) {
      onEnter(moduleId);
      return;
    }
    setBusy(true);
    try {
      const ok = await authenticateHubBiometric(`Acceder a ${spec.name} en CipherOne`);
      if (ok) {
        onEnter(moduleId);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="mod-hub relative flex h-full w-full flex-col overflow-y-auto"
      data-hub-theme={hubTheme}
    >
      {/* Ambient module aura */}
      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-0"
        style={{ background: spec.glowStyle }}
      />

      <div className="cipherone-safe-top cipherone-safe-bottom relative z-10 mx-auto flex w-full max-w-md flex-1 flex-col justify-between px-5 py-4">
        {/* Top bar */}
        <div className="flex items-center justify-between">
          <button
            type="button"
            onClick={onBackToHub}
            className="hub-glass-pill inline-flex items-center gap-1.5 rounded-full px-3.5 py-2 text-xs font-semibold transition active:scale-95"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            <span>Master Hub</span>
          </button>

          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 font-mono text-[10px] font-bold tracking-wider ${spec.pillClass}`}
          >
            {biometricLocked ? (
              <>
                <Lock className="h-3 w-3" />
                BLOQUEADO
              </>
            ) : (
              <>
                <Unlock className="h-3 w-3" />
                LISTO
              </>
            )}
          </span>
        </div>

        {/* Centered presentation card */}
        <div className="my-auto py-6">
          <div className="hub-glass-card relative overflow-hidden rounded-[2rem] p-6 text-center sm:p-7">
            {/* Specular highlight */}
            <div
              aria-hidden="true"
              className="pointer-events-none absolute inset-x-6 top-0 h-px bg-gradient-to-r from-transparent via-white/45 to-transparent"
            />

            {/* Module Logo */}
            <div className="mx-auto mb-5 flex h-24 w-24 items-center justify-center rounded-[1.6rem] p-1 shadow-2xl ring-1 ring-white/20">
              <img
                src={spec.logo}
                alt={spec.name}
                className="h-full w-full rounded-[1.35rem] object-cover"
              />
            </div>

            <div className="space-y-1.5">
              <span
                className={`inline-block rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-bold tracking-widest ${spec.pillClass}`}
              >
                {spec.badge}
              </span>
              <h1 className="text-2xl font-extrabold tracking-tight">{spec.name}</h1>
              <p className="hub-muted text-xs font-semibold">{spec.tagline}</p>
            </div>

            <p className="hub-muted mt-3.5 text-xs leading-relaxed sm:text-[13px]">
              {spec.description}
            </p>

            {/* Capability grid */}
            <div className="mt-5 grid grid-cols-2 gap-2 text-left">
              {spec.highlights.map((h) => {
                const Icon = h.icon;
                return (
                  <div
                    key={h.label}
                    className="hub-glass-subtle flex items-center gap-2 rounded-2xl px-3 py-2 text-[11px] font-medium"
                  >
                    <Icon className="h-3.5 w-3.5 shrink-0 opacity-85" />
                    <span className="leading-tight">{h.label}</span>
                  </div>
                );
              })}
            </div>

            {/* Primary CTA */}
            <div className="mt-6 space-y-3">
              <button
                type="button"
                disabled={busy}
                onClick={() => void handlePrimaryAction()}
                className={`inline-flex w-full items-center justify-center gap-2 rounded-2xl bg-gradient-to-r px-5 py-3.5 text-sm font-bold text-white transition hover:brightness-110 active:scale-[0.98] disabled:opacity-60 ${spec.buttonGradient}`}
              >
                {biometricLocked ? (
                  <>
                    <BioIcon className="h-4.5 w-4.5" />
                    <span>
                      {busy ? "Verificando…" : `Desbloquear con ${biometricCap.label}`}
                    </span>
                  </>
                ) : (
                  <>
                    <span>Entrar a {spec.name}</span>
                    <ArrowRight className="h-4 w-4" />
                  </>
                )}
              </button>

              {error && (
                <p className="rounded-xl border border-rose-500/35 bg-rose-500/15 px-3 py-2 text-xs text-rose-300">
                  {error}
                </p>
              )}

              {/* Independent Per-App Biometric Gate Switch */}
              <div className="hub-glass-subtle flex items-center justify-between gap-3 rounded-2xl px-3.5 py-2.5 text-left">
                <div className="flex items-center gap-2.5">
                  <BioIcon className="h-4 w-4 shrink-0 text-cyan-400" />
                  <div>
                    <div className="text-[11px] font-semibold">
                      Bloqueo {biometricCap.label} al entrar
                    </div>
                    <div className="hub-muted text-[10px]">
                      Capa extra independiente del Hub
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={biometricGateEnabled}
                  onClick={() => onToggleBiometricGate(moduleId, !biometricGateEnabled)}
                  className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full border transition-colors ${
                    biometricGateEnabled
                      ? "border-cyan-400/50 bg-cyan-500"
                      : "border-white/15 bg-slate-600/50"
                  }`}
                >
                  <span
                    className={`inline-block h-4.5 w-4.5 transform rounded-full bg-white shadow transition-transform ${
                      biometricGateEnabled ? "translate-x-5" : "translate-x-0.5"
                    }`}
                  />
                </button>
              </div>
            </div>
          </div>
        </div>

        {/* Footer */}
        <div className="hub-muted text-center text-[11px]">
          CipherOne v1.1.0 · Offline-First · Zero-Knowledge
        </div>
      </div>
    </div>
  );
};
