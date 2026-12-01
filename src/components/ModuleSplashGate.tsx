import React, { useState } from "react";
import {
  ArrowLeft,
  ArrowRight,
  Cpu,
  FileArchive,
  FileSignature,
  Fingerprint,
  HardDrive,
  Hash,
  KeyRound,
  Lock,
  Printer,
  QrCode,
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
  biometricCap: HubBiometricCapability;
  onEnter: (mod: CipherOneModule) => void;
  onBackToHub: () => void;
}

interface ModuleSpec {
  name: string;
  tagline: string;
  badge: string;
  description: string;
  logo: string;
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
      "Bóveda cifrada local de carpetas y archivos con selector nativo de carpetas en iOS Files, Cryptomator Format 8, .cvxenc y motor ZIP / 7z.",
    logo: "/vault-logo.png",
    glowStyle:
      "radial-gradient(circle at 50% 30%, rgba(6, 182, 212, 0.28), transparent 62%)",
    pillClass: "border-cyan-400/35 bg-cyan-500/15 text-cyan-400",
    buttonGradient:
      "from-cyan-500 via-sky-500 to-blue-600 shadow-[0_10px_32px_rgba(6,182,212,0.35)]",
    highlights: [
      { icon: HardDrive, label: "Selector Nativo iOS Files" },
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
      "Gestor de contraseñas Zero-Knowledge con códigos 2FA/TOTP, carpetas dedicadas, selector nativo de carpetas iOS, Bitwarden y blindaje Post-Cuántico.",
    logo: "/pass-logo.png",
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
  sign: {
    name: "CipherSign",
    tagline: "Ed25519 · Digital Signatures",
    badge: "AUTENTICIDAD E INTEGRIDAD",
    description:
      "Identidades Ed25519 cifradas con Argon2id + ChaCha20-Poly1305 para firmar y verificar mensajes, archivos (.csig) y checksums SHA-256/SHA-512/BLAKE3.",
    logo: "/sign-logo.png",
    glowStyle:
      "radial-gradient(circle at 50% 30%, rgba(245, 158, 11, 0.28), transparent 62%)",
    pillClass: "border-amber-400/35 bg-amber-500/15 text-amber-400",
    buttonGradient:
      "from-amber-500 via-orange-500 to-cyan-500 shadow-[0_10px_32px_rgba(245,158,11,0.35)]",
    highlights: [
      { icon: FileSignature, label: "Firmas Ed25519 Estrictas" },
      { icon: Hash, label: "SHA-256 · SHA-512 · BLAKE3" },
      { icon: QrCode, label: "QR de Llave Pública" },
      { icon: Lock, label: "Semilla Zeroize en RAM" },
    ],
  },
  kit: {
    name: "CipherKit",
    tagline: "Cold-Storage · PDF 1.4 Offline",
    badge: "RESPALDO FÍSICO EN PAPEL",
    description:
      "Constructor offline en Rust de hojas PDF de recuperación de emergencia (Carta/A4) con códigos QR vectoriales y cuadrícula manuscrita BIP-39 de 24 palabras.",
    logo: "/kit-logo.png",
    glowStyle:
      "radial-gradient(circle at 50% 30%, rgba(20, 184, 166, 0.28), transparent 62%)",
    pillClass: "border-teal-400/35 bg-teal-500/15 text-teal-400",
    buttonGradient:
      "from-teal-500 via-emerald-500 to-cyan-600 shadow-[0_10px_32px_rgba(20,184,166,0.35)]",
    highlights: [
      { icon: Printer, label: "PDF 1.4 Vectorial Puro" },
      { icon: QrCode, label: "QR Integrado sin Nube" },
      { icon: ShieldCheck, label: "Cuadrícula BIP-39 (Pluma)" },
      { icon: WifiOff, label: "100% En RAM · Cero Logs" },
    ],
  },
  keys: {
    name: "CipherKeys",
    tagline: "2FA TOTP/HOTP · Modo Viaje",
    badge: "ARGON2ID · XCHACHA20-POLY1305",
    description:
      "Autenticador 2FA Zero-Knowledge superior a Aegis: Argon2id 64/128 MiB, XChaCha20-Poly1305, Modo Viaje con exportación filtrada, compatibilidad Aegis cifrado, Google Migration y verificador Dry-Run.",
    logo: "/keys-logo.png",
    glowStyle:
      "radial-gradient(circle at 50% 30%, rgba(217, 70, 239, 0.28), transparent 62%)",
    pillClass: "border-fuchsia-400/35 bg-fuchsia-500/15 text-fuchsia-300",
    buttonGradient:
      "from-cyan-500 via-sky-500 to-fuchsia-600 shadow-[0_10px_32px_rgba(217,70,239,0.35)]",
    highlights: [
      { icon: ShieldCheck, label: "Argon2id + XChaCha20" },
      { icon: KeyRound, label: "TOTP · HOTP · Steam" },
      { icon: QrCode, label: "Import Aegis & Google" },
      { icon: WifiOff, label: "Cero INTERNET · FLAG_SECURE" },
    ],
  },
};

export const ModuleSplashGate: React.FC<ModuleSplashGateProps> = ({
  moduleId,
  hubTheme,
  biometricLocked,
  biometricCap,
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

  // Note: Biometric unlock is intentionally user-initiated (tapping the Unlock button)
  // rather than auto-prompting immediately when the screen opens.

  return (
    <div
      className="mod-hub relative flex h-full w-full flex-col overflow-y-auto"
      data-hub-theme={hubTheme}
    >
      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-0"
        style={{ background: spec.glowStyle }}
      />

      <div className="cipherone-safe-top cipherone-safe-bottom relative z-10 mx-auto flex w-full max-w-md flex-1 flex-col justify-between px-5 py-4">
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
                PROTEGIDO
              </>
            ) : (
              <>
                <Unlock className="h-3 w-3" />
                LISTO
              </>
            )}
          </span>
        </div>

        <div className="my-auto py-6">
          <div className="hub-glass-card relative overflow-hidden rounded-[2rem] p-6 text-center sm:p-7">
            <div
              aria-hidden="true"
              className="pointer-events-none absolute inset-x-6 top-0 h-px bg-gradient-to-r from-transparent via-white/45 to-transparent"
            />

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

              <p className="hub-muted text-[11px] leading-snug">
                {biometricLocked
                  ? `Acceso protegido con ${biometricCap.label}. Para cambiar este bloqueo, desbloquea primero y ve a Ajustes del módulo.`
                  : `Puedes activar el bloqueo con ${biometricCap.label} dentro de los Ajustes de ${spec.name}.`}
              </p>
            </div>
          </div>
        </div>

        <div className="hub-muted text-center text-[11px]">
          CipherOne v1.7.0 · Offline-First · Zero-Knowledge
        </div>
      </div>
    </div>
  );
};
