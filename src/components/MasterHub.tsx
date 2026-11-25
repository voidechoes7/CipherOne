import React from "react";
import {
  ChevronRight,
  Cpu,
  HardDrive,
  KeyRound,
  Lock,
  Shield,
  ShieldCheck,
  Sparkles,
  WifiOff,
} from "lucide-react";

export type CipherOneModule = "vault" | "pass" | "genx";

interface MasterHubProps {
  vaultUnlockedCount: number;
  passUnlocked: boolean;
  lockingAll: boolean;
  onSelectModule: (mod: CipherOneModule) => void;
  onLockAll: () => void;
}

export const MasterHub: React.FC<MasterHubProps> = ({
  vaultUnlockedCount,
  passUnlocked,
  lockingAll,
  onSelectModule,
  onLockAll,
}) => {
  const anyUnlocked = vaultUnlockedCount > 0 || passUnlocked;

  const cards: {
    id: CipherOneModule;
    name: string;
    edition: string;
    subtitle: string;
    logo: string;
    accentBorder: string;
    accentGlow: string;
    accentText: string;
    badgeBg: string;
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
        "Bóveda de archivos cifrados Zero-Knowledge sin límites ni trial. Cifrado local de carpetas y archivos.",
      logo: "/vault-logo.png",
      accentBorder: "hover:border-cyan-400/55 border-cyan-500/25",
      accentGlow: "from-cyan-500/15 via-sky-500/5 to-transparent",
      accentText: "text-cyan-300",
      badgeBg: "bg-cyan-500/15 text-cyan-300 border-cyan-400/30",
      statusLabel:
        vaultUnlockedCount > 0
          ? `${vaultUnlockedCount} bóveda${vaultUnlockedCount > 1 ? "s" : ""} abierta${vaultUnlockedCount > 1 ? "s" : ""}`
          : "Bloqueado",
      statusActive: vaultUnlockedCount > 0,
      icon: HardDrive,
      chips: ["Cryptomator Format 8", "SIV_GCM", "Standalone .cvxenc", "Argon2id", "10 Temas"],
    },
    {
      id: "pass",
      name: "CipherPass",
      edition: "KDBX 4/4.1 · Post-Quantum",
      subtitle:
        "Gestor offline de contraseñas, códigos 2FA/TOTP, carpetas dedicadas y blindaje NIST FIPS 203 ML-KEM-1024.",
      logo: "/pass-logo.png",
      accentBorder: "hover:border-violet-400/55 border-violet-500/25",
      accentGlow: "from-violet-500/15 via-cyan-500/5 to-transparent",
      accentText: "text-violet-300",
      badgeBg: "bg-violet-500/15 text-violet-300 border-violet-400/30",
      statusLabel: passUnlocked ? "Sesión abierta" : "Bloqueado",
      statusActive: passUnlocked,
      icon: KeyRound,
      chips: ["KDBX 4/4.1", "ML-KEM-1024 PQ", "TOTP 2FA", "Bitwarden", "Face ID"],
    },
    {
      id: "genx",
      name: "CipherGenX",
      edition: "CSPRNG Suite · Solo RAM",
      subtitle:
        "Generador criptográfico CSPRNG Rust, Diceware ES/EN, semillas BIP-39, bóveda Argon2id stateless y QR offline.",
      logo: "/genx-logo.png",
      accentBorder: "hover:border-emerald-400/55 border-emerald-500/25",
      accentGlow: "from-emerald-500/15 via-teal-500/5 to-transparent",
      accentText: "text-emerald-300",
      badgeBg: "bg-emerald-500/15 text-emerald-300 border-emerald-400/30",
      statusLabel: "Memoria RAM efímera",
      statusActive: false,
      icon: Sparkles,
      chips: ["CSPRNG Rust", "Diceware ES/EN", "BIP-39", "Argon2id Vault", "QR Offline"],
    },
  ];

  return (
    <div className="relative flex h-full w-full flex-col overflow-y-auto bg-[#07090F] text-slate-100">
      {/* Ambient cyber backdrop */}
      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-0 overflow-hidden"
        style={{
          background:
            "radial-gradient(ellipse 75% 45% at 15% 0%, rgba(0, 229, 255, 0.11), transparent 60%), radial-gradient(ellipse 65% 45% at 88% 8%, rgba(139, 92, 246, 0.10), transparent 58%), radial-gradient(ellipse 55% 40% at 50% 100%, rgba(16, 185, 129, 0.08), transparent 60%)",
        }}
      />

      <div className="cipherone-safe-top cipherone-safe-bottom relative z-10 mx-auto flex w-full max-w-5xl flex-1 flex-col px-4 sm:px-6">
        {/* Top Master Bar */}
        <header className="flex items-center justify-between gap-3 py-4 sm:py-6">
          <div className="flex items-center gap-3">
            <div className="relative h-12 w-12 shrink-0 overflow-hidden rounded-2xl border border-cyan-400/35 bg-[#0B101B] shadow-[0_0_24px_rgba(0,229,255,0.22)]">
              <img
                src="/cipherone-logo.png"
                alt="CipherOne"
                className="h-full w-full object-cover"
              />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-xl font-extrabold tracking-tight text-white sm:text-2xl">
                  Cipher<span className="text-cyan-400">One</span>
                </h1>
                <span className="rounded-full border border-cyan-400/30 bg-cyan-500/10 px-2 py-0.5 font-mono text-[10px] font-semibold text-cyan-300">
                  v1.0.0
                </span>
              </div>
              <p className="text-xs text-slate-400">
                Master Suite de Ciberseguridad Offline-First
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onLockAll}
            disabled={lockingAll}
            className={`inline-flex items-center gap-1.5 rounded-xl border px-3 py-2 text-xs font-semibold transition active:scale-95 ${
              anyUnlocked
                ? "border-amber-400/50 bg-amber-500/15 text-amber-200 shadow-[0_0_16px_rgba(245,158,11,0.2)] hover:bg-amber-500/25"
                : "border-slate-800 bg-slate-900/80 text-slate-300 hover:border-slate-700 hover:text-white"
            }`}
            title="Bloquear todas las bóvedas, limpiar RAM y vaciar portapapeles"
          >
            <Lock className="h-3.5 w-3.5" />
            <span>{anyUnlocked ? "Lock All" : "Zeroize"}</span>
          </button>
        </header>

        {/* Security Status Pill Strip */}
        <div className="mb-5 flex flex-wrap items-center gap-2 text-[11px] text-slate-300">
          <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/25 bg-emerald-500/10 px-2.5 py-1 text-emerald-300">
            <WifiOff className="h-3 w-3" />
            100% Offline
          </span>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-slate-800 bg-slate-900/80 px-2.5 py-1 text-slate-300">
            <Cpu className="h-3 w-3 text-cyan-400" />
            3 Motores Rust Nativos
          </span>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-slate-800 bg-slate-900/80 px-2.5 py-1 text-slate-300">
            <ShieldCheck className="h-3 w-3 text-violet-400" />
            Auto-Lock &amp; RAM Zeroize
          </span>
        </div>

        {/* 3 Main Module Cards */}
        <main className="grid flex-1 grid-cols-1 gap-4 pb-6 md:grid-cols-3 md:items-stretch">
          {cards.map((card) => {
            const Icon = card.icon;
            return (
              <button
                key={card.id}
                type="button"
                onClick={() => onSelectModule(card.id)}
                className={`group relative flex flex-col justify-between overflow-hidden rounded-3xl border bg-[#0D121D]/90 p-5 text-left shadow-xl transition-all duration-200 hover:-translate-y-0.5 hover:bg-[#111827] active:scale-[0.985] ${card.accentBorder}`}
              >
                <div
                  aria-hidden="true"
                  className={`pointer-events-none absolute inset-0 bg-gradient-to-br opacity-80 transition-opacity group-hover:opacity-100 ${card.accentGlow}`}
                />

                <div className="relative z-10 space-y-4">
                  {/* Card Header */}
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex items-center gap-3">
                      <div className="h-14 w-14 shrink-0 overflow-hidden rounded-2xl border border-white/10 bg-[#07090F] shadow-lg">
                        <img
                          src={card.logo}
                          alt={card.name}
                          className="h-full w-full object-cover"
                        />
                      </div>
                      <div>
                        <h2 className="text-lg font-bold tracking-tight text-white">
                          {card.name}
                        </h2>
                        <div className={`text-[11px] font-semibold ${card.accentText}`}>
                          {card.edition}
                        </div>
                      </div>
                    </div>

                    <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-white/10 bg-white/5 text-slate-300 transition group-hover:translate-x-0.5 group-hover:border-white/25 group-hover:text-white">
                      <ChevronRight className="h-4 w-4" />
                    </span>
                  </div>

                  {/* Description */}
                  <p className="text-xs leading-relaxed text-slate-300 sm:text-[13px]">
                    {card.subtitle}
                  </p>

                  {/* Feature Chips */}
                  <div className="flex flex-wrap gap-1.5">
                    {card.chips.map((chip) => (
                      <span
                        key={chip}
                        className="rounded-lg border border-white/10 bg-black/30 px-2 py-0.5 font-mono text-[10px] text-slate-300"
                      >
                        {chip}
                      </span>
                    ))}
                  </div>
                </div>

                {/* Card Footer Status */}
                <div className="relative z-10 mt-5 flex items-center justify-between border-t border-white/10 pt-3.5">
                  <span
                    className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${
                      card.statusActive
                        ? "border-emerald-400/40 bg-emerald-500/15 text-emerald-300"
                        : "border-white/10 bg-white/5 text-slate-400"
                    }`}
                  >
                    <span
                      className={`h-1.5 w-1.5 rounded-full ${
                        card.statusActive ? "animate-pulse bg-emerald-400" : "bg-slate-500"
                      }`}
                    />
                    {card.statusLabel}
                  </span>

                  <span className={`inline-flex items-center gap-1 text-xs font-semibold ${card.accentText}`}>
                    <Icon className="h-3.5 w-3.5" />
                    Abrir
                  </span>
                </div>
              </button>
            );
          })}
        </main>

        {/* Footer */}
        <footer className="mt-auto flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/80 py-3.5 text-[11px] text-slate-500">
          <span className="inline-flex items-center gap-1.5">
            <Shield className="h-3.5 w-3.5 text-cyan-400/80" />
            Almacenamiento aislado por módulo · Sin telemetría · CSP estricto
          </span>
          <span className="font-mono text-[10px] text-slate-600">
            com.voidechoes7.cipherone
          </span>
        </footer>
      </div>
    </div>
  );
};
