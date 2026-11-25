import React from "react";
import { HardDrive, KeyRound, LayoutGrid, Lock, Sparkles } from "lucide-react";
import type { CipherOneModule } from "./MasterHub";

interface QuickSwitcherBarProps {
  activeModule: CipherOneModule;
  vaultUnlockedCount: number;
  passUnlocked: boolean;
  onGoHub: () => void;
  onSwitchModule: (mod: CipherOneModule) => void;
  onLockAll: () => void;
}

export const QuickSwitcherBar: React.FC<QuickSwitcherBarProps> = ({
  activeModule,
  vaultUnlockedCount,
  passUnlocked,
  onGoHub,
  onSwitchModule,
  onLockAll,
}) => {
  const anyUnlocked = vaultUnlockedCount > 0 || passUnlocked;

  const items: {
    id: CipherOneModule;
    label: string;
    icon: React.FC<{ className?: string }>;
    unlocked: boolean;
    activeClass: string;
  }[] = [
    {
      id: "vault",
      label: "Vault",
      icon: HardDrive,
      unlocked: vaultUnlockedCount > 0,
      activeClass: "bg-cyan-500/20 text-cyan-200 border-cyan-400/40",
    },
    {
      id: "pass",
      label: "Pass",
      icon: KeyRound,
      unlocked: passUnlocked,
      activeClass: "bg-violet-500/20 text-violet-200 border-violet-400/40",
    },
    {
      id: "genx",
      label: "GenX",
      icon: Sparkles,
      unlocked: false,
      activeClass: "bg-emerald-500/20 text-emerald-200 border-emerald-400/40",
    },
  ];

  return (
    <div className="cipherone-safe-top z-40 shrink-0 border-b border-slate-800/90 bg-[#07090F]/95 text-slate-200 backdrop-blur-md">
      <div className="flex h-10 items-center justify-between gap-2 px-2.5 sm:px-4">
        {/* Back to Master Hub */}
        <button
          type="button"
          onClick={onGoHub}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900/90 px-2.5 py-1 text-[11px] font-semibold text-slate-200 transition hover:border-cyan-400/40 hover:text-white active:scale-95"
          aria-label="Volver al Master Hub de CipherOne"
        >
          <LayoutGrid className="h-3.5 w-3.5 text-cyan-400" />
          <span>Hub</span>
        </button>

        {/* Fast 3-module switcher pills */}
        <nav
          aria-label="Cambio rápido de módulo CipherOne"
          className="flex items-center gap-1 rounded-xl border border-slate-800/90 bg-[#0C101B] p-0.5"
        >
          {items.map((item) => {
            const Icon = item.icon;
            const isActive = activeModule === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSwitchModule(item.id)}
                className={`relative inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-[11px] font-semibold transition active:scale-95 ${
                  isActive
                    ? item.activeClass
                    : "border-transparent text-slate-400 hover:bg-slate-800/70 hover:text-slate-200"
                }`}
              >
                <Icon className="h-3 w-3 shrink-0" />
                <span>{item.label}</span>
                {item.unlocked && (
                  <span
                    className="h-1.5 w-1.5 rounded-full bg-emerald-400"
                    title="Sesión abierta"
                  />
                )}
              </button>
            );
          })}
        </nav>

        {/* Global Lock All / Zeroize */}
        <button
          type="button"
          onClick={onLockAll}
          className={`inline-flex items-center gap-1 rounded-lg border px-2 py-1 text-[11px] font-semibold transition active:scale-95 ${
            anyUnlocked
              ? "border-amber-400/45 bg-amber-500/15 text-amber-200 hover:bg-amber-500/25"
              : "border-slate-800 bg-slate-900/90 text-slate-400 hover:border-slate-700 hover:text-slate-200"
          }`}
          title="Bloquear todas las bóvedas y limpiar RAM/portapapeles"
          aria-label="Bloquear todo y limpiar RAM"
        >
          <Lock className="h-3 w-3" />
          <span className="hidden xs:inline">Lock</span>
        </button>
      </div>
    </div>
  );
};
