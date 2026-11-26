import React from "react";
import { FileSignature, HardDrive, KeyRound, Lock, Printer, Sparkles } from "lucide-react";
import type { CipherOneModule } from "./MasterHub";
import {
  getHubLogoOption,
  type BiometricGateMap,
  type HubLogoId,
  type HubThemeId,
} from "../lib/hubPrefs";

interface QuickSwitcherBarProps {
  activeModule: CipherOneModule;
  vaultUnlockedCount: number;
  passUnlocked: boolean;
  signUnlockedCount: number;
  hubLogo: HubLogoId;
  hubTheme: HubThemeId;
  biometricGates: BiometricGateMap;
  gateUnlocked: Record<CipherOneModule, boolean>;
  onGoHub: () => void;
  onSwitchModule: (mod: CipherOneModule) => void;
  onLockAll: () => void;
}

export const QuickSwitcherBar: React.FC<QuickSwitcherBarProps> = ({
  activeModule,
  vaultUnlockedCount,
  passUnlocked,
  signUnlockedCount,
  hubLogo,
  hubTheme,
  biometricGates,
  gateUnlocked,
  onGoHub,
  onSwitchModule,
  onLockAll,
}) => {
  const anyUnlocked = vaultUnlockedCount > 0 || passUnlocked || signUnlockedCount > 0;
  const activeLogo = getHubLogoOption(hubLogo);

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
      activeClass: "bg-cyan-500/20 text-cyan-400 border-cyan-400/45",
    },
    {
      id: "pass",
      label: "Pass",
      icon: KeyRound,
      unlocked: passUnlocked,
      activeClass: "bg-violet-500/20 text-violet-400 border-violet-400/45",
    },
    {
      id: "genx",
      label: "GenX",
      icon: Sparkles,
      unlocked: false,
      activeClass: "bg-emerald-500/20 text-emerald-400 border-emerald-400/45",
    },
    {
      id: "sign",
      label: "Sign",
      icon: FileSignature,
      unlocked: signUnlockedCount > 0,
      activeClass: "bg-amber-500/20 text-amber-400 border-amber-400/45",
    },
    {
      id: "kit",
      label: "Kit",
      icon: Printer,
      unlocked: false,
      activeClass: "bg-teal-500/20 text-teal-400 border-teal-400/45",
    },
  ];

  return (
    <div
      className="mod-hub hub-glass-bar cipherone-safe-top z-40 shrink-0 border-b"
      data-hub-theme={hubTheme}
    >
      <div className="flex h-11 items-center justify-between gap-1.5 px-2 sm:px-4">
        {/* Back to Master Hub */}
        <button
          type="button"
          onClick={onGoHub}
          className="hub-glass-pill inline-flex shrink-0 items-center gap-1.5 rounded-xl px-2 py-1 text-[11px] font-bold transition active:scale-95"
          aria-label="Volver al Master Hub de CipherOne"
        >
          <img
            src={activeLogo.src}
            alt="Hub"
            className="h-4.5 w-4.5 rounded-md object-cover ring-1 ring-white/20"
          />
          <span className="hidden sm:inline">Hub</span>
        </button>

        {/* Fast 5-module Liquid Glass switcher pills */}
        <nav
          aria-label="Cambio rápido de módulo CipherOne"
          className="hub-glass-subtle flex min-w-0 items-center gap-0.5 overflow-x-auto rounded-2xl p-0.5"
        >
          {items.map((item) => {
            const Icon = item.icon;
            const isActive = activeModule === item.id;
            const isBioLocked = biometricGates[item.id] && !gateUnlocked[item.id];
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSwitchModule(item.id)}
                className={`relative inline-flex shrink-0 items-center gap-1 rounded-xl border px-2 py-1 text-[11px] font-semibold transition active:scale-95 ${
                  isActive
                    ? item.activeClass
                    : "border-transparent opacity-75 hover:opacity-100"
                }`}
              >
                <Icon className="h-3 w-3 shrink-0" />
                <span>{item.label}</span>
                {isBioLocked ? (
                  <Lock className="h-2.5 w-2.5 opacity-80" />
                ) : item.unlocked ? (
                  <span
                    className="h-1.5 w-1.5 rounded-full bg-emerald-400"
                    title="Sesión abierta"
                  />
                ) : null}
              </button>
            );
          })}
        </nav>

        {/* Global Lock All / Zeroize */}
        <button
          type="button"
          onClick={onLockAll}
          className={`inline-flex shrink-0 items-center gap-1 rounded-xl border px-2 py-1 text-[11px] font-semibold transition active:scale-95 ${
            anyUnlocked
              ? "border-amber-400/45 bg-amber-500/20 text-amber-300 hover:bg-amber-500/30"
              : "hub-glass-pill"
          }`}
          title="Bloquear todas las bóvedas y limpiar RAM/portapapeles"
          aria-label="Bloquear todo y limpiar RAM"
        >
          <Lock className="h-3 w-3" />
          <span className="hidden sm:inline">Lock</span>
        </button>
      </div>
    </div>
  );
};
