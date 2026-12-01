import React from "react";
import { FileSignature, HardDrive, KeyRound, Lock, Printer, ShieldCheck, Sparkles } from "lucide-react";
import type { CipherOneModule } from "./MasterHub";
import {
  getHubLogoOption,
  type BiometricGateMap,
  type HubLogoId,
  type HubThemeId,
} from "../lib/hubPrefs";
import type { UiLayoutId } from "../lib/uiLayoutPrefs";

interface QuickSwitcherBarProps {
  activeModule: CipherOneModule;
  vaultUnlockedCount: number;
  passUnlocked: boolean;
  signUnlockedCount: number;
  keysUnlocked: boolean;
  hubLogo: HubLogoId;
  hubTheme: HubThemeId;
  uiLayout?: UiLayoutId;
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
  keysUnlocked,
  hubLogo,
  hubTheme,
  uiLayout = "classic",
  biometricGates,
  gateUnlocked,
  onGoHub,
  onSwitchModule,
  onLockAll,
}) => {
  const anyUnlocked =
    vaultUnlockedCount > 0 || passUnlocked || signUnlockedCount > 0 || keysUnlocked;
  const activeLogo = getHubLogoOption(hubLogo);
  const isTouch = uiLayout === "touch-bento";
  const isPro = uiLayout === "vault-pro";
  const isStudio = uiLayout === "neo-studio";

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
      activeClass: isPro
        ? "bg-blue-600 text-white border-blue-500 shadow-sm"
        : "bg-cyan-500/20 text-cyan-400 border-cyan-400/45",
    },
    {
      id: "pass",
      label: "Pass",
      icon: KeyRound,
      unlocked: passUnlocked,
      activeClass: isPro
        ? "bg-blue-600 text-white border-blue-500 shadow-sm"
        : "bg-violet-500/20 text-violet-400 border-violet-400/45",
    },
    {
      id: "keys",
      label: "Keys",
      icon: ShieldCheck,
      unlocked: keysUnlocked,
      activeClass: isPro
        ? "bg-blue-600 text-white border-blue-500 shadow-sm"
        : "bg-fuchsia-500/20 text-fuchsia-300 border-fuchsia-400/45",
    },
    {
      id: "genx",
      label: "GenX",
      icon: Sparkles,
      unlocked: false,
      activeClass: isPro
        ? "bg-blue-600 text-white border-blue-500 shadow-sm"
        : "bg-emerald-500/20 text-emerald-400 border-emerald-400/45",
    },
    {
      id: "sign",
      label: "Sign",
      icon: FileSignature,
      unlocked: signUnlockedCount > 0,
      activeClass: isPro
        ? "bg-blue-600 text-white border-blue-500 shadow-sm"
        : "bg-amber-500/20 text-amber-400 border-amber-400/45",
    },
    {
      id: "kit",
      label: "Kit",
      icon: Printer,
      unlocked: false,
      activeClass: isPro
        ? "bg-blue-600 text-white border-blue-500 shadow-sm"
        : "bg-teal-500/20 text-teal-400 border-teal-400/45",
    },
  ];

  return (
    <div
      className={`mod-hub hub-glass-bar cipherone-safe-top z-40 shrink-0 border-b ${
        isPro ? "co-bar-pro" : isTouch ? "co-bar-touch" : isStudio ? "co-bar-studio" : ""
      }`}
      data-hub-theme={hubTheme}
      data-ui-layout={uiLayout}
    >
      <div
        className={`flex items-center justify-between gap-1.5 px-2 sm:px-4 ${
          isTouch ? "h-13.5 py-1.5" : isPro ? "h-12 py-1" : isStudio ? "h-12.5 py-1" : "h-11"
        }`}
      >
        {/* Back to Master Hub */}
        <button
          type="button"
          onClick={onGoHub}
          className={`hub-glass-pill inline-flex shrink-0 items-center gap-1.5 font-bold transition active:scale-95 ${
            isTouch
              ? "h-10 rounded-2xl px-3 text-xs"
              : isPro
                ? "h-9 rounded-lg px-2.5 text-xs"
                : isStudio
                  ? "h-9 rounded-full px-3 text-xs"
                  : "rounded-xl px-2 py-1 text-[11px]"
          }`}
          aria-label="Volver al Master Hub de CipherOne"
        >
          <img
            src={activeLogo.src}
            alt="Hub"
            className={`${isTouch ? "h-5.5 w-5.5 rounded-lg" : "h-4.5 w-4.5 rounded-md"} object-cover ring-1 ring-white/20`}
          />
          <span className="hidden sm:inline">Hub</span>
        </button>

        {/* Fast 5-module switcher */}
        <nav
          aria-label="Cambio rápido de módulo CipherOne"
          className={`hub-glass-subtle flex min-w-0 items-center overflow-x-auto ${
            isTouch
              ? "gap-1 rounded-2xl p-1"
              : isPro
                ? "gap-1 rounded-xl p-1"
                : isStudio
                  ? "gap-1 rounded-full px-1.5 py-1 shadow-inner"
                  : "gap-0.5 rounded-2xl p-0.5"
          }`}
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
                className={`relative inline-flex shrink-0 items-center font-semibold transition active:scale-95 ${
                  isTouch
                    ? "gap-1.5 rounded-xl border px-3 py-2 text-xs"
                    : isPro
                      ? "gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs"
                      : isStudio
                        ? "gap-1.5 rounded-full border px-3 py-1.5 text-xs"
                        : "gap-1 rounded-xl border px-2 py-1 text-[11px]"
                } ${
                  isActive
                    ? item.activeClass
                    : "border-transparent opacity-75 hover:opacity-100"
                }`}
              >
                <Icon className={isTouch ? "h-4 w-4 shrink-0" : "h-3.5 w-3.5 shrink-0"} />
                <span>{item.label}</span>
                {isBioLocked ? (
                  <Lock className="h-2.5 w-2.5 opacity-80" />
                ) : item.unlocked ? (
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${isActive && isPro ? "bg-white" : "bg-emerald-400"}`}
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
          className={`inline-flex shrink-0 items-center gap-1 border font-semibold transition active:scale-95 ${
            isTouch
              ? "h-10 rounded-2xl px-3 text-xs"
              : isPro
                ? "h-9 rounded-lg px-2.5 text-xs"
                : isStudio
                  ? "h-9 rounded-full px-3 text-xs"
                  : "rounded-xl px-2 py-1 text-[11px]"
          } ${
            anyUnlocked
              ? "border-amber-400/45 bg-amber-500/20 text-amber-300 hover:bg-amber-500/30"
              : "hub-glass-pill"
          }`}
          title="Bloquear todas las bóvedas y limpiar RAM/portapapeles"
          aria-label="Bloquear todo y limpiar RAM"
        >
          <Lock className={isTouch ? "h-3.5 w-3.5" : "h-3 w-3"} />
          <span className="hidden sm:inline">Lock</span>
        </button>
      </div>
    </div>
  );
};
