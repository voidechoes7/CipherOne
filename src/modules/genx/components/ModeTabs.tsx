import {
  KeyRound,
  BookOpenText,
  Binary,
  Vault,
  ShieldCheck,
} from "lucide-react";
import type { ActiveTab } from "../types/ciphergen";
import type { UiLayoutId } from "../../../lib/uiLayoutPrefs";

interface ModeTabsProps {
  activeTab: ActiveTab;
  onChange: (tab: ActiveTab) => void;
  uiLayout?: UiLayoutId;
}

const TABS: {
  id: ActiveTab;
  label: string;
  sub: string;
  icon: typeof KeyRound;
}[] = [
  {
    id: "password",
    label: "Contraseñas",
    sub: "Alta entropía 8–128",
    icon: KeyRound,
  },
  {
    id: "passphrase",
    label: "Diceware ES/EN",
    sub: "8,192 ES • 7,776 EFF",
    icon: BookOpenText,
  },
  {
    id: "keys",
    label: "Llaves & Tokens",
    sub: "BIP-39 • UUID • 2FA",
    icon: Binary,
  },
  {
    id: "vault",
    label: "Bóveda Argon2id",
    sub: "Stateless determinista",
    icon: Vault,
  },
  {
    id: "analyzer",
    label: "Analizador",
    sub: "Entropía real penalizada",
    icon: ShieldCheck,
  },
];

export function ModeTabs({ activeTab, onChange, uiLayout = "classic" }: ModeTabsProps) {
  const isTouch = uiLayout === "touch-bento";
  const isPro = uiLayout === "vault-pro";
  const isStudio = uiLayout === "neo-studio";

  return (
    <div
      className={`cyber-panel grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 ${
        isTouch
          ? "gap-2 rounded-3xl p-2"
          : isStudio
            ? "gap-1.5 rounded-3xl p-2"
            : isPro
              ? "gap-1.5 rounded-2xl p-1.5"
              : "gap-1.5 rounded-2xl p-1.5"
      }`}
      role="tablist"
    >
      {TABS.map((tab) => {
        const Icon = tab.icon;
        const isActive = activeTab === tab.id;
        return (
          <button
            key={tab.id}
            type="button"
            role="tab"
            aria-selected={isActive}
            onClick={() => onChange(tab.id)}
            className={`flex flex-col items-center justify-center text-center transition-all active:scale-[0.98] sm:flex-row sm:gap-2 sm:px-3 ${
              isTouch
                ? "min-h-[56px] gap-1 rounded-2xl px-3 py-3"
                : isStudio
                  ? "min-h-[46px] gap-1 rounded-full px-3 py-2.5"
                  : isPro
                    ? "min-h-[46px] gap-1 rounded-xl px-2.5 py-2.5"
                    : "gap-0.5 rounded-xl px-2 py-2.5"
            } ${
              isActive
                ? "text-white"
                : "text-slate-400 hover:bg-white/[0.03] hover:text-slate-200"
            }`}
            style={
              isActive
                ? {
                    background: "var(--accent-glow)",
                    border: "1px solid var(--border-accent)",
                  }
                : { border: "1px solid transparent" }
            }
          >
            <Icon
              className={isTouch ? "h-5 w-5 shrink-0" : "h-4 w-4 shrink-0"}
              style={isActive ? { color: "var(--accent)" } : undefined}
            />
            <div className="min-w-0">
              <div className={`truncate ${isTouch ? "text-xs font-extrabold sm:text-sm" : "text-xs font-semibold sm:text-sm"}`}>
                {tab.label}
              </div>
              <div className="hidden truncate text-[10px] text-slate-400 md:block">
                {tab.sub}
              </div>
            </div>
          </button>
        );
      })}
    </div>
  );
}
