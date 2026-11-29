import { Zap, Shield, Atom, Key, Sprout, Fingerprint } from "lucide-react";
import type { UiLayoutId } from "../../../lib/uiLayoutPrefs";

export type SecurityPresetId =
  | "daily"
  | "masterVault"
  | "postQuantum"
  | "bip39Seed"
  | "apiBase64Url"
  | "recoveryKit";

interface QuickPresetsProps {
  onSelect: (preset: SecurityPresetId) => void;
  uiLayout?: UiLayoutId;
}

const PRESETS: {
  id: SecurityPresetId;
  label: string;
  tag: string;
  icon: typeof Zap;
}[] = [
  { id: "daily", label: "Uso Diario", tag: "20 chars • ~123b", icon: Zap },
  {
    id: "masterVault",
    label: "Diceware ES",
    tag: "7 pal. • ~97b",
    icon: Shield,
  },
  {
    id: "postQuantum",
    label: "Post-Cuántica",
    tag: "44 chars • ≥256b",
    icon: Atom,
  },
  {
    id: "bip39Seed",
    label: "Semilla BIP-39",
    tag: "24 pal. • 256b",
    icon: Sprout,
  },
  {
    id: "apiBase64Url",
    label: "Token API",
    tag: "Base64URL • 256b",
    icon: Key,
  },
  {
    id: "recoveryKit",
    label: "Kit 2FA (8)",
    tag: "XXXXX-XXXXX",
    icon: Fingerprint,
  },
];

export function QuickPresets({ onSelect, uiLayout = "classic" }: QuickPresetsProps) {
  if (uiLayout === "touch-bento") {
    return (
      <div className="space-y-2">
        <span className="text-[11px] font-bold uppercase tracking-wider text-slate-400">
          Perfiles rápidos (1 toque)
        </span>
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
          {PRESETS.map((p) => {
            const Icon = p.icon;
            return (
              <button
                key={p.id}
                type="button"
                onClick={() => onSelect(p.id)}
                className="cyber-elevated flex min-h-[54px] items-center gap-2.5 rounded-2xl px-3.5 py-2.5 text-left transition hover:border-cyan-400/50 active:scale-[0.97]"
              >
                <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-white/8">
                  <Icon className="h-4.5 w-4.5" style={{ color: "var(--accent)" }} />
                </span>
                <div className="min-w-0">
                  <div className="truncate text-xs font-extrabold">{p.label}</div>
                  <div className="truncate text-[10px] text-slate-400">{p.tag}</div>
                </div>
              </button>
            );
          })}
        </div>
      </div>
    );
  }

  return (
    <div className="flex flex-wrap items-center gap-2">
      <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
        Perfiles rápidos:
      </span>
      {PRESETS.map((p) => {
        const Icon = p.icon;
        return (
          <button
            key={p.id}
            type="button"
            onClick={() => onSelect(p.id)}
            className={`cyber-elevated inline-flex items-center gap-1.5 text-xs text-slate-300 transition hover:border-cyan-400/50 hover:text-white active:scale-95 ${
              uiLayout === "vault-pro"
                ? "h-9 rounded-xl px-3.5 font-semibold"
                : uiLayout === "neo-studio"
                  ? "h-9 rounded-full px-3.5 font-semibold"
                  : "rounded-full px-3 py-1"
            }`}
          >
            <Icon className="h-3.5 w-3.5" style={{ color: "var(--accent)" }} />
            <span className="font-medium">{p.label}</span>
            <span className="hidden text-[10px] text-slate-500 sm:inline">
              ({p.tag})
            </span>
          </button>
        );
      })}
    </div>
  );
}
