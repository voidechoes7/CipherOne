import React from "react";
import { Check, Layers, Link2 } from "lucide-react";
import {
  getUiLayoutOption,
  UI_LAYOUT_OPTIONS,
  type ModuleUiLayoutChoice,
  type UiLayoutId,
} from "../lib/uiLayoutPrefs";

interface UiLayoutPickerProps {
  /** Current concrete or "inherit" choice for this surface */
  value: ModuleUiLayoutChoice;
  /** Hub's active layout (used to display what "Seguir al Hub" resolves to) */
  hubLayout?: UiLayoutId;
  /** Allow selecting "inherit" (true for modules, false for Master Hub) */
  allowInherit?: boolean;
  /** Optional heading / helper copy override */
  title?: string;
  subtitle?: string;
  /** Optional callback for Hub "Apply to all 5 apps" quick action */
  onApplyAll?: (layout: UiLayoutId) => void;
  onChange: (next: ModuleUiLayoutChoice) => void;
  /** Visual variant to blend naturally with module surfaces */
  surface?: "hub" | "vault" | "pass" | "genx";
}

const MiniWireframe: React.FC<{ layout: UiLayoutId; active: boolean }> = ({ layout, active }) => {
  const accent = active ? "bg-cyan-400" : "bg-sky-400/70";
  const accentSoft = active ? "bg-cyan-400/30" : "bg-slate-500/25";
  const bar = "bg-slate-400/35";

  if (layout === "classic") {
    return (
      <div className="flex h-16 w-full flex-col justify-between rounded-xl border border-white/15 bg-gradient-to-br from-cyan-500/10 via-slate-900/50 to-indigo-500/10 p-2 backdrop-blur-sm">
        <div className="flex items-center justify-between">
          <span className={`h-2 w-10 rounded-full ${accent}`} />
          <span className="h-2 w-5 rounded-full bg-white/20" />
        </div>
        <div className="grid grid-cols-3 gap-1.5">
          <div className="h-7 rounded-lg border border-white/15 bg-white/10 p-1">
            <span className={`block h-1.5 w-4 rounded-full ${accentSoft}`} />
          </div>
          <div className="h-7 rounded-lg border border-white/15 bg-white/10 p-1">
            <span className={`block h-1.5 w-4 rounded-full ${bar}`} />
          </div>
          <div className="h-7 rounded-lg border border-white/15 bg-white/10 p-1">
            <span className={`block h-1.5 w-4 rounded-full ${bar}`} />
          </div>
        </div>
      </div>
    );
  }

  if (layout === "vault-pro") {
    return (
      <div className="flex h-16 w-full flex-col justify-between rounded-xl border border-slate-500/30 bg-slate-900/80 p-2">
        {/* Clean Bitwarden-style top bar + search */}
        <div className="flex items-center gap-1.5">
          <span className={`h-2.5 flex-1 rounded-md ${accentSoft}`} />
          <span className={`h-2.5 w-7 rounded-md ${accent}`} />
        </div>
        {/* Clean structured rows */}
        <div className="space-y-1">
          <div className="flex items-center justify-between rounded-md border border-slate-600/35 bg-slate-800/75 px-1.5 py-1">
            <div className="flex items-center gap-1">
              <span className={`h-2 w-2 rounded-full ${accent}`} />
              <span className={`h-1.5 w-10 rounded ${bar}`} />
            </div>
            <span className={`h-2 w-6 rounded ${accent}`} />
          </div>
          <div className="flex items-center justify-between rounded-md border border-slate-600/35 bg-slate-800/60 px-1.5 py-1">
            <div className="flex items-center gap-1">
              <span className="h-2 w-2 rounded-full bg-indigo-400/70" />
              <span className={`h-1.5 w-8 rounded ${bar}`} />
            </div>
            <span className={`h-2 w-6 rounded ${bar}`} />
          </div>
        </div>
      </div>
    );
  }

  if (layout === "touch-bento") {
    return (
      <div className="grid h-16 w-full grid-cols-2 gap-1.5 rounded-xl border border-slate-500/30 bg-slate-900/75 p-1.5">
        <div className="flex flex-col justify-between rounded-lg border border-cyan-400/35 bg-cyan-500/15 p-1.5">
          <span className={`h-2.5 w-2.5 rounded-md ${accent}`} />
          <span className={`h-2 w-10 rounded-full ${accent}`} />
        </div>
        <div className="grid grid-rows-2 gap-1">
          <div className="flex items-center gap-1 rounded-lg border border-white/15 bg-white/10 px-1.5">
            <span className="h-2 w-2 rounded-full bg-violet-400" />
            <span className={`h-1.5 w-7 rounded-full ${bar}`} />
          </div>
          <div className="flex items-center gap-1 rounded-lg border border-white/15 bg-white/10 px-1.5">
            <span className="h-2 w-2 rounded-full bg-emerald-400" />
            <span className={`h-1.5 w-7 rounded-full ${bar}`} />
          </div>
        </div>
      </div>
    );
  }

  // neo-studio
  return (
    <div className="flex h-16 w-full flex-col justify-between rounded-xl border border-white/15 bg-gradient-to-b from-slate-800/80 to-slate-950/90 p-2">
      <div className="flex items-center gap-1.5">
        <span className={`h-3 flex-1 rounded-xl border border-white/15 bg-white/10`} />
        <span className={`h-3 flex-1 rounded-xl border border-white/10 bg-white/5`} />
      </div>
      {/* Floating capsule bottom dock */}
      <div className="mx-auto flex w-4/5 items-center justify-around rounded-full border border-white/20 bg-white/10 px-2 py-1 shadow-inner">
        <span className={`h-2 w-4 rounded-full ${accent}`} />
        <span className={`h-1.5 w-1.5 rounded-full ${bar}`} />
        <span className={`h-1.5 w-1.5 rounded-full ${bar}`} />
        <span className={`h-1.5 w-1.5 rounded-full ${bar}`} />
      </div>
    </div>
  );
};

export const UiLayoutPicker: React.FC<UiLayoutPickerProps> = ({
  value,
  hubLayout = "classic",
  allowInherit = false,
  title,
  subtitle,
  onApplyAll,
  onChange,
  surface = "hub",
}) => {
  const effectiveLayout: UiLayoutId = value === "inherit" ? hubLayout : value;
  const hubOpt = getUiLayoutOption(hubLayout);

  const cardInactiveClass =
    surface === "vault"
      ? "border-border bg-card hover:border-primary/45 hover:bg-accent/35"
      : surface === "pass"
        ? "border-slate-700/70 bg-[#07090F]/65 hover:border-slate-500"
        : surface === "genx"
          ? "cyber-elevated hover:border-cyan-400/45"
          : "hub-glass-subtle hover:border-cyan-400/40";

  const cardActiveClass =
    surface === "vault"
      ? "border-primary bg-primary/10 ring-1 ring-primary/40 shadow-sm"
      : "border-cyan-400 bg-cyan-500/15 ring-1 ring-cyan-400/35 shadow-[0_0_18px_rgba(6,182,212,0.2)]";

  return (
    <div className="space-y-3">
      {(title || subtitle) && (
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div>
            {title && (
              <h3 className="flex items-center gap-2 text-sm font-bold tracking-tight">
                <Layers className="h-4 w-4 text-cyan-400" />
                {title}
              </h3>
            )}
            {subtitle && <p className="mt-0.5 text-xs opacity-75">{subtitle}</p>}
          </div>
          {onApplyAll && value !== "inherit" && (
            <button
              type="button"
              onClick={() => onApplyAll(effectiveLayout)}
              className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-400/45 bg-cyan-500/15 px-3 py-1.5 text-[11px] font-bold text-cyan-300 transition hover:bg-cyan-500/25 active:scale-95"
            >
              <Check className="h-3.5 w-3.5" />
              Aplicar a las 5 apps
            </button>
          )}
        </div>
      )}

      {allowInherit && (
        <button
          type="button"
          onClick={() => onChange("inherit")}
          className={`flex w-full items-center justify-between gap-3 rounded-2xl border px-3.5 py-3 text-left transition active:scale-[0.99] ${
            value === "inherit" ? cardActiveClass : cardInactiveClass
          }`}
        >
          <div className="flex items-center gap-2.5">
            <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl bg-cyan-500/15 text-cyan-400">
              <Link2 className="h-4 w-4" />
            </span>
            <div>
              <div className="text-xs font-bold">Seguir interfaz del Master Hub</div>
              <div className="text-[11px] opacity-75">
                Actualmente usando: <strong>{hubOpt.name}</strong>
              </div>
            </div>
          </div>
          {value === "inherit" && (
            <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-cyan-500 text-slate-950">
              <Check className="h-3.5 w-3.5" />
            </span>
          )}
        </button>
      )}

      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
        {UI_LAYOUT_OPTIONS.map((opt) => {
          const selected = value === opt.id;
          return (
            <button
              key={opt.id}
              type="button"
              onClick={() => onChange(opt.id)}
              className={`flex flex-col gap-2 rounded-2xl border p-3 text-left transition-all active:scale-[0.985] ${
                selected ? cardActiveClass : cardInactiveClass
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-xs font-bold">{opt.name}</span>
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-1.5">
                  <span className="rounded-full border border-current/20 px-2 py-0.5 font-mono text-[9px] font-bold opacity-80">
                    {opt.badge}
                  </span>
                  {selected && (
                    <span className="flex h-4.5 w-4.5 items-center justify-center rounded-full bg-cyan-500 text-slate-950">
                      <Check className="h-3 w-3" />
                    </span>
                  )}
                </div>
              </div>

              <MiniWireframe layout={opt.id} active={selected} />

              <p className="text-[11px] leading-snug opacity-80">{opt.description}</p>

              <div className="flex flex-wrap gap-1 pt-0.5">
                {opt.highlights.map((chip) => (
                  <span
                    key={chip}
                    className="rounded-md border border-current/15 px-1.5 py-0.5 text-[9px] font-semibold opacity-75"
                  >
                    {chip}
                  </span>
                ))}
              </div>
            </button>
          );
        })}
      </div>
    </div>
  );
};
