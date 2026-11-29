import { useEffect, useState } from "react";
import {
  Copy,
  Check,
  RefreshCw,
  Eye,
  EyeOff,
  Timer,
  Trash2,
  Layers,
  QrCode,
  Radio,
} from "lucide-react";
import type { ClipboardTimerState } from "../lib/clipboard";
import type { ClipboardTtl, GeneratedItem } from "../types/ciphergen";
import { MODE_LABELS } from "../lib/ramHistory";
import { NatoSpellingView } from "./NatoSpellingView";
import type { UiLayoutId } from "../../../lib/uiLayoutPrefs";

interface OutputListProps {
  items: GeneratedItem[];
  batchCount: number;
  onBatchCountChange: (count: number) => void;
  masked: boolean;
  onToggleMask: () => void;
  clipboardTtl: ClipboardTtl;
  onClipboardTtlChange: (ttl: ClipboardTtl) => void;
  timerState: ClipboardTimerState;
  copiedIndex: number | "all" | null;
  onCopyItem: (value: string, index: number) => void;
  onCopyPlain: (value: string) => void;
  onCopyAll: () => void;
  onClearClipboard: () => void;
  onRegenerate: () => void;
  onShowQr: (value: string, label: string, entropyBits: number) => void;
  uiLayout?: UiLayoutId;
}

function renderHighlightedSecret(item: GeneratedItem, masked: boolean) {
  if (masked) {
    return (
      <span className="tracking-widest text-slate-400">
        {"•".repeat(Math.min(item.value.length, 36))}
      </span>
    );
  }

  // Render BIP-39 seed words as numbered pills for effortless offline verification
  if (item.mode === "bip39") {
    const words = item.value.split(/\s+/).filter(Boolean);
    return (
      <span className="flex flex-wrap gap-1.5 pt-0.5">
        {words.map((w, i) => (
          <span
            key={i}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-700/70 bg-slate-900/60 px-2 py-0.5 text-xs"
          >
            <span className="font-mono text-[10px] text-slate-500">
              {i + 1}.
            </span>
            <span className="font-mono-secret font-semibold text-slate-100">
              {w}
            </span>
          </span>
        ))}
      </span>
    );
  }

  return [...item.value].map((ch, idx) => {
    if (/[0-9]/.test(ch)) {
      return (
        <span key={idx} className="text-cyan-300">
          {ch}
        </span>
      );
    }
    if (/[^a-zA-Z0-9\s]/.test(ch)) {
      return (
        <span key={idx} className="text-amber-300">
          {ch}
        </span>
      );
    }
    return (
      <span key={idx} className="text-slate-100">
        {ch}
      </span>
    );
  });
}

export function OutputList({
  items,
  batchCount,
  onBatchCountChange,
  masked,
  onToggleMask,
  clipboardTtl,
  onClipboardTtlChange,
  timerState,
  copiedIndex,
  onCopyItem,
  onCopyPlain,
  onCopyAll,
  onClearClipboard,
  onRegenerate,
  onShowQr,
  uiLayout = "classic",
}: OutputListProps) {
  const [natoIndex, setNatoIndex] = useState<number | null>(null);
  const isTouch = uiLayout === "touch-bento";
  const isPro = uiLayout === "vault-pro";
  const isStudio = uiLayout === "neo-studio";
  const isModern = uiLayout !== "classic";

  useEffect(() => {
    setNatoIndex(null);
  }, [items]);

  const progressPct = timerState.active
    ? Math.max(0, (timerState.remainingSeconds / timerState.totalSeconds) * 100)
    : 0;

  return (
    <section
      className={`cyber-panel cyber-accent-ring ${
        isTouch ? "rounded-3xl p-4 sm:p-6" : isStudio ? "rounded-3xl p-5" : "rounded-2xl p-4 sm:p-5"
      }`}
    >
      {/* Top toolbar */}
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <div className="cyber-elevated flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs">
            <Layers className="h-3.5 w-3.5 text-slate-400" />
            <span className="text-slate-400">Lote:</span>
            <select
              aria-label="Cantidad en lote"
              value={batchCount}
              onChange={(e) => onBatchCountChange(Number(e.target.value))}
              className="bg-transparent font-mono font-bold text-slate-100 outline-none"
            >
              {Array.from({ length: 10 }, (_, i) => i + 1).map((n) => (
                <option key={n} value={n} className="bg-slate-900 text-slate-100">
                  {n}
                </option>
              ))}
            </select>
          </div>

          <div className="cyber-elevated flex items-center gap-1 rounded-lg px-2 py-1 text-xs">
            <Timer className="ml-0.5 h-3.5 w-3.5 text-slate-400" />
            <span className="hidden text-slate-400 sm:inline">Auto-limpiar:</span>
            {([15, 30, 60] as const).map((ttl) => (
              <button
                key={ttl}
                type="button"
                onClick={() => onClipboardTtlChange(ttl)}
                className={`rounded px-1.5 py-0.5 font-mono text-[11px] transition ${
                  clipboardTtl === ttl
                    ? "bg-white/15 font-bold text-white"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                {ttl}s
              </button>
            ))}
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onToggleMask}
            title={masked ? "Mostrar secretos" : "Ocultar secretos"}
            className={`cyber-elevated inline-flex items-center gap-1.5 font-medium text-slate-300 transition hover:text-white ${
              isTouch
                ? "h-10 rounded-xl px-3.5 text-xs font-bold"
                : isStudio
                  ? "h-9 rounded-full px-3.5 text-xs"
                  : "rounded-lg px-2.5 py-1.5 text-xs"
            }`}
          >
            {masked ? (
              <Eye className="h-4 w-4" />
            ) : (
              <EyeOff className="h-4 w-4" />
            )}
            <span className={isModern ? "inline" : "hidden sm:inline"}>
              {masked ? "Mostrar" : "Ocultar"}
            </span>
          </button>

          {items.length > 1 && (
            <button
              type="button"
              onClick={onCopyAll}
              className={`cyber-elevated inline-flex items-center gap-1.5 text-xs font-medium text-slate-200 transition hover:border-slate-600 ${
                isTouch ? "h-10 rounded-xl px-3.5 font-bold" : isStudio ? "h-9 rounded-full px-3.5" : "rounded-lg px-2.5 py-1.5"
              }`}
            >
              {copiedIndex === "all" ? (
                <Check className="h-3.5 w-3.5 text-emerald-400" />
              ) : (
                <Copy className="h-3.5 w-3.5" />
              )}
              <span>Copiar lote</span>
            </button>
          )}

          {!isModern && (
            <button
              type="button"
              onClick={onRegenerate}
              className="btn-accent-text inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-bold transition hover:brightness-110 active:scale-[0.98]"
              style={{ backgroundColor: "var(--accent)" }}
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>Regenerar</span>
            </button>
          )}
        </div>
      </div>

      {/* Generated items list */}
      {items.length === 0 ? (
        <div className="cyber-elevated flex flex-col items-center justify-center gap-2.5 rounded-xl px-4 py-8 text-center">
          <p className="text-xs text-slate-400">
            Memoria visual y portapapeles limpiados. Cero rastros en pantalla.
          </p>
          <button
            type="button"
            onClick={onRegenerate}
            className={`btn-accent-text inline-flex items-center gap-2 font-bold transition hover:brightness-110 ${
              isTouch ? "h-13 rounded-2xl px-6 text-sm" : isModern ? "h-11 rounded-xl px-5 text-sm" : "rounded-lg px-3.5 py-1.5 text-xs"
            }`}
            style={{ backgroundColor: "var(--accent)" }}
          >
            <RefreshCw className="h-4 w-4" />
            <span>Generar nuevo secreto</span>
          </button>
        </div>
      ) : (
        <div className="space-y-3">
          {items.map((item, idx) => {
            const isCopied = copiedIndex === idx;
            const showNato = natoIndex === idx;
            const modeLabel = MODE_LABELS[item.mode] ?? item.mode;

            return (
              <div
                key={`${idx}-${item.value.slice(0, 10)}`}
                className={`cyber-elevated group transition hover:border-slate-600/80 ${
                  isTouch
                    ? "rounded-2xl p-4 space-y-3.5"
                    : isModern
                      ? "rounded-2xl p-4 space-y-3"
                      : "rounded-xl px-3.5 py-3"
                }`}
              >
                <div
                  className={
                    isModern
                      ? "space-y-3"
                      : "flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between"
                  }
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      {items.length > 1 && (
                        <span className="font-mono text-[11px] text-slate-500">
                          #{idx + 1}
                        </span>
                      )}
                      <code
                        className={`font-mono-secret break-all font-semibold leading-relaxed ${
                          isTouch ? "text-base sm:text-xl" : isPro || isStudio ? "text-base sm:text-lg" : "text-sm font-medium sm:text-base"
                        }`}
                      >
                        {renderHighlightedSecret(item, masked)}
                      </code>
                    </div>
                    <div className="mt-1.5 flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
                      <span className="font-semibold text-slate-400">
                        {modeLabel}
                      </span>
                      <span>•</span>
                      <span>
                        {item.mode === "bip39"
                          ? `${item.value.split(/\s+/).length} palabras`
                          : `${[...item.value].length} caracteres`}
                      </span>
                      <span>•</span>
                      <span className="font-mono text-cyan-300/90">
                        {item.entropyBits.toFixed(1)} bits
                      </span>
                    </div>
                  </div>

                  {isModern ? (
                    <div className="space-y-2">
                      <div className="grid grid-cols-2 gap-2.5">
                        <button
                          type="button"
                          onClick={() => onCopyItem(item.value, idx)}
                          aria-label={`Copiar elemento ${idx + 1}`}
                          className={`btn-accent-text inline-flex items-center justify-center gap-2 font-extrabold shadow-md transition hover:brightness-110 active:scale-[0.97] ${
                            isTouch
                              ? "h-14 rounded-2xl text-sm"
                              : isStudio
                                ? "h-12 rounded-full text-sm"
                                : "h-12 rounded-xl text-sm"
                          }`}
                          style={{ backgroundColor: "var(--accent)" }}
                        >
                          {isCopied ? (
                            <>
                              <Check className="h-5 w-5" />
                              <span>¡Copiado!</span>
                            </>
                          ) : (
                            <>
                              <Copy className="h-5 w-5" />
                              <span>Copiar</span>
                            </>
                          )}
                        </button>

                        {idx === 0 ? (
                          <button
                            type="button"
                            onClick={onRegenerate}
                            className={`inline-flex items-center justify-center gap-2 border border-slate-600/80 bg-slate-900/70 font-extrabold text-slate-100 transition hover:border-cyan-400/60 active:scale-[0.97] ${
                              isTouch
                                ? "h-14 rounded-2xl text-sm"
                                : isStudio
                                  ? "h-12 rounded-full text-sm"
                                  : "h-12 rounded-xl text-sm"
                            }`}
                          >
                            <RefreshCw className="h-5 w-5" style={{ color: "var(--accent)" }} />
                            <span>Regenerar</span>
                          </button>
                        ) : (
                          <button
                            type="button"
                            onClick={() =>
                              onShowQr(item.value, modeLabel, item.entropyBits)
                            }
                            className={`inline-flex items-center justify-center gap-2 border border-slate-600/80 bg-slate-900/70 font-bold text-slate-200 transition hover:border-cyan-400/60 active:scale-[0.97] ${
                              isTouch ? "h-14 rounded-2xl text-sm" : isStudio ? "h-12 rounded-full text-sm" : "h-12 rounded-xl text-sm"
                            }`}
                          >
                            <QrCode className="h-4.5 w-4.5" />
                            <span>Código QR</span>
                          </button>
                        )}
                      </div>

                      <div className="grid grid-cols-2 gap-2">
                        <button
                          type="button"
                          onClick={() =>
                            onShowQr(item.value, modeLabel, item.entropyBits)
                          }
                          aria-label={`Código QR elemento ${idx + 1}`}
                          className={`flex items-center justify-center gap-1.5 border border-slate-700/80 bg-slate-900/60 text-xs font-bold text-slate-300 transition hover:border-cyan-400/50 hover:text-white active:scale-95 ${
                            isTouch ? "h-11 rounded-xl" : isStudio ? "h-10 rounded-full" : "h-10 rounded-xl"
                          }`}
                        >
                          <QrCode className="h-4 w-4" />
                          <span>Código QR</span>
                        </button>

                        <button
                          type="button"
                          onClick={() =>
                            setNatoIndex((cur) => (cur === idx ? null : idx))
                          }
                          aria-label={`Deletreo NATO elemento ${idx + 1}`}
                          className={`flex items-center justify-center gap-1.5 border text-xs font-bold transition active:scale-95 ${
                            isTouch ? "h-11 rounded-xl" : isStudio ? "h-10 rounded-full" : "h-10 rounded-xl"
                          } ${
                            showNato
                              ? "border-cyan-400/60 bg-cyan-400/15 text-cyan-200"
                              : "border-slate-700/80 bg-slate-900/60 text-slate-300 hover:border-cyan-400/50 hover:text-white"
                          }`}
                        >
                          <Radio className="h-4 w-4" />
                          <span>Deletreo NATO</span>
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() =>
                          onShowQr(item.value, modeLabel, item.entropyBits)
                        }
                        aria-label={`Código QR elemento ${idx + 1}`}
                        title="Mostrar código QR offline"
                        className="flex items-center gap-1 rounded-lg border border-slate-700/80 bg-slate-900/70 px-2.5 py-2 text-xs font-medium text-slate-300 transition hover:border-cyan-400/50 hover:text-white active:scale-95"
                      >
                        <QrCode className="h-3.5 w-3.5" />
                        <span className="hidden md:inline">QR</span>
                      </button>

                      <button
                        type="button"
                        onClick={() =>
                          setNatoIndex((cur) => (cur === idx ? null : idx))
                        }
                        aria-label={`Deletreo NATO elemento ${idx + 1}`}
                        title="Deletreo fonético NATO"
                        className={`flex items-center gap-1 rounded-lg border px-2.5 py-2 text-xs font-medium transition active:scale-95 ${
                          showNato
                            ? "border-cyan-400/60 bg-cyan-400/15 text-cyan-200"
                            : "border-slate-700/80 bg-slate-900/70 text-slate-300 hover:border-cyan-400/50 hover:text-white"
                        }`}
                      >
                        <Radio className="h-3.5 w-3.5" />
                        <span className="hidden md:inline">NATO</span>
                      </button>

                      <button
                        type="button"
                        onClick={() => onCopyItem(item.value, idx)}
                        aria-label={`Copiar elemento ${idx + 1}`}
                        className="flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-slate-900/70 px-3 py-2 text-xs font-semibold text-slate-200 transition hover:border-slate-500 hover:text-white active:scale-95"
                      >
                        {isCopied ? (
                          <>
                            <Check className="h-3.5 w-3.5 text-emerald-400" />
                            <span className="text-emerald-300">Copiado</span>
                          </>
                        ) : (
                          <>
                            <Copy className="h-3.5 w-3.5" />
                            <span>Copiar</span>
                          </>
                        )}
                      </button>
                    </div>
                  )}
                </div>

                {showNato && !masked && (
                  <NatoSpellingView value={item.value} onCopyNato={onCopyPlain} />
                )}
              </div>
            );
          })}
        </div>
      )}

      {/* Clipboard auto-clear countdown banner */}
      {timerState.active && (
        <div className="mt-3 overflow-hidden rounded-xl border border-emerald-500/30 bg-emerald-950/25">
          <div className="flex items-center justify-between px-3 py-2 text-xs">
            <span className="text-emerald-300">
              Portapapeles se limpiará automáticamente en{" "}
              <strong className="font-mono">{timerState.remainingSeconds}s</strong>
            </span>
            <button
              type="button"
              onClick={onClearClipboard}
              className="inline-flex items-center gap-1 rounded-md bg-emerald-500/15 px-2 py-0.5 text-[11px] font-semibold text-emerald-200 transition hover:bg-emerald-500/25"
            >
              <Trash2 className="h-3 w-3" />
              Limpiar ahora
            </button>
          </div>
          <div className="h-1 w-full bg-slate-900">
            <div
              className="h-full bg-emerald-400 transition-all duration-1000 ease-linear"
              style={{ width: `${progressPct}%` }}
            />
          </div>
        </div>
      )}
    </section>
  );
}
