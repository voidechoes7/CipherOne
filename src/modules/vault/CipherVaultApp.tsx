import * as React from "react";
import { listen } from "@tauri-apps/api/event";
import {
  FileArchive,
  FolderSync,
  KeyRound,
  Lock,
  Menu,
  Moon,
  Plus,
  Settings,
  Shield,
  Sun,
  X,
} from "lucide-react";
import { backend, isTauriRuntime, type AppSettings, type VaultInfo } from "@/lib/api";
import {
  isValidTheme,
  loadTheme,
  nextQuickTheme,
  resolveMode,
  THEME_STORAGE_KEY,
  type ThemeId,
} from "@/lib/themes";
import { cn } from "@/lib/utils";
import type { ModuleUiLayoutChoice, UiLayoutId } from "../../lib/uiLayoutPrefs";
import { BackupProfilesView } from "./components/BackupProfilesView";
import { CreateVaultWizard } from "./components/CreateVaultWizard";
import { FileExplorer } from "./components/FileExplorer";
import { PasswordGeneratorView } from "./components/PasswordGeneratorView";
import { SettingsView } from "./components/SettingsView";
import { Sidebar, type ActiveView } from "./components/Sidebar";
import { ToolsView } from "./components/ToolsView";
import { UnlockDialog } from "./components/UnlockDialog";
import { VaultDashboard } from "./components/VaultDashboard";

interface TransferEvent {
  vault_id: string;
  operation: string;
  done: number;
  total: number;
}

export interface CipherVaultModuleProps {
  isActive?: boolean;
  lockSignal?: number;
  onUnlockedCountChange?: (count: number) => void;
  biometricGateEnabled?: boolean;
  biometricLabel?: string;
  onToggleBiometricGate?: (enabled: boolean) => Promise<boolean>;
  uiLayout?: UiLayoutId;
  uiLayoutChoice?: ModuleUiLayoutChoice;
  hubUiLayout?: UiLayoutId;
  onChangeUiLayout?: (choice: ModuleUiLayoutChoice) => void;
}

const DEFAULT_VAULT_SETTINGS: AppSettings = {
  theme: "neon-cyber",
  auto_lock_minutes: 10,
  hide_recent_vaults: false,
  hide_vault_paths: false,
  secure_wipe_originals: true,
  confirm_before_move: true,
  clipboard_clear_seconds: 30,
};

export const CipherVaultApp: React.FC<CipherVaultModuleProps> = ({
  lockSignal = 0,
  onUnlockedCountChange,
  biometricGateEnabled = false,
  biometricLabel = "Face ID",
  onToggleBiometricGate,
  uiLayout = "classic",
  uiLayoutChoice = "inherit",
  hubUiLayout = "classic",
  onChangeUiLayout,
}) => {
  const [vaults, setVaults] = React.useState<VaultInfo[]>([]);
  const [view, setView] = React.useState<ActiveView>({ kind: "dashboard" });
  const [theme, setTheme] = React.useState<ThemeId>(() => loadTheme());
  const [vaultSettings, setVaultSettings] = React.useState<AppSettings>(() => ({
    ...DEFAULT_VAULT_SETTINGS,
    theme: loadTheme(),
  }));
  const [wizardOpen, setWizardOpen] = React.useState(false);
  const [unlockTarget, setUnlockTarget] = React.useState<VaultInfo | null>(null);
  const [transfer, setTransfer] = React.useState<TransferEvent | null>(null);
  const [mobileMenuOpen, setMobileMenuOpen] = React.useState(false);

  const refreshVaults = React.useCallback(async () => {
    const list = await backend.listVaults();
    setVaults(list);
    onUnlockedCountChange?.(list.filter((v) => v.unlocked).length);
  }, [onUnlockedCountChange]);

  React.useEffect(() => {
    try {
      localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // ignore storage errors
    }
  }, [theme]);

  React.useEffect(() => {
    void refreshVaults();
    void backend.getSettings().then((s) => {
      const merged: AppSettings = { ...DEFAULT_VAULT_SETTINGS, ...s };
      if (isValidTheme(merged.theme)) {
        setTheme(merged.theme);
      }
      setVaultSettings(merged);
    });
  }, [refreshVaults]);

  React.useEffect(() => {
    if (lockSignal > 0) {
      void refreshVaults();
      setView({ kind: "dashboard" });
    }
  }, [lockSignal, refreshVaults]);

  React.useEffect(() => {
    if (!isTauriRuntime()) return;
    let unlistenProgress: (() => void) | undefined;
    let unlistenAutoLock: (() => void) | undefined;

    void listen<TransferEvent>("vault:transfer-progress", (event) => {
      const p = event.payload;
      if (p.total > 0 && p.done >= p.total) {
        setTransfer(null);
      } else {
        setTransfer(p);
      }
    }).then((fn) => {
      unlistenProgress = fn;
    });

    void listen<string[]>("vault:auto-locked", () => {
      void refreshVaults();
      setView({ kind: "dashboard" });
    }).then((fn) => {
      unlistenAutoLock = fn;
    });

    return () => {
      unlistenProgress?.();
      unlistenAutoLock?.();
    };
  }, [refreshVaults]);

  const handleAddExisting = async () => {
    const path = await backend.pickFolder("Select existing CVZ v1 vault folder");
    if (!path) return;
    await backend.registerExistingVault(path);
    await refreshVaults();
  };

  const handleLockVault = async (vaultId: string) => {
    await backend.lockVault(vaultId);
    await refreshVaults();
    if (view.kind === "explorer" && view.vaultId === vaultId) {
      setView({ kind: "dashboard" });
    }
  };

  const handleLockAll = async () => {
    await backend.lockAllVaults();
    await refreshVaults();
    if (view.kind === "explorer") {
      setView({ kind: "dashboard" });
    }
  };

  const handleRemoveVault = async (vaultId: string) => {
    await backend.removeVaultEntry(vaultId);
    await refreshVaults();
    if (view.kind === "explorer" && view.vaultId === vaultId) {
      setView({ kind: "dashboard" });
    }
  };

  const handleClearRecentVaults = async (): Promise<number> => {
    const count = await backend.clearRecentVaults();
    await refreshVaults();
    setView({ kind: "dashboard" });
    return count;
  };

  const handleUpdateSettings = async (patch: Partial<AppSettings>) => {
    const next: AppSettings = { ...vaultSettings, ...patch };
    setVaultSettings(next);
    await backend.updateSettings(next);
  };

  const handleThemeChange = async (next: ThemeId) => {
    setTheme(next);
    await handleUpdateSettings({ theme: next });
  };

  const handleQuickToggleTheme = () => {
    void handleThemeChange(nextQuickTheme(theme));
  };

  const selectView = (next: ActiveView) => {
    setView(next);
    setMobileMenuOpen(false);
  };

  const activeVault =
    view.kind === "explorer" ? vaults.find((v) => v.id === view.vaultId) : undefined;
  const anyUnlocked = vaults.some((v) => v.unlocked);
  const sidebarVaults = vaultSettings.hide_recent_vaults
    ? vaults.filter((v) => v.unlocked)
    : vaults;
  const resolvedMode = resolveMode(theme);
  const isDark = resolvedMode === "dark";
  const effectiveTheme =
    theme === "system" ? (isDark ? "neon-cyber" : "arctic-light") : theme;

  const isPro = uiLayout === "vault-pro";
  const isTouch = uiLayout === "touch-bento";
  const isStudio = uiLayout === "neo-studio";

  return (
    <div
      data-vault-theme={effectiveTheme}
      data-vault-mode={resolvedMode}
      data-vault-layout={uiLayout}
      className={cn(
        "mod-vault flex h-full w-full flex-col overflow-hidden bg-background text-foreground md:flex-row",
        isDark ? "dark" : ""
      )}
      onPointerDown={() => void backend.touchActivity()}
    >
      {/* Mobile top bar (< 768px) */}
      <header
        className={cn(
          "surface-glass flex shrink-0 items-center justify-between border-b border-border px-4 md:hidden",
          isTouch ? "py-3" : isPro ? "bg-card py-3" : "py-2.5"
        )}
      >
        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={() => setMobileMenuOpen(true)}
            className={cn(
              "text-muted-foreground hover:bg-accent hover:text-foreground",
              isTouch
                ? "rounded-xl border border-border bg-card p-2.5"
                : isPro
                  ? "rounded-lg border border-border bg-muted/60 p-2"
                  : "rounded-md p-1.5"
            )}
            aria-label="Open navigation menu"
          >
            <Menu className={isTouch ? "h-5 w-5" : "h-5 w-5"} />
          </button>
          <img
            src="/vault-logo.png"
            alt="Fortress CipherVaultX"
            className={cn(
              "border border-primary/30 object-cover",
              isTouch ? "h-9 w-9 rounded-xl" : "h-7 w-7 rounded-md"
            )}
          />
          <div>
            <div className={cn("font-semibold leading-tight tracking-tight", isTouch ? "text-base font-bold" : "text-sm")}>
              CipherVault
            </div>
            <div className="text-[10px] text-muted-foreground">
              {isPro
                ? "Bitwarden Pro UI · CVZ v1"
                : isTouch
                  ? "Touch XL · CVZ v1"
                  : isStudio
                    ? "Neo Studio · CVZ v1"
                    : "Fortress · Full Edition"}
            </div>
          </div>
        </div>
        <div className="flex items-center gap-1.5">
          {(isPro || isTouch || isStudio) && view.kind === "dashboard" && (
            <button
              type="button"
              onClick={() => setWizardOpen(true)}
              className={cn(
                "inline-flex items-center gap-1 bg-primary font-bold text-primary-foreground shadow-sm transition active:scale-95",
                isTouch
                  ? "h-10 rounded-xl px-3.5 text-xs"
                  : isStudio
                    ? "h-9 rounded-full px-3.5 text-xs"
                    : "h-9 rounded-lg px-3 text-xs"
              )}
            >
              <Plus className="h-4 w-4" />
              <span>New</span>
            </button>
          )}
          <button
            type="button"
            onClick={handleQuickToggleTheme}
            className={cn(
              "border border-border bg-card text-primary hover:bg-accent",
              isTouch ? "rounded-xl p-2.5" : isStudio ? "rounded-full p-2" : "rounded-md p-1.5"
            )}
            aria-label="Toggle light or dark theme"
          >
            {isDark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          </button>
          {anyUnlocked && (
            <button
              type="button"
              onClick={() => void handleLockAll()}
              className={cn(
                "inline-flex items-center gap-1 border border-border bg-card font-medium text-foreground",
                isTouch
                  ? "h-10 rounded-xl px-3 text-xs font-bold"
                  : isStudio
                    ? "h-9 rounded-full px-3 text-xs font-semibold"
                    : "rounded-md px-2.5 py-1.5 text-xs"
              )}
            >
              <Lock className="h-3.5 w-3.5 text-primary" />
              Lock
            </button>
          )}
        </div>
      </header>

      {/* Desktop persistent sidebar (>= 768px) */}
      <div className="hidden h-full md:flex">
        <Sidebar
          vaults={sidebarVaults}
          view={view}
          theme={theme}
          onQuickToggleTheme={handleQuickToggleTheme}
          onSelectView={selectView}
          onCreateVault={() => setWizardOpen(true)}
          onLockAll={handleLockAll}
        />
      </div>

      {/* Mobile slide-over drawer (< 768px) */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 flex md:hidden">
          <div
            className="fixed inset-0 bg-background/75 backdrop-blur-sm"
            onClick={() => setMobileMenuOpen(false)}
          />
          <div className="relative z-10 flex h-full w-72 max-w-[85vw] flex-col shadow-2xl">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(false)}
              className="absolute right-3 top-4 z-20 rounded-md p-1.5 text-muted-foreground hover:bg-accent hover:text-foreground"
              aria-label="Close navigation menu"
            >
              <X className="h-4 w-4" />
            </button>
            <Sidebar
              vaults={sidebarVaults}
              view={view}
              theme={theme}
              onQuickToggleTheme={handleQuickToggleTheme}
              onSelectView={selectView}
              onCreateVault={() => {
                setMobileMenuOpen(false);
                setWizardOpen(true);
              }}
              onLockAll={() => {
                setMobileMenuOpen(false);
                void handleLockAll();
              }}
            />
          </div>
        </div>
      )}

      <main className="flex-1 overflow-x-hidden overflow-y-auto">
        {view.kind === "dashboard" && (
          <VaultDashboard
            vaults={vaults}
            uiLayout={uiLayout}
            hideRecentVaults={vaultSettings.hide_recent_vaults}
            hideVaultPaths={vaultSettings.hide_vault_paths}
            onCreateVault={() => setWizardOpen(true)}
            onAddExisting={handleAddExisting}
            onRequestUnlock={(v) => setUnlockTarget(v)}
            onOpenVault={(id) => selectView({ kind: "explorer", vaultId: id })}
            onLockVault={handleLockVault}
            onRemoveVault={handleRemoveVault}
          />
        )}

        {view.kind === "explorer" && activeVault && activeVault.unlocked && (
          <FileExplorer
            vault={activeVault}
            uiLayout={uiLayout}
            secureWipeOriginals={vaultSettings.secure_wipe_originals}
            confirmBeforeMove={vaultSettings.confirm_before_move}
            transfer={
              transfer && transfer.vault_id === activeVault.id
                ? {
                    operation: transfer.operation,
                    done: transfer.done,
                    total: transfer.total,
                  }
                : null
            }
            onLock={handleLockVault}
          />
        )}

        {view.kind === "backups" && <BackupProfilesView vaults={vaults} />}

        {view.kind === "generator" && <PasswordGeneratorView />}

        {view.kind === "tools" && <ToolsView />}

        {view.kind === "settings" && (
          <SettingsView
            theme={theme}
            settings={vaultSettings}
            vaults={vaults}
            biometricGateEnabled={biometricGateEnabled}
            biometricLabel={biometricLabel}
            onToggleBiometricGate={onToggleBiometricGate}
            onThemeChange={handleThemeChange}
            onUpdateSettings={handleUpdateSettings}
            onClearRecentVaults={handleClearRecentVaults}
            uiLayoutChoice={uiLayoutChoice}
            hubUiLayout={hubUiLayout}
            onChangeUiLayout={onChangeUiLayout}
          />
        )}
      </main>

      {/* Mobile bottom tab bar (< 768px) */}
      <nav
        aria-label="Mobile bottom navigation"
        className={cn(
          "surface-glass grid shrink-0 grid-cols-5 border-t border-border md:hidden",
          isStudio && "mx-3 mb-2 rounded-full border shadow-xl px-1.5",
          isTouch && "px-1 pt-1",
          isPro && "bg-card shadow-[0_-4px_16px_rgba(0,0,0,0.12)]"
        )}
        style={{
          paddingBottom: isStudio
            ? "0.35rem"
            : "max(0.45rem, env(safe-area-inset-bottom))",
        }}
      >
        {(
          [
            {
              key: "dashboard",
              label: "Vaults",
              icon: Shield,
              active: view.kind === "dashboard" || view.kind === "explorer",
              target: { kind: "dashboard" } as ActiveView,
            },
            {
              key: "backups",
              label: "Backup",
              icon: FolderSync,
              active: view.kind === "backups",
              target: { kind: "backups" } as ActiveView,
            },
            {
              key: "tools",
              label: "Tools",
              icon: FileArchive,
              active: view.kind === "tools",
              target: { kind: "tools" } as ActiveView,
            },
            {
              key: "generator",
              label: "PassGen",
              icon: KeyRound,
              active: view.kind === "generator",
              target: { kind: "generator" } as ActiveView,
            },
            {
              key: "settings",
              label: "Settings",
              icon: Settings,
              active: view.kind === "settings",
              target: { kind: "settings" } as ActiveView,
            },
          ] as const
        ).map((item) => {
          const Icon = item.icon;
          return (
            <button
              key={item.key}
              type="button"
              onClick={() => selectView(item.target)}
              className={cn(
                "relative flex flex-col items-center justify-center transition-all",
                isTouch
                  ? "mx-0.5 gap-1 rounded-2xl py-2.5 text-[11px] font-bold"
                  : isPro
                    ? "gap-1 py-2.5 text-[11px] font-semibold"
                    : isStudio
                      ? "mx-0.5 my-1 gap-0.5 rounded-full py-2 text-[10px] font-bold"
                      : "gap-0.5 py-2 text-[10px] font-medium",
                item.active
                  ? isTouch
                    ? "bg-primary/15 text-primary"
                    : isStudio
                      ? "bg-primary text-primary-foreground shadow-sm"
                      : "text-primary"
                  : "text-muted-foreground hover:text-foreground"
              )}
            >
              {isPro && item.active && (
                <span className="absolute inset-x-3 top-0 h-0.5 rounded-full bg-primary" />
              )}
              <Icon className={isTouch ? "h-5 w-5" : isPro ? "h-5 w-5" : "h-4 w-4"} />
              <span>{item.label}</span>
            </button>
          );
        })}
      </nav>

      <CreateVaultWizard
        open={wizardOpen}
        onOpenChange={setWizardOpen}
        onCreated={async (created) => {
          await refreshVaults();
          selectView({ kind: "explorer", vaultId: created.id });
        }}
      />

      <UnlockDialog
        vault={unlockTarget}
        hideVaultPaths={vaultSettings.hide_vault_paths}
        onClose={() => setUnlockTarget(null)}
        onUnlocked={async (unlocked) => {
          setUnlockTarget(null);
          await refreshVaults();
          selectView({ kind: "explorer", vaultId: unlocked.id });
          // Automatically run any incremental backup profiles marked auto_run_on_unlock
          void backend.runAutoBackupsForVault(unlocked.id).catch(() => {});
        }}
      />
    </div>
  );
};

export default CipherVaultApp;
