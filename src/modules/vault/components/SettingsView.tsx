import * as React from "react";
import { CheckCircle2, EyeOff, Fingerprint, Lock, ShieldAlert, Trash2 } from "lucide-react";
import { backend, type AppSettings, type IntegrityReport, type VaultInfo } from "@/lib/api";
import { THEMES, type ThemeId } from "@/lib/themes";
import { cn } from "@/lib/utils";
import { Button } from "./ui/button";
import { Label } from "./ui/label";
import { Select } from "./ui/select";
import { Separator } from "./ui/separator";
import { UiLayoutPicker } from "../../../components/UiLayoutPicker";
import type { ModuleUiLayoutChoice, UiLayoutId } from "../../../lib/uiLayoutPrefs";

interface SettingsViewProps {
  theme: ThemeId;
  settings: AppSettings;
  vaults: VaultInfo[];
  biometricGateEnabled?: boolean;
  biometricLabel?: string;
  onToggleBiometricGate?: (enabled: boolean) => Promise<boolean>;
  onThemeChange: (theme: ThemeId) => void;
  onUpdateSettings: (patch: Partial<AppSettings>) => Promise<void>;
  onClearRecentVaults: () => Promise<number>;
  uiLayoutChoice?: ModuleUiLayoutChoice;
  hubUiLayout?: UiLayoutId;
  onChangeUiLayout?: (choice: ModuleUiLayoutChoice) => void;
}

export const SettingsView: React.FC<SettingsViewProps> = ({
  theme,
  settings,
  vaults,
  biometricGateEnabled = false,
  biometricLabel = "Face ID",
  onToggleBiometricGate,
  onThemeChange,
  onUpdateSettings,
  onClearRecentVaults,
  uiLayoutChoice = "inherit",
  hubUiLayout = "classic",
  onChangeUiLayout,
}) => {
  const unlockedVaults = vaults.filter((v) => v.unlocked);
  const [selectedVaultId, setSelectedVaultId] = React.useState<string>(
    unlockedVaults[0]?.id ?? ""
  );
  const [verifying, setVerifying] = React.useState(false);
  const [report, setReport] = React.useState<IntegrityReport | null>(null);
  const [verifyError, setVerifyError] = React.useState<string | null>(null);
  const [bioBusy, setBioBusy] = React.useState(false);
  const [bioError, setBioError] = React.useState<string | null>(null);
  const [bioNotice, setBioNotice] = React.useState<string | null>(null);
  const [confirmClearRecent, setConfirmClearRecent] = React.useState(false);
  const [clearNotice, setClearNotice] = React.useState<string | null>(null);

  React.useEffect(() => {
    if (!unlockedVaults.some((v) => v.id === selectedVaultId)) {
      setSelectedVaultId(unlockedVaults[0]?.id ?? "");
    }
  }, [unlockedVaults, selectedVaultId]);

  const handleSelectTheme = (id: ThemeId) => {
    onThemeChange(id);
  };

  const handleToggleBio = async (next: boolean) => {
    if (!onToggleBiometricGate) return;
    setBioBusy(true);
    setBioError(null);
    setBioNotice(null);
    try {
      const ok = await onToggleBiometricGate(next);
      if (ok) {
        setBioNotice(
          next
            ? `${biometricLabel} lock enabled for CipherVault module entry.`
            : `${biometricLabel} lock disabled for CipherVault.`
        );
      }
    } catch (err) {
      setBioError(err instanceof Error ? err.message : String(err));
    } finally {
      setBioBusy(false);
    }
  };

  const handleClearRecents = async () => {
    const removed = await onClearRecentVaults();
    setConfirmClearRecent(false);
    setClearNotice(
      removed > 0
        ? `Cleared ${removed} recent vault${removed > 1 ? "s" : ""} from list (encrypted folders on disk were NOT deleted).`
        : "Recent vaults list is already empty."
    );
  };

  const handleVerify = async () => {
    if (!selectedVaultId) return;
    setVerifying(true);
    setReport(null);
    setVerifyError(null);
    try {
      const res = await backend.verifyVault(selectedVaultId);
      setReport(res);
    } catch (err) {
      setVerifyError(err instanceof Error ? err.message : String(err));
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="mx-auto max-w-3xl space-y-8 p-4 md:p-8">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Settings &amp; Verification</h1>
        <p className="mt-1 text-sm text-muted-foreground">
          Fortress Edition (Full Unlimited) — Independent UI layouts, Liquid Glass themes, biometric
          access lock, stealth OPSEC privacy, Move-to-Vault wiping, and integrity checks.
        </p>
      </div>

      {onChangeUiLayout && (
        <>
          <section className="space-y-4 rounded-2xl border border-border bg-card p-5">
            <UiLayoutPicker
              value={uiLayoutChoice}
              hubLayout={hubUiLayout}
              allowInherit
              title="Interfaz de CipherVault (UI Independiente)"
              subtitle="Cambia la estructura, menús prácticos y tamaño de botones solo para CipherVault — tu UI Base original queda intacta."
              onChange={onChangeUiLayout}
              surface="vault"
            />
          </section>
          <Separator />
        </>
      )}

      <section className="space-y-4">
        <div>
          <h2 className="text-base font-medium">Themes (Liquid Glass, Dark &amp; Light)</h2>
          <p className="mt-0.5 text-xs text-muted-foreground">
            Choose from 12 curated iOS Liquid Glass, dark, OLED, cyber, and daylight themes across
            iOS, Android, Windows, and Linux.
          </p>
        </div>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {THEMES.map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => handleSelectTheme(t.id)}
              className={cn(
                "rounded-xl border p-3.5 text-left transition-all",
                theme === t.id
                  ? "border-primary bg-accent shadow-sm ring-1 ring-primary/40"
                  : "border-border bg-card hover:border-primary/40 hover:bg-accent/40"
              )}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm font-semibold">{t.label}</span>
                <div className="flex items-center gap-1">
                  {t.swatches.map((hex, i) => (
                    <span
                      key={`${t.id}-${i}`}
                      className="h-3 w-3 rounded-full border border-border/80"
                      style={{ backgroundColor: hex }}
                    />
                  ))}
                </div>
              </div>
              <div className="mt-1.5 flex items-center justify-between gap-2">
                <span className="text-xs text-muted-foreground">{t.description}</span>
              </div>
              <div className="mt-2">
                <span className="inline-block rounded bg-muted px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
                  {t.mode === "system" ? "Auto" : t.mode}
                </span>
              </div>
            </button>
          ))}
        </div>
      </section>

      <Separator />

      {onToggleBiometricGate && (
        <>
          <section className="space-y-3 rounded-xl border border-border bg-card p-5">
            <div className="flex items-start justify-between gap-3">
              <div className="space-y-1">
                <h2 className="flex items-center gap-2 text-base font-medium">
                  <Fingerprint className="h-4 w-4 text-primary" />
                  Module Access Lock ({biometricLabel})
                </h2>
                <p className="text-xs leading-relaxed text-muted-foreground">
                  Requires {biometricLabel} before entering CipherVault from the Master Hub or after
                  returning from background. Enabling or disabling requires biometric confirmation.
                </p>
              </div>
              <span
                className={cn(
                  "shrink-0 rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-semibold",
                  biometricGateEnabled
                    ? "border-primary/40 bg-primary/15 text-primary"
                    : "border-border bg-muted text-muted-foreground"
                )}
              >
                {biometricGateEnabled ? "ENABLED" : "OFF"}
              </span>
            </div>

            <div className="flex flex-wrap gap-2">
              {!biometricGateEnabled ? (
                <Button
                  type="button"
                  size="sm"
                  disabled={bioBusy}
                  onClick={() => void handleToggleBio(true)}
                >
                  <Lock className="h-3.5 w-3.5" />
                  {bioBusy ? "Verifying…" : `Enable ${biometricLabel} Lock`}
                </Button>
              ) : (
                <Button
                  type="button"
                  size="sm"
                  variant="destructive"
                  disabled={bioBusy}
                  onClick={() => void handleToggleBio(false)}
                >
                  <Fingerprint className="h-3.5 w-3.5" />
                  {bioBusy ? "Verifying…" : `Disable ${biometricLabel} Lock`}
                </Button>
              )}
            </div>

            {bioError && <p className="text-xs text-destructive">{bioError}</p>}
            {bioNotice && <p className="text-xs text-primary">{bioNotice}</p>}
          </section>

          <Separator />
        </>
      )}

      {/* Privacy & OPSEC Controls */}
      <section className="space-y-4 rounded-xl border border-border bg-card p-5">
        <div className="space-y-1">
          <h2 className="flex items-center gap-2 text-base font-medium">
            <EyeOff className="h-4 w-4 text-primary" />
            Privacy, Stealth &amp; OPSEC Controls
          </h2>
          <p className="text-xs text-muted-foreground">
            Conceal recent vaults, mask filesystem paths, and control secure zero-wiping when moving
            files into an encrypted vault.
          </p>
        </div>

        <div className="space-y-3">
          <label className="flex cursor-pointer items-start justify-between gap-3 rounded-lg border border-border/80 bg-background/50 p-3">
            <div className="space-y-0.5">
              <div className="text-sm font-medium">Hide Recent Vaults (Stealth Mode)</div>
              <div className="text-xs text-muted-foreground">
                Conceals the saved vaults list on the Vaults dashboard and sidebar until you open a
                folder manually or tap Reveal.
              </div>
            </div>
            <input
              type="checkbox"
              checked={settings.hide_recent_vaults}
              onChange={(e) => void onUpdateSettings({ hide_recent_vaults: e.target.checked })}
              className="mt-1 h-4 w-4 accent-primary"
            />
          </label>

          <label className="flex cursor-pointer items-start justify-between gap-3 rounded-lg border border-border/80 bg-background/50 p-3">
            <div className="space-y-0.5">
              <div className="text-sm font-medium">Mask Full Vault Paths</div>
              <div className="text-xs text-muted-foreground">
                Hides full filesystem paths (<code>/private/var/mobile/...</code>) on vault cards
                and unlock screens against shoulder-surfing.
              </div>
            </div>
            <input
              type="checkbox"
              checked={settings.hide_vault_paths}
              onChange={(e) => void onUpdateSettings({ hide_vault_paths: e.target.checked })}
              className="mt-1 h-4 w-4 accent-primary"
            />
          </label>

          <label className="flex cursor-pointer items-start justify-between gap-3 rounded-lg border border-border/80 bg-background/50 p-3">
            <div className="space-y-0.5">
              <div className="text-sm font-medium">Secure Zero-Wipe Originals on Move (0x00)</div>
              <div className="text-xs text-muted-foreground">
                When using <strong>Move to Vault</strong>, overwrites original files with zero bytes
                before unlinking after verified encryption.
              </div>
            </div>
            <input
              type="checkbox"
              checked={settings.secure_wipe_originals}
              onChange={(e) => void onUpdateSettings({ secure_wipe_originals: e.target.checked })}
              className="mt-1 h-4 w-4 accent-primary"
            />
          </label>

          <label className="flex cursor-pointer items-start justify-between gap-3 rounded-lg border border-border/80 bg-background/50 p-3">
            <div className="space-y-0.5">
              <div className="text-sm font-medium">Confirm Before Moving &amp; Deleting Originals</div>
              <div className="text-xs text-muted-foreground">
                Displays a safety confirmation modal before Move-to-Vault removes original files.
              </div>
            </div>
            <input
              type="checkbox"
              checked={settings.confirm_before_move}
              onChange={(e) => void onUpdateSettings({ confirm_before_move: e.target.checked })}
              className="mt-1 h-4 w-4 accent-primary"
            />
          </label>
        </div>

        <div className="grid grid-cols-1 gap-4 pt-1 sm:grid-cols-2">
          <div className="space-y-1.5">
            <Label htmlFor="autolock-select">Auto-Lock Inactivity Timeout</Label>
            <Select
              id="autolock-select"
              value={String(settings.auto_lock_minutes)}
              onChange={(e) => void onUpdateSettings({ auto_lock_minutes: Number(e.target.value) })}
            >
              <option value="0">Disabled</option>
              <option value="2">2 minutes</option>
              <option value="5">5 minutes</option>
              <option value="10">10 minutes</option>
              <option value="15">15 minutes</option>
              <option value="30">30 minutes</option>
              <option value="60">60 minutes</option>
            </Select>
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="clipboard-clear-select">Clipboard Auto-Clear</Label>
            <Select
              id="clipboard-clear-select"
              value={String(settings.clipboard_clear_seconds)}
              onChange={(e) =>
                void onUpdateSettings({ clipboard_clear_seconds: Number(e.target.value) })
              }
            >
              <option value="0">Off</option>
              <option value="15">15 seconds</option>
              <option value="30">30 seconds</option>
              <option value="60">60 seconds</option>
            </Select>
          </div>
        </div>

        <div className="border-t border-border/70 pt-3">
          {!confirmClearRecent ? (
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={vaults.length === 0}
              onClick={() => {
                setClearNotice(null);
                setConfirmClearRecent(true);
              }}
            >
              <Trash2 className="h-3.5 w-3.5" />
              Clear Recent Vaults List ({vaults.length})
            </Button>
          ) : (
            <div className="flex flex-wrap items-center gap-2 rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-xs">
              <span className="flex-1 text-foreground">
                Remove all {vaults.length} vault(s) from the recent list? Your encrypted vault
                folders on disk will remain untouched.
              </span>
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() => setConfirmClearRecent(false)}
              >
                Cancel
              </Button>
              <Button
                type="button"
                size="sm"
                variant="destructive"
                onClick={() => void handleClearRecents()}
              >
                Clear List
              </Button>
            </div>
          )}
          {clearNotice && <p className="mt-2 text-xs text-primary">{clearNotice}</p>}
        </div>
      </section>

      <Separator />

      <section className="space-y-4">
        <div>
          <h2 className="text-base font-medium">Full Authenticated Integrity Verification</h2>
          <p className="mt-1 text-sm text-muted-foreground">
            Scans every filename (AES-SIV), directory marker, file header, and STREAM chunk in an
            unlocked vault.
          </p>
        </div>

        {unlockedVaults.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            Unlock a vault first to run integrity verification.
          </p>
        ) : (
          <div className="flex flex-wrap items-end gap-3">
            <div className="min-w-[220px] flex-1 space-y-1.5">
              <Label htmlFor="verify-vault">Unlocked Vault</Label>
              <Select
                id="verify-vault"
                value={selectedVaultId}
                onChange={(e) => setSelectedVaultId(e.target.value)}
              >
                {unlockedVaults.map((v) => (
                  <option key={v.id} value={v.id}>
                    {v.name}
                  </option>
                ))}
              </Select>
            </div>
            <Button onClick={handleVerify} disabled={verifying || !selectedVaultId}>
              {verifying ? "Scanning…" : "Run Integrity Scan"}
            </Button>
          </div>
        )}

        {verifyError && <p className="text-sm text-destructive">{verifyError}</p>}

        {report && (
          <div className="rounded-lg border border-border bg-card p-4 space-y-3">
            <div className="flex items-center gap-2">
              {report.issues.length === 0 ? (
                <CheckCircle2 className="h-5 w-5 text-primary" />
              ) : (
                <ShieldAlert className="h-5 w-5 text-destructive" />
              )}
              <span className="text-sm font-medium">
                {report.issues.length === 0
                  ? `Verified clean: ${report.files_checked} files, ${report.dirs_checked} directories.`
                  : `${report.issues.length} integrity failure(s) detected (${report.files_checked} files, ${report.dirs_checked} directories scanned).`}
              </span>
            </div>
            {report.issues.length > 0 && (
              <ul className="space-y-1.5 font-mono text-xs text-destructive">
                {report.issues.map((issue, idx) => (
                  <li key={`${issue.path}-${idx}`}>
                    {issue.path}: {issue.reason}
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </section>

      <Separator />

      <section className="rounded-lg border border-border bg-card p-4 text-xs leading-relaxed text-muted-foreground">
        <strong className="text-foreground">CipherVault Fortress (Full Edition):</strong> Integrated
        inside CipherOne with zero trial limits, 100% offline Cryptomator Format 8 (SIV_GCM) + CVZ
        v1 + standalone <code>.cvxenc</code> encryption and configurable Argon2id KDF.
      </section>
    </div>
  );
};
