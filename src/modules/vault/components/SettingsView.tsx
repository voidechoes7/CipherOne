import * as React from "react";
import { CheckCircle2, Fingerprint, Lock, ShieldAlert } from "lucide-react";
import { backend, type IntegrityReport, type VaultInfo } from "@/lib/api";
import { THEMES, type ThemeId } from "@/lib/themes";
import { cn } from "@/lib/utils";
import { Button } from "./ui/button";
import { Label } from "./ui/label";
import { Select } from "./ui/select";
import { Separator } from "./ui/separator";

interface SettingsViewProps {
  theme: ThemeId;
  autoLockMinutes: number;
  vaults: VaultInfo[];
  biometricGateEnabled?: boolean;
  biometricLabel?: string;
  onToggleBiometricGate?: (enabled: boolean) => Promise<boolean>;
  onThemeChange: (theme: ThemeId) => void;
  onAutoLockChange: (minutes: number) => void;
}

export const SettingsView: React.FC<SettingsViewProps> = ({
  theme,
  autoLockMinutes,
  vaults,
  biometricGateEnabled = false,
  biometricLabel = "Face ID",
  onToggleBiometricGate,
  onThemeChange,
  onAutoLockChange,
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
          Fortress Edition (Full Unlimited) — Liquid Glass themes, biometric access lock, session
          auto-lock, and authenticated vault integrity checks.
        </p>
      </div>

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

      <section className="space-y-3">
        <h2 className="text-base font-medium">Auto-Lock Inactivity Timeout</h2>
        <div className="max-w-xs space-y-1.5">
          <Label htmlFor="autolock-select">Lock all vaults after inactivity</Label>
          <Select
            id="autolock-select"
            value={String(autoLockMinutes)}
            onChange={(e) => onAutoLockChange(Number(e.target.value))}
          >
            <option value="0">Disabled</option>
            <option value="5">5 minutes</option>
            <option value="10">10 minutes</option>
            <option value="15">15 minutes</option>
            <option value="30">30 minutes</option>
            <option value="60">60 minutes</option>
          </Select>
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
