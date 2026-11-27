import * as React from "react";
import {
  CheckCircle2,
  Clock,
  FolderOpen,
  FolderSync,
  Lock,
  Play,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import {
  backend,
  type BackupMode,
  type BackupProfileSummary,
  type BackupRunResult,
  type CipherSuite,
  type KdfProfile,
  type VaultInfo,
} from "@/lib/api";
import { formatBytes } from "@/lib/format";
import { MIN_PASSWORD_CHARS } from "@/lib/password";
import { Badge } from "./ui/badge";
import { Button } from "./ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "./ui/dialog";
import { Input } from "./ui/input";
import { Label } from "./ui/label";
import { Select } from "./ui/select";

interface BackupProfilesViewProps {
  vaults: VaultInfo[];
}

function formatEpoch(secs: number | null): string {
  if (!secs) return "Never run";
  try {
    return new Date(secs * 1000).toLocaleString();
  } catch {
    return "Recently";
  }
}

export const BackupProfilesView: React.FC<BackupProfilesViewProps> = ({ vaults }) => {
  const isMobile =
    typeof navigator !== "undefined" && /Android|iPhone|iPad|iPod/i.test(navigator.userAgent);

  const [profiles, setProfiles] = React.useState<BackupProfileSummary[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [runningId, setRunningId] = React.useState<string | null>(null);
  const [syncAllBusy, setSyncAllBusy] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [notice, setNotice] = React.useState<string | null>(null);

  // Create form state
  const [showForm, setShowForm] = React.useState(false);
  const [name, setName] = React.useState("");
  const [mode, setMode] = React.useState<BackupMode>("vault_mirror");
  const [sourceFolder, setSourceFolder] = React.useState("");
  const [targetVaultId, setTargetVaultId] = React.useState<string>(() => vaults[0]?.id ?? "");
  const [targetVaultDir, setTargetVaultDir] = React.useState("/AutoBackups");
  const [snapshotOutputDir, setSnapshotOutputDir] = React.useState("");
  const [autoRunOnUnlock, setAutoRunOnUnlock] = React.useState(true);
  const [scheduleHours, setScheduleHours] = React.useState(24);
  const [saving, setSaving] = React.useState(false);

  // Snapshot password modal (passwords are never saved on disk)
  const [snapshotRunTarget, setSnapshotRunTarget] = React.useState<BackupProfileSummary | null>(
    null
  );
  const [snapPassword, setSnapPassword] = React.useState("");
  const [snapSuite, setSnapSuite] = React.useState<CipherSuite>("xchacha20-poly1305");
  const [snapKdf, setSnapKdf] = React.useState<KdfProfile>(isMobile ? "mobile" : "desktop");

  // Delete confirmation modal
  const [deleteTarget, setDeleteTarget] = React.useState<BackupProfileSummary | null>(null);

  const loadProfiles = React.useCallback(async () => {
    setLoading(true);
    try {
      const list = await backend.listBackupProfiles();
      setProfiles(list);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void loadProfiles();
  }, [loadProfiles]);

  React.useEffect(() => {
    if (!targetVaultId && vaults.length > 0) {
      setTargetVaultId(vaults[0].id);
    }
  }, [vaults, targetVaultId]);

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    if (!name.trim()) {
      setError("Enter a name for this backup profile.");
      return;
    }
    if (!sourceFolder.trim()) {
      setError("Choose a source folder to back up.");
      return;
    }
    if (mode === "vault_mirror" && !targetVaultId) {
      setError("Create or select a target CipherVault first.");
      return;
    }
    setSaving(true);
    try {
      await backend.saveBackupProfile({
        name: name.trim(),
        mode,
        source_folder: sourceFolder.trim(),
        target_vault_id: mode === "vault_mirror" ? targetVaultId : null,
        target_vault_dir: targetVaultDir.trim() || "/AutoBackups",
        snapshot_output_dir:
          mode === "encrypted_snapshot" && snapshotOutputDir.trim()
            ? snapshotOutputDir.trim()
            : null,
        auto_run_on_unlock: mode === "vault_mirror" ? autoRunOnUnlock : false,
        schedule_interval_hours: scheduleHours,
      });
      setName("");
      setSourceFolder("");
      setShowForm(false);
      await loadProfiles();
      setNotice("Encrypted backup profile saved.");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  };

  const handleRunProfile = async (profile: BackupProfileSummary) => {
    setError(null);
    setNotice(null);
    if (profile.mode === "encrypted_snapshot") {
      setSnapPassword("");
      setSnapshotRunTarget(profile);
      return;
    }
    const targetVault = vaults.find((v) => v.id === profile.target_vault_id);
    if (!targetVault || !targetVault.unlocked) {
      setError(
        `Unlock "${targetVault?.name ?? "target vault"}" first in the Vaults tab to run incremental sync.`
      );
      return;
    }
    setRunningId(profile.id);
    try {
      const res: BackupRunResult = await backend.runBackupProfile({ profileId: profile.id });
      await loadProfiles();
      setNotice(
        `Synced "${res.profile_name}": ${res.files_synced} encrypted (${formatBytes(
          res.bytes_synced
        )}), ${res.files_skipped} unchanged skipped → ${res.output_path ?? "/"}`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setRunningId(null);
    }
  };

  const handleConfirmSnapshotRun = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!snapshotRunTarget) return;
    if ([...snapPassword].length < MIN_PASSWORD_CHARS) {
      setError(`Snapshot password must be at least ${MIN_PASSWORD_CHARS} characters.`);
      return;
    }
    const target = snapshotRunTarget;
    setRunningId(target.id);
    setError(null);
    setNotice(null);
    try {
      const res = await backend.runBackupProfile({
        profileId: target.id,
        password: snapPassword,
        suite: snapSuite,
        kdfProfile: snapKdf,
      });
      setSnapPassword("");
      setSnapshotRunTarget(null);
      await loadProfiles();
      setNotice(
        `Created encrypted cloud-ready snapshot (${formatBytes(res.bytes_synced)}) → ${
          res.output_path ?? ""
        }`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setRunningId(null);
    }
  };

  const handleSyncAllUnlocked = async () => {
    setError(null);
    setNotice(null);
    const unlockedIds = new Set(vaults.filter((v) => v.unlocked).map((v) => v.id));
    const runnable = profiles.filter(
      (p) => p.mode === "vault_mirror" && p.target_vault_id && unlockedIds.has(p.target_vault_id)
    );
    if (runnable.length === 0) {
      setError("No Vault Mirror profiles target an unlocked vault. Unlock a vault first.");
      return;
    }
    setSyncAllBusy(true);
    let totalSynced = 0;
    let totalSkipped = 0;
    let totalBytes = 0;
    try {
      for (const p of runnable) {
        const res = await backend.runBackupProfile({ profileId: p.id });
        totalSynced += res.files_synced;
        totalSkipped += res.files_skipped;
        totalBytes += res.bytes_synced;
      }
      await loadProfiles();
      setNotice(
        `1-Tap Sync complete (${runnable.length} profile${
          runnable.length > 1 ? "s" : ""
        }): ${totalSynced} encrypted (${formatBytes(totalBytes)}), ${totalSkipped} unchanged skipped.`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSyncAllBusy(false);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    try {
      await backend.deleteBackupProfile(deleteTarget.id);
      setDeleteTarget(null);
      await loadProfiles();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const dueCount = profiles.filter((p) => p.is_due).length;

  return (
    <div className="mx-auto max-w-4xl space-y-6 p-4 sm:space-y-7 sm:p-8">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-xl font-semibold tracking-tight sm:text-2xl">
              Automated Encrypted Backups
            </h1>
            {dueCount > 0 && <Badge variant="outline">{dueCount} due</Badge>}
          </div>
          <p className="mt-1 text-sm text-muted-foreground">
            1-Tap incremental folder encryption into your CVZ vaults or cloud-ready{" "}
            <code>.zip.cvxenc</code> snapshots. Zero plaintext ever leaves your device — drop the
            encrypted folder into iCloud Drive, Nextcloud, Google Drive, or USB.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            variant="secondary"
            size="sm"
            disabled={syncAllBusy || profiles.length === 0}
            onClick={() => void handleSyncAllUnlocked()}
          >
            <RefreshCw className={`h-4 w-4 ${syncAllBusy ? "animate-spin" : ""}`} />
            {syncAllBusy ? "Syncing…" : "1-Tap Sync All"}
          </Button>
          <Button type="button" size="sm" onClick={() => setShowForm((s) => !s)}>
            <Plus className="h-4 w-4" />
            New Profile
          </Button>
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-destructive/40 bg-destructive/10 px-4 py-3 text-sm text-destructive">
          {error}
        </div>
      )}
      {notice && (
        <div className="flex items-start gap-2 rounded-lg border border-primary/35 bg-primary/10 px-4 py-3 text-xs text-primary">
          <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
          <span className="break-all font-mono">{notice}</span>
        </div>
      )}

      {/* Create New Backup Profile Form */}
      {showForm && (
        <form
          onSubmit={(e) => void handleSaveProfile(e)}
          className="space-y-4 rounded-xl border border-border bg-card p-5 sm:p-6"
        >
          <div className="flex items-center gap-2">
            <FolderSync className="h-5 w-5 text-primary" />
            <h2 className="text-base font-medium">Create Automated Backup Profile</h2>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="bk-name">Profile Name</Label>
              <Input
                id="bk-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. iPhone Work Docs → Fortress"
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="bk-mode">Backup Mode</Label>
              <Select
                id="bk-mode"
                value={mode}
                onChange={(e) => setMode(e.target.value as BackupMode)}
              >
                <option value="vault_mirror">Incremental Mirror → Unlocked CVZ Vault</option>
                <option value="encrypted_snapshot">Cloud-Ready Encrypted .zip.cvxenc Snapshot</option>
              </Select>
            </div>
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="bk-src">Source Folder (iPhone / Android / Desktop)</Label>
            <div className="flex gap-2">
              <Input
                id="bk-src"
                value={sourceFolder}
                onChange={(e) => setSourceFolder(e.target.value)}
                placeholder="Select any local folder to encrypt"
              />
              <Button
                type="button"
                variant="outline"
                onClick={async () => {
                  const picked = await backend.pickFolder("Select source folder to back up");
                  if (picked) setSourceFolder(picked);
                }}
              >
                <FolderOpen className="h-4 w-4" />
                Browse
              </Button>
            </div>
          </div>

          {mode === "vault_mirror" ? (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label htmlFor="bk-vault">Target CipherVault</Label>
                <Select
                  id="bk-vault"
                  value={targetVaultId}
                  onChange={(e) => setTargetVaultId(e.target.value)}
                >
                  {vaults.length === 0 ? (
                    <option value="">No vaults created yet</option>
                  ) : (
                    vaults.map((v) => (
                      <option key={v.id} value={v.id}>
                        {v.name} {v.unlocked ? "(Unlocked)" : "(Locked)"}
                      </option>
                    ))
                  )}
                </Select>
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="bk-vdir">Target Folder Inside Vault</Label>
                <Input
                  id="bk-vdir"
                  value={targetVaultDir}
                  onChange={(e) => setTargetVaultDir(e.target.value)}
                  placeholder="/AutoBackups/Documents"
                />
              </div>
            </div>
          ) : (
            <div className="space-y-1.5">
              <Label htmlFor="bk-out">
                Destination Folder (e.g. iCloud Drive / Nextcloud / USB — optional)
              </Label>
              <div className="flex gap-2">
                <Input
                  id="bk-out"
                  value={snapshotOutputDir}
                  onChange={(e) => setSnapshotOutputDir(e.target.value)}
                  placeholder="Leave blank for CipherOne/CipherVault/archives"
                />
                <Button
                  type="button"
                  variant="outline"
                  onClick={async () => {
                    const picked = await backend.pickFolder(
                      "Select destination folder for encrypted snapshots"
                    );
                    if (picked) setSnapshotOutputDir(picked);
                  }}
                >
                  <FolderOpen className="h-4 w-4" />
                  Browse
                </Button>
              </div>
            </div>
          )}

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="bk-sched">Backup Reminder Cadence</Label>
              <Select
                id="bk-sched"
                value={String(scheduleHours)}
                onChange={(e) => setScheduleHours(Number(e.target.value))}
              >
                <option value="0">Manual (1-Tap only)</option>
                <option value="12">Every 12 hours</option>
                <option value="24">Daily (24 hours)</option>
                <option value="168">Weekly (7 days)</option>
              </Select>
            </div>

            {mode === "vault_mirror" && (
              <div className="flex items-end pb-2">
                <label className="flex cursor-pointer items-center gap-2 text-xs font-medium">
                  <input
                    type="checkbox"
                    checked={autoRunOnUnlock}
                    onChange={(e) => setAutoRunOnUnlock(e.target.checked)}
                    className="h-4 w-4 rounded border-border accent-primary"
                  />
                  <span>Auto-sync automatically whenever target vault is unlocked</span>
                </label>
              </div>
            )}
          </div>

          <div className="flex justify-end gap-2">
            <Button type="button" variant="outline" onClick={() => setShowForm(false)}>
              Cancel
            </Button>
            <Button type="submit" disabled={saving}>
              {saving ? "Saving…" : "Save Backup Profile"}
            </Button>
          </div>
        </form>
      )}

      {/* Existing Profiles List */}
      {loading ? (
        <p className="py-10 text-center text-sm text-muted-foreground">Loading backup profiles…</p>
      ) : profiles.length === 0 ? (
        <div className="rounded-xl border border-dashed border-border bg-card/40 p-10 text-center">
          <FolderSync className="mx-auto mb-3 h-8 w-8 text-primary" />
          <p className="text-sm font-semibold">No automated backup profiles yet</p>
          <p className="mx-auto mt-1 max-w-md text-xs text-muted-foreground">
            Create a profile to incrementally encrypt any iPhone, Android, Windows, or Linux folder
            into a CipherVault with 1 tap — or generate cloud-ready <code>.zip.cvxenc</code>{" "}
            snapshots ready for iCloud Drive / Nextcloud / USB.
          </p>
          <Button className="mt-4" size="sm" onClick={() => setShowForm(true)}>
            <Plus className="h-4 w-4" />
            Create First Backup Profile
          </Button>
        </div>
      ) : (
        <div className="space-y-3">
          {profiles.map((p) => {
            const targetVault = vaults.find((v) => v.id === p.target_vault_id);
            const busy = runningId === p.id;
            return (
              <div
                key={p.id}
                className="space-y-3 rounded-xl border border-border bg-card p-4 sm:p-5"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="text-sm font-semibold">{p.name}</h3>
                      <Badge variant="outline">
                        {p.mode === "vault_mirror" ? "Incremental Mirror" : ".zip.cvxenc Snapshot"}
                      </Badge>
                      {p.auto_run_on_unlock && (
                        <Badge variant="outline">Auto on Unlock</Badge>
                      )}
                      {p.is_due && (
                        <Badge variant="destructive">Backup Due</Badge>
                      )}
                    </div>
                    <p className="break-all font-mono text-[11px] text-muted-foreground">
                      From: {p.source_folder}
                    </p>
                    <p className="break-all font-mono text-[11px] text-muted-foreground">
                      {p.mode === "vault_mirror"
                        ? `To Vault: ${targetVault?.name ?? "Unknown"} → ${p.target_vault_dir}`
                        : `Output Dir: ${p.snapshot_output_dir ?? "CipherVault/archives"}`}
                    </p>
                  </div>

                  <div className="flex shrink-0 items-center gap-2">
                    <Button
                      size="sm"
                      disabled={busy || syncAllBusy}
                      onClick={() => void handleRunProfile(p)}
                    >
                      <Play className="h-3.5 w-3.5" />
                      {busy ? "Encrypting…" : "Run Now"}
                    </Button>
                    <Button
                      size="icon"
                      variant="ghost"
                      className="h-8 w-8"
                      aria-label={`Delete profile ${p.name}`}
                      onClick={() => setDeleteTarget(p)}
                    >
                      <Trash2 className="h-4 w-4 text-muted-foreground" />
                    </Button>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-border pt-2.5 text-[11px] text-muted-foreground">
                  <span className="inline-flex items-center gap-1">
                    <Clock className="h-3.5 w-3.5" />
                    Last run: {formatEpoch(p.last_run_epoch_secs)}
                  </span>
                  <span className="inline-flex items-center gap-1">
                    <ShieldCheck className="h-3.5 w-3.5 text-primary" />
                    {p.mode === "vault_mirror"
                      ? `${p.tracked_files} tracked (SHA-256 hashed manifest)`
                      : `Last size: ${formatBytes(p.last_bytes_synced)}`}
                  </span>
                  {p.last_run_epoch_secs && p.mode === "vault_mirror" && (
                    <span>
                      Last delta: {p.last_files_synced} encrypted · {p.last_files_skipped} skipped
                    </span>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Snapshot Encryption Password Dialog */}
      <Dialog
        open={Boolean(snapshotRunTarget)}
        onOpenChange={(o) => !o && !runningId && setSnapshotRunTarget(null)}
      >
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Lock className="h-4 w-4 text-primary" />
              Encrypt Snapshot: {snapshotRunTarget?.name}
            </DialogTitle>
            <DialogDescription>
              Snapshot passwords are never stored. Enter a passphrase to encrypt this folder into a
              cloud-ready <code>.zip.cvxenc</code> bundle.
            </DialogDescription>
          </DialogHeader>
          <form onSubmit={(e) => void handleConfirmSnapshotRun(e)} className="space-y-4">
            <div className="grid grid-cols-2 gap-2.5">
              <div className="space-y-1">
                <Label htmlFor="snap-suite" className="text-xs">
                  Cipher Suite
                </Label>
                <Select
                  id="snap-suite"
                  value={snapSuite}
                  onChange={(e) => setSnapSuite(e.target.value as CipherSuite)}
                >
                  <option value="xchacha20-poly1305">XChaCha20-Poly1305</option>
                  <option value="aes256-gcm">AES-256-GCM</option>
                </Select>
              </div>
              <div className="space-y-1">
                <Label htmlFor="snap-kdf" className="text-xs">
                  Argon2id KDF
                </Label>
                <Select
                  id="snap-kdf"
                  value={snapKdf}
                  onChange={(e) => setSnapKdf(e.target.value as KdfProfile)}
                >
                  <option value="mobile">Mobile (64 MiB)</option>
                  <option value="desktop">Desktop (256 MiB)</option>
                </Select>
              </div>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="snap-pw">Encryption Password (min {MIN_PASSWORD_CHARS} chars)</Label>
              <Input
                id="snap-pw"
                type="password"
                autoFocus
                value={snapPassword}
                onChange={(e) => setSnapPassword(e.target.value)}
              />
            </div>
            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                disabled={Boolean(runningId)}
                onClick={() => setSnapshotRunTarget(null)}
              >
                Cancel
              </Button>
              <Button type="submit" disabled={Boolean(runningId)}>
                {runningId ? "Encrypting Snapshot…" : "Create Encrypted Snapshot"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Delete Profile Confirmation Dialog */}
      <Dialog open={Boolean(deleteTarget)} onOpenChange={(o) => !o && setDeleteTarget(null)}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle>Remove Backup Profile?</DialogTitle>
            <DialogDescription>
              Remove <strong>{deleteTarget?.name}</strong> from automated backups. Existing
              encrypted files in your vault or snapshots on disk are untouched.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setDeleteTarget(null)}>
              Cancel
            </Button>
            <Button type="button" variant="destructive" onClick={() => void handleConfirmDelete()}>
              Remove Profile
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
};
