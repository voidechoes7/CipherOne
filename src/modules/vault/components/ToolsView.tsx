import * as React from "react";
import {
  ArrowUp,
  Download,
  FileArchive,
  FileText,
  Folder,
  FolderOpen,
  Lock,
  Unlock,
} from "lucide-react";
import {
  backend,
  type CipherSuite,
  type CryptomatorVaultInfo,
  type CustomArgon2Params,
  type KdfProfile,
  type VaultEntry,
} from "@/lib/api";
import { formatBytes, parentPath } from "@/lib/format";
import { MIN_PASSWORD_CHARS } from "@/lib/password";
import { Badge } from "./ui/badge";
import { Button } from "./ui/button";
import { Input } from "./ui/input";
import { Label } from "./ui/label";
import { Select } from "./ui/select";
import { Separator } from "./ui/separator";

type KdfMode = KdfProfile | "custom";

export const ToolsView: React.FC = () => {
  const isMobile =
    typeof navigator !== "undefined" && /Android|iPhone|iPad|iPod/i.test(navigator.userAgent);

  // Standalone file encryptor (.zip, .7z, etc. -> .cvxenc)
  const [standaloneMode, setStandaloneMode] = React.useState<"encrypt" | "decrypt">("encrypt");
  const [srcFile, setSrcFile] = React.useState("");
  const [dstFile, setDstFile] = React.useState("");
  const [suite, setSuite] = React.useState<CipherSuite>("xchacha20-poly1305");
  const [kdfMode, setKdfMode] = React.useState<KdfMode>(isMobile ? "mobile" : "desktop");
  const [customMemMiB, setCustomMemMiB] = React.useState(isMobile ? 64 : 256);
  const [customIter, setCustomIter] = React.useState(3);
  const [customParallel, setCustomParallel] = React.useState(isMobile ? 2 : 4);
  const [filePassword, setFilePassword] = React.useState("");
  const [fileBusy, setFileBusy] = React.useState(false);
  const [fileStatus, setFileStatus] = React.useState<string | null>(null);
  const [fileError, setFileError] = React.useState<string | null>(null);

  // Cross-platform ZIP / 7z archive & AES-256 encryption engine (with Split Volumes + RAR decrypt)
  const [archiveFormat, setArchiveFormat] = React.useState<"zip" | "7z">("7z");
  const [archivePassword, setArchivePassword] = React.useState("");
  const [volumePreset, setVolumePreset] = React.useState<string>("none");
  const [customVolumeMiB, setCustomVolumeMiB] = React.useState<number>(100);
  const [archiveBusy, setArchiveBusy] = React.useState(false);
  const [archiveStatus, setArchiveStatus] = React.useState<string | null>(null);
  const [archiveError, setArchiveError] = React.useState<string | null>(null);

  // Cryptomator Format 8 interop reader
  const [cmPath, setCmPath] = React.useState("");
  const [cmPassword, setCmPassword] = React.useState("");
  const [cmInfo, setCmInfo] = React.useState<CryptomatorVaultInfo | null>(null);
  const [cmCwd, setCmCwd] = React.useState("/");
  const [cmEntries, setCmEntries] = React.useState<VaultEntry[]>([]);
  const [cmBusy, setCmBusy] = React.useState(false);
  const [cmError, setCmError] = React.useState<string | null>(null);
  const [cmNotice, setCmNotice] = React.useState<string | null>(null);

  const resolveVolumeSizeBytes = (): number | undefined => {
    if (volumePreset === "none") return undefined;
    if (volumePreset === "custom") {
      const mib = Math.max(1, Math.min(16384, Math.round(customVolumeMiB || 100)));
      return mib * 1024 * 1024;
    }
    const parsed = Number(volumePreset);
    return Number.isFinite(parsed) && parsed > 0 ? parsed * 1024 * 1024 : undefined;
  };

  const handleCompressFiles = async () => {
    setArchiveError(null);
    setArchiveStatus(null);
    const picked = await backend.pickFilesToImport();
    if (picked.length === 0) return;
    const ext = archiveFormat;
    const dstPath = await backend.pickExportDestination(`cipherone-archive.${ext}`);
    if (!dstPath) return;
    setArchiveBusy(true);
    try {
      const pw = archivePassword.length > 0 ? archivePassword : undefined;
      const volBytes = resolveVolumeSizeBytes();
      const saved =
        ext === "7z"
          ? await backend.compressPathsTo7z(picked, dstPath, pw, volBytes)
          : await backend.compressPathsToZip(picked, dstPath, pw, volBytes);
      setArchiveStatus(
        `${pw ? "AES-256 encrypted " : ""}Created .${ext}${
          volBytes ? " split-volume" : ""
        } archive (${picked.length} file${picked.length > 1 ? "s" : ""}) → ${saved}`
      );
      if (pw) setArchivePassword("");
    } catch (err) {
      setArchiveError(err instanceof Error ? err.message : String(err));
    } finally {
      setArchiveBusy(false);
    }
  };

  const handleCompressFolder = async () => {
    setArchiveError(null);
    setArchiveStatus(null);
    const ext = archiveFormat;
    const folder = await backend.pickFolder(`Select folder to compress into .${ext}`);
    if (!folder) return;
    const folderName =
      folder
        .replace(/[\\/]+$/, "")
        .split(/[\\/]/)
        .filter(Boolean)
        .pop() || "folder";
    const dstPath = await backend.pickExportDestination(`${folderName}.${ext}`);
    if (!dstPath) return;
    setArchiveBusy(true);
    try {
      const pw = archivePassword.length > 0 ? archivePassword : undefined;
      const volBytes = resolveVolumeSizeBytes();
      const saved =
        ext === "7z"
          ? await backend.compressPathsTo7z([folder], dstPath, pw, volBytes)
          : await backend.compressPathsToZip([folder], dstPath, pw, volBytes);
      setArchiveStatus(
        `${pw ? "AES-256 encrypted " : ""}Compressed folder to .${ext}${
          volBytes ? " split volumes" : ""
        } → ${saved}`
      );
      if (pw) setArchivePassword("");
    } catch (err) {
      setArchiveError(err instanceof Error ? err.message : String(err));
    } finally {
      setArchiveBusy(false);
    }
  };

  const handleExtractArchive = async () => {
    setArchiveError(null);
    setArchiveStatus(null);
    const picked = await backend.pickArchiveFile();
    if (!picked) return;
    const dstDir = await backend.pickFolder("Select destination folder for extracted files");
    if (!dstDir) return;
    setArchiveBusy(true);
    try {
      const pw = archivePassword.length > 0 ? archivePassword : undefined;
      const outDir = await backend.extractArchive(picked, dstDir, pw);
      setArchiveStatus(
        `${pw ? "Decrypted & extracted" : "Extracted"} archive safely → ${outDir}`
      );
      if (pw) setArchivePassword("");
    } catch (err) {
      setArchiveError(err instanceof Error ? err.message : String(err));
    } finally {
      setArchiveBusy(false);
    }
  };

  const handleExtractArchiveParts = async () => {
    setArchiveError(null);
    setArchiveStatus(null);
    const parts = await backend.pickArchiveFiles();
    if (parts.length === 0) return;
    const dstDir = await backend.pickFolder("Select destination folder for extracted files");
    if (!dstDir) return;
    setArchiveBusy(true);
    try {
      const pw = archivePassword.length > 0 ? archivePassword : undefined;
      const outDir = await backend.extractArchiveParts(parts, dstDir, pw);
      setArchiveStatus(
        `${pw ? "Decrypted & extracted" : "Extracted"} ${parts.length} volume part${
          parts.length > 1 ? "s" : ""
        } safely → ${outDir}`
      );
      if (pw) setArchivePassword("");
    } catch (err) {
      setArchiveError(err instanceof Error ? err.message : String(err));
    } finally {
      setArchiveBusy(false);
    }
  };

  const inferOutputFileName = (sourcePath: string): string => {
    let decoded = sourcePath;
    try {
      decoded = decodeURIComponent(sourcePath);
    } catch {
      // keep raw
    }
    const baseName = decoded.split(/[\\/]/).filter(Boolean).pop() || "archive.zip";
    if (standaloneMode === "encrypt") {
      return baseName.endsWith(".cvxenc") ? baseName : `${baseName}.cvxenc`;
    }
    if (baseName.endsWith(".cvxenc")) {
      return baseName.slice(0, -".cvxenc".length) || "restored_file";
    }
    return `${baseName}.decrypted`;
  };

  const handlePickSrcFile = async () => {
    setFileError(null);
    const picked = await backend.pickFileToImport();
    if (!picked) return;
    setSrcFile(picked);
    const outName = inferOutputFileName(picked);
    if (isMobile) {
      try {
        const exportDir = await backend.defaultExportDir();
        setDstFile(`${exportDir}/${outName}`);
        return;
      } catch {
        // fallback below
      }
    }
    const parent = picked.replace(/[\\/][^\\/]+$/, "");
    const sep = picked.includes("\\") ? "\\" : "/";
    setDstFile(parent && parent !== picked ? `${parent}${sep}${outName}` : outName);
  };

  const handlePickDstFile = async () => {
    setFileError(null);
    const defaultName = srcFile.trim()
      ? inferOutputFileName(srcFile.trim())
      : standaloneMode === "encrypt"
      ? "archive.zip.cvxenc"
      : "restored_archive.zip";
    const picked = await backend.pickExportDestination(defaultName);
    if (picked) setDstFile(picked);
  };

  const handleRunStandalone = async (e: React.FormEvent) => {
    e.preventDefault();
    setFileError(null);
    setFileStatus(null);
    if (!srcFile.trim() || !dstFile.trim()) {
      setFileError("Select both source and destination file paths.");
      return;
    }
    if (standaloneMode === "encrypt" && [...filePassword].length < MIN_PASSWORD_CHARS) {
      setFileError(`Password must be at least ${MIN_PASSWORD_CHARS} characters.`);
      return;
    }
    setFileBusy(true);
    try {
      if (standaloneMode === "encrypt") {
        const customKdf: CustomArgon2Params | undefined =
          kdfMode === "custom"
            ? {
                m_cost: Math.max(64, Math.min(1024, Math.round(customMemMiB))) * 1024,
                t_cost: Math.max(2, Math.min(20, Math.round(customIter))),
                p_cost: Math.max(1, Math.min(16, Math.round(customParallel))),
              }
            : undefined;
        const bytes = await backend.encryptStandaloneFile({
          srcPath: srcFile.trim(),
          dstPath: dstFile.trim(),
          password: filePassword,
          suite,
          kdfProfile: kdfMode === "custom" ? "desktop" : kdfMode,
          customKdf,
        });
        setFileStatus(`Encrypted ${formatBytes(bytes)} successfully → ${dstFile.trim()}`);
      } else {
        const bytes = await backend.decryptStandaloneFile({
          srcPath: srcFile.trim(),
          dstPath: dstFile.trim(),
          password: filePassword,
        });
        setFileStatus(`Decrypted ${formatBytes(bytes)} successfully → ${dstFile.trim()}`);
      }
      setFilePassword("");
    } catch (err) {
      setFileError(err instanceof Error ? err.message : String(err));
    } finally {
      setFileBusy(false);
    }
  };

  const loadCmDir = React.useCallback(async (dir: string) => {
    setCmError(null);
    try {
      const list = await backend.listCryptomatorDir(dir);
      setCmEntries(list);
      setCmCwd(dir);
    } catch (err) {
      setCmError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  const handleOpenCryptomator = async (e: React.FormEvent) => {
    e.preventDefault();
    setCmError(null);
    setCmNotice(null);
    if (!cmPath.trim()) {
      setCmError("Select a Cryptomator vault folder (containing vault.cryptomator).");
      return;
    }
    setCmBusy(true);
    try {
      const info = await backend.openCryptomatorVault(cmPath.trim(), cmPassword);
      setCmPassword("");
      setCmInfo(info);
      await loadCmDir("/");
    } catch (err) {
      setCmError(err instanceof Error ? err.message : String(err));
    } finally {
      setCmBusy(false);
    }
  };

  const handleCloseCryptomator = async () => {
    await backend.closeCryptomatorVault();
    setCmInfo(null);
    setCmEntries([]);
    setCmCwd("/");
  };

  const handleExportCmFile = async (entry: VaultEntry) => {
    setCmError(null);
    setCmNotice(null);
    const dst = await backend.pickExportDestination(entry.name);
    if (!dst) return;
    try {
      const bytes = await backend.exportCryptomatorFile(entry.path, dst);
      setCmNotice(`Exported "${entry.name}" (${formatBytes(bytes)}) to ${dst}`);
    } catch (err) {
      setCmError(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <div className="mx-auto max-w-4xl space-y-6 p-4 sm:space-y-8 sm:p-8">
      <div>
        <h1 className="text-xl font-semibold tracking-tight sm:text-2xl">
          ZIP / 7z Split Volumes, RAR Decrypt, CVZ Locker &amp; Cryptomator
        </h1>
        <p className="mt-1 text-sm text-muted-foreground">
          Compress &amp; encrypt files or folders into standard <code>.7z</code> or{" "}
          <code>.zip</code> (single file or 7-Zip split volumes <code>.001/.002</code>), decrypt
          and extract <code>.7z</code>, <code>.zip</code>, and <code>.rar</code> (RAR4/RAR5/RAR7 +
          multi-volume), or use the post-quantum safe <code>.cvxenc</code> container.
        </p>
      </div>

      {/* Cross-Platform Standard ZIP / 7z / RAR Archive, Split Volumes & AES-256 Engine */}
      <section className="space-y-4 rounded-xl border border-border bg-card p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <FileArchive className="h-5 w-5 text-primary" />
            <div>
              <h2 className="text-base font-medium">
                ZIP / 7z Split Volumes &amp; RAR Decryption Engine
              </h2>
              <p className="text-xs text-muted-foreground">
                Create <code>.7z</code> (recommended: AES-256 + encrypted filenames + SHA-256×2¹⁹
                KDF) or <code>.zip</code> (WinZip AE-2 AES-256) with optional 7-Zip split volumes (
                <code>.001/.002</code>), and decrypt <code>.7z</code>, <code>.zip</code>, or{" "}
                <code>.rar</code> (including multi-volume).
              </p>
            </div>
          </div>
          <div className="flex items-center gap-1.5">
            <Button
              type="button"
              size="sm"
              variant={archiveFormat === "7z" ? "secondary" : "ghost"}
              onClick={() => setArchiveFormat("7z")}
            >
              .7z (Stronger)
            </Button>
            <Button
              type="button"
              size="sm"
              variant={archiveFormat === "zip" ? "secondary" : "ghost"}
              onClick={() => setArchiveFormat("zip")}
            >
              .zip
            </Button>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="space-y-1.5">
            <Label htmlFor="archive-pw">
              Archive Password (optional — AES-256 encryption / decryption)
            </Label>
            <Input
              id="archive-pw"
              type="password"
              value={archivePassword}
              onChange={(e) => setArchivePassword(e.target.value)}
              placeholder={
                archiveFormat === "7z"
                  ? "AES-256 password (encrypts data + filenames in .7z)"
                  : "AES-256 password (leave empty for unencrypted)"
              }
              autoComplete="off"
            />
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="archive-vol-size">Split into Volumes (like 7-Zip Windows)</Label>
            <div className="flex gap-2">
              <Select
                id="archive-vol-size"
                value={volumePreset}
                onChange={(e) => setVolumePreset(e.target.value)}
              >
                <option value="none">Single file (no split)</option>
                <option value="10">10 MiB (.001, .002…)</option>
                <option value="25">25 MiB (Email / Discord)</option>
                <option value="50">50 MiB</option>
                <option value="100">100 MiB (Cloud / GitHub)</option>
                <option value="250">250 MiB</option>
                <option value="500">500 MiB</option>
                <option value="700">700 MiB (CD)</option>
                <option value="1024">1024 MiB (1 GiB)</option>
                <option value="4096">4096 MiB (FAT32 USB)</option>
                <option value="custom">Custom size (MiB)…</option>
              </Select>
              {volumePreset === "custom" && (
                <Input
                  type="number"
                  min={1}
                  max={16384}
                  value={customVolumeMiB}
                  onChange={(e) => setCustomVolumeMiB(Number(e.target.value))}
                  className="w-28"
                  aria-label="Custom volume size in MiB"
                />
              )}
            </div>
          </div>
        </div>

        <p className="text-[11px] text-muted-foreground">
          {archivePassword.length > 0
            ? archiveFormat === "7z"
              ? "AES-256-CBC + SHA-256×2¹⁹ KDF + encrypted filenames active (post-quantum 256-bit key)."
              : "WinZip AE-2 AES-256 active (note: .zip leaves filenames visible; prefer .7z or .cvxenc for maximum privacy)."
            : `No password entered — creates standard unencrypted .${archiveFormat} (or extracts unencrypted .zip / .7z / .rar archives).`}
        </p>

        <div className="flex flex-wrap gap-2">
          <Button
            type="button"
            variant="secondary"
            disabled={archiveBusy}
            onClick={() => void handleCompressFiles()}
          >
            <FileArchive className="h-4 w-4" />
            {archiveBusy
              ? "Working…"
              : `${archivePassword ? "Encrypt" : "Compress"} Files → .${archiveFormat}${
                  volumePreset !== "none" ? ".001" : ""
                }`}
          </Button>
          <Button
            type="button"
            variant="secondary"
            disabled={archiveBusy}
            onClick={() => void handleCompressFolder()}
          >
            <FolderOpen className="h-4 w-4" />
            {archiveBusy
              ? "Working…"
              : `${archivePassword ? "Encrypt" : "Compress"} Folder → .${archiveFormat}${
                  volumePreset !== "none" ? ".001" : ""
                }`}
          </Button>
          <Button
            type="button"
            variant="outline"
            disabled={archiveBusy}
            onClick={() => void handleExtractArchive()}
          >
            <Download className="h-4 w-4" />
            {archiveBusy ? "Working…" : "Extract / Decrypt (.zip, .7z, .rar, .001)"}
          </Button>
          <Button
            type="button"
            variant="outline"
            disabled={archiveBusy}
            onClick={() => void handleExtractArchiveParts()}
          >
            <Download className="h-4 w-4" />
            {archiveBusy ? "Working…" : "Select Multi-Volume Parts"}
          </Button>
        </div>

        {archiveError && <p className="text-sm text-destructive">{archiveError}</p>}
        {archiveStatus && (
          <p className="break-all font-mono text-xs text-primary">{archiveStatus}</p>
        )}
      </section>

      {/* Standalone CVZ File Locker (.cvxenc) */}
      <section className="space-y-4 rounded-xl border border-border bg-card p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Lock className="h-5 w-5 text-primary" />
            <div>
              <h2 className="text-base font-medium">CVZ Standalone File Locker (.cvxenc)</h2>
              <p className="text-xs text-muted-foreground">
                Optional CipherVault Argon2id + XChaCha20-Poly1305 container for any single file.
              </p>
            </div>
          </div>
          <div className="flex gap-1.5">
            <Button
              size="sm"
              variant={standaloneMode === "encrypt" ? "secondary" : "ghost"}
              onClick={() => {
                setStandaloneMode("encrypt");
                setFileError(null);
                setFileStatus(null);
              }}
            >
              <Lock className="h-3.5 w-3.5" />
              Encrypt
            </Button>
            <Button
              size="sm"
              variant={standaloneMode === "decrypt" ? "secondary" : "ghost"}
              onClick={() => {
                setStandaloneMode("decrypt");
                setFileError(null);
                setFileStatus(null);
              }}
            >
              <Unlock className="h-3.5 w-3.5" />
              Decrypt (.cvxenc)
            </Button>
          </div>
        </div>

        <form onSubmit={(e) => void handleRunStandalone(e)} className="space-y-4">
          <div className="space-y-1.5">
            <Label htmlFor="st-src">
              {standaloneMode === "encrypt"
                ? "Source File (.zip, .7z, etc.)"
                : "Encrypted File (.cvxenc)"}
            </Label>
            <div className="flex gap-2">
              <Input
                id="st-src"
                value={srcFile}
                onChange={(e) => setSrcFile(e.target.value)}
                placeholder="/path/to/archive.zip"
              />
              <Button type="button" variant="outline" onClick={() => void handlePickSrcFile()}>
                <FolderOpen className="h-4 w-4" />
                Browse
              </Button>
            </div>
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="st-dst">Output File (tap Save As to choose any folder)</Label>
            <div className="flex gap-2">
              <Input
                id="st-dst"
                value={dstFile}
                onChange={(e) => setDstFile(e.target.value)}
                placeholder="/path/to/archive.zip.cvxenc"
              />
              <Button type="button" variant="outline" onClick={() => void handlePickDstFile()}>
                Save As…
              </Button>
            </div>
          </div>

          {standaloneMode === "encrypt" && (
            <div className="space-y-3">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <Label htmlFor="st-suite">Cipher Suite</Label>
                  <Select
                    id="st-suite"
                    value={suite}
                    onChange={(e) => setSuite(e.target.value as CipherSuite)}
                  >
                    <option value="xchacha20-poly1305">XChaCha20-Poly1305 (256-bit)</option>
                    <option value="aes256-gcm">AES-256-GCM (256-bit)</option>
                  </Select>
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="st-kdf">Argon2id KDF Profile</Label>
                  <Select
                    id="st-kdf"
                    value={kdfMode}
                    onChange={(e) => setKdfMode(e.target.value as KdfMode)}
                  >
                    <option value="desktop">Desktop (256 MiB · t=3 · p=4)</option>
                    <option value="mobile">Mobile (64 MiB · t=3 · p=2)</option>
                    <option value="custom">Custom (Memory / Rounds / Parallelism)</option>
                  </Select>
                </div>
              </div>

              {kdfMode === "custom" && (
                <div className="space-y-2 rounded-lg border border-border bg-background/60 p-3">
                  <div className="grid grid-cols-3 gap-2.5">
                    <div className="space-y-1">
                      <Label htmlFor="st-kdf-mem" className="text-xs">
                        Memory (MiB)
                      </Label>
                      <Input
                        id="st-kdf-mem"
                        type="number"
                        min={16}
                        max={1024}
                        step={16}
                        value={customMemMiB}
                        onChange={(e) => setCustomMemMiB(Number(e.target.value))}
                      />
                    </div>
                    <div className="space-y-1">
                      <Label htmlFor="st-kdf-iter" className="text-xs">
                        Rounds (t)
                      </Label>
                      <Input
                        id="st-kdf-iter"
                        type="number"
                        min={1}
                        max={20}
                        value={customIter}
                        onChange={(e) => setCustomIter(Number(e.target.value))}
                      />
                    </div>
                    <div className="space-y-1">
                      <Label htmlFor="st-kdf-par" className="text-xs">
                        Parallelism (p)
                      </Label>
                      <Input
                        id="st-kdf-par"
                        type="number"
                        min={1}
                        max={16}
                        value={customParallel}
                        onChange={(e) => setCustomParallel(Number(e.target.value))}
                      />
                    </div>
                  </div>
                  <p className="text-[11px] text-muted-foreground">
                    OWASP recommended minimum: 64 MiB, t=3, p=2. On iPhone/iPad keep Memory ≤ 256
                    MiB to stay within iOS Jetsam limits.
                  </p>
                </div>
              )}
            </div>
          )}

          <div className="space-y-1.5">
            <Label htmlFor="st-pw">
              Password {standaloneMode === "encrypt" ? `(min ${MIN_PASSWORD_CHARS} chars)` : ""}
            </Label>
            <Input
              id="st-pw"
              type="password"
              value={filePassword}
              onChange={(e) => setFilePassword(e.target.value)}
            />
          </div>

          {fileError && <p className="text-sm text-destructive">{fileError}</p>}
          {fileStatus && <p className="break-all font-mono text-xs text-primary">{fileStatus}</p>}

          <Button type="submit" disabled={fileBusy}>
            {fileBusy
              ? "Processing…"
              : standaloneMode === "encrypt"
              ? "Encrypt File"
              : "Decrypt File"}
          </Button>
        </form>
      </section>

      <Separator />

      {/* Cryptomator Vault Format 8 Reader */}
      <section className="space-y-4 rounded-xl border border-border bg-card p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-medium">
              Cryptomator Vault Reader (Format 8 · SIV_GCM)
            </h2>
            <p className="text-xs text-muted-foreground">
              Open existing Cryptomator vaults in read/export mode to inspect or migrate files.
            </p>
          </div>
          {cmInfo && (
            <div className="flex items-center gap-2">
              <Badge variant="outline">
                Format {cmInfo.format} · {cmInfo.cipher_combo}
              </Badge>
              <Button variant="secondary" size="sm" onClick={handleCloseCryptomator}>
                <Lock className="h-3.5 w-3.5" />
                Close Vault
              </Button>
            </div>
          )}
        </div>

        {!cmInfo ? (
          <form onSubmit={(e) => void handleOpenCryptomator(e)} className="space-y-4">
            <div className="space-y-1.5">
              <Label htmlFor="cm-folder">Cryptomator Vault Folder</Label>
              <div className="flex gap-2">
                <Input
                  id="cm-folder"
                  value={cmPath}
                  onChange={(e) => setCmPath(e.target.value)}
                  placeholder="/path/to/cryptomator-vault"
                />
                <Button
                  type="button"
                  variant="outline"
                  onClick={async () => {
                    const p = await backend.pickFolder("Select Cryptomator vault folder");
                    if (p) setCmPath(p);
                  }}
                >
                  <FolderOpen className="h-4 w-4" />
                  Browse
                </Button>
              </div>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="cm-pw">Cryptomator Password</Label>
              <Input
                id="cm-pw"
                type="password"
                value={cmPassword}
                onChange={(e) => setCmPassword(e.target.value)}
              />
            </div>
            {cmError && <p className="text-sm text-destructive">{cmError}</p>}
            <Button type="submit" disabled={cmBusy}>
              <Unlock className="h-4 w-4" />
              {cmBusy ? "Unlocking Cryptomator…" : "Open Cryptomator Vault"}
            </Button>
          </form>
        ) : (
          <div className="space-y-3">
            <div className="flex items-center justify-between text-xs text-muted-foreground">
              <span className="font-mono">{cmCwd}</span>
              {cmCwd !== "/" && (
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => void loadCmDir(parentPath(cmCwd))}
                >
                  <ArrowUp className="h-3.5 w-3.5" />
                  Up
                </Button>
              )}
            </div>
            {cmError && <p className="text-sm text-destructive">{cmError}</p>}
            {cmNotice && <p className="break-all font-mono text-xs text-primary">{cmNotice}</p>}
            {cmEntries.length === 0 ? (
              <p className="py-6 text-center text-sm text-muted-foreground">
                Empty directory.
              </p>
            ) : (
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-border text-xs uppercase tracking-wider text-muted-foreground">
                    <th className="py-2 font-medium">Name</th>
                    <th className="py-2 font-medium">Size</th>
                    <th className="py-2 text-right font-medium">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {cmEntries.map((entry) => (
                    <tr key={entry.path}>
                      <td className="py-2">
                        {entry.kind === "directory" ? (
                          <button
                            type="button"
                            className="flex items-center gap-2 font-medium hover:underline"
                            onClick={() => void loadCmDir(entry.path)}
                          >
                            <Folder className="h-4 w-4 text-primary" />
                            <span>{entry.name}</span>
                          </button>
                        ) : (
                          <div className="flex items-center gap-2">
                            <FileText className="h-4 w-4 text-muted-foreground" />
                            <span>{entry.name}</span>
                          </div>
                        )}
                      </td>
                      <td className="py-2 text-xs text-muted-foreground">
                        {entry.kind === "file" ? formatBytes(entry.size) : "—"}
                      </td>
                      <td className="py-2 text-right">
                        {entry.kind === "file" && (
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => void handleExportCmFile(entry)}
                          >
                            <Download className="h-3.5 w-3.5" />
                            Export
                          </Button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}
      </section>
    </div>
  );
};
