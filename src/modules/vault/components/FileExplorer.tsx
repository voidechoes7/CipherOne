import * as React from "react";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import {
  AlertTriangle,
  ArrowUp,
  ChevronDown,
  Download,
  ExternalLink,
  Eye,
  FileArchive,
  FileText,
  Folder,
  FolderInput,
  FolderPlus,
  FolderUp,
  HardDrive,
  Lock,
  Pencil,
  Search,
  Trash2,
  Upload,
} from "lucide-react";
import {
  backend,
  isTauriRuntime,
  type MountInfo,
  type PreviewPayload,
  type VaultEntry,
  type VaultInfo,
} from "@/lib/api";
import { formatBytes, formatDate, joinPath, parentPath } from "@/lib/format";
import { cn } from "@/lib/utils";
import type { UiLayoutId } from "../../../lib/uiLayoutPrefs";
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
import { Progress } from "./ui/progress";

type FilterKind = "all" | "images" | "documents";

interface TransferState {
  operation: string;
  done: number;
  total: number;
}

interface FileExplorerProps {
  vault: VaultInfo;
  uiLayout?: UiLayoutId;
  secureWipeOriginals?: boolean;
  confirmBeforeMove?: boolean;
  transfer: TransferState | null;
  onLock: (vaultId: string) => void;
}

const IMAGE_EXTS = [".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp"];
const DOC_EXTS = [".pdf", ".txt", ".md", ".doc", ".docx", ".csv", ".json"];

function matchesFilter(entry: VaultEntry, filter: FilterKind): boolean {
  if (filter === "all" || entry.kind !== "file") return true;
  const lower = entry.name.toLowerCase();
  if (filter === "images") return IMAGE_EXTS.some((e) => lower.endsWith(e));
  return DOC_EXTS.some((e) => lower.endsWith(e));
}

export const FileExplorer: React.FC<FileExplorerProps> = ({
  vault,
  uiLayout = "classic",
  secureWipeOriginals = true,
  confirmBeforeMove = true,
  transfer,
  onLock,
}) => {
  const [cwd, setCwd] = React.useState("/");
  const [entries, setEntries] = React.useState<VaultEntry[]>([]);
  const [searchQuery, setSearchQuery] = React.useState("");
  const [filter, setFilter] = React.useState<FilterKind>("all");
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [notice, setNotice] = React.useState<string | null>(null);
  const [archiveBusy, setArchiveBusy] = React.useState(false);
  const [moreMenuOpen, setMoreMenuOpen] = React.useState(false);
  const [pendingMove, setPendingMove] = React.useState<{
    paths: string[];
    label: string;
  } | null>(null);
  const [preview, setPreview] = React.useState<{
    name: string;
    payload: PreviewPayload;
  } | null>(null);
  const [mountInfo, setMountInfo] = React.useState<MountInfo | null>(null);
  const [mounting, setMounting] = React.useState(false);
  const [dragActive, setDragActive] = React.useState(false);

  // Native-modal replacements for window.prompt / window.confirm (required for iOS WKWebView)
  const [newFolderOpen, setNewFolderOpen] = React.useState(false);
  const [newFolderName, setNewFolderName] = React.useState("");
  const [renameTarget, setRenameTarget] = React.useState<VaultEntry | null>(null);
  const [renameValue, setRenameValue] = React.useState("");
  const [deleteTarget, setDeleteTarget] = React.useState<VaultEntry | null>(null);
  const [modalBusy, setModalBusy] = React.useState(false);

  const loadDirectory = React.useCallback(
    async (targetPath: string) => {
      setLoading(true);
      setError(null);
      try {
        const list = await backend.listDir(vault.id, targetPath);
        setEntries(list);
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      } finally {
        setLoading(false);
      }
    },
    [vault.id]
  );

  React.useEffect(() => {
    setCwd("/");
    setSearchQuery("");
    void backend.getMountInfo(vault.id).then(setMountInfo).catch(() => setMountInfo(null));
  }, [vault.id]);

  // Native Tauri 2 drag-and-drop for files and entire folders.
  React.useEffect(() => {
    if (!isTauriRuntime()) return;
    let unlisten: (() => void) | undefined;
    void getCurrentWebview()
      .onDragDropEvent(async (event) => {
        if (event.payload.type === "enter" || event.payload.type === "over") {
          setDragActive(true);
        } else if (event.payload.type === "leave") {
          setDragActive(false);
        } else if (event.payload.type === "drop") {
          setDragActive(false);
          const droppedPaths = event.payload.paths;
          if (!droppedPaths || droppedPaths.length === 0) return;
          setError(null);
          try {
            await backend.importPaths(vault.id, droppedPaths, cwd);
            await loadDirectory(cwd);
          } catch (err) {
            setError(err instanceof Error ? err.message : String(err));
          }
        }
      })
      .then((fn) => {
        unlisten = fn;
      });
    return () => {
      unlisten?.();
    };
  }, [vault.id, cwd, loadDirectory]);

  const handleMount = async () => {
    setMounting(true);
    setError(null);
    try {
      const info = await backend.mountVault(vault.id);
      setMountInfo(info);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setMounting(false);
    }
  };

  const handleUnmount = async () => {
    setError(null);
    try {
      await backend.unmountVault(vault.id);
      setMountInfo(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleRevealMount = async () => {
    setError(null);
    try {
      await backend.revealMount(vault.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  React.useEffect(() => {
    if (searchQuery.trim()) {
      let cancelled = false;
      setLoading(true);
      backend
        .searchVault(vault.id, searchQuery.trim())
        .then((res) => {
          if (!cancelled) setEntries(res);
        })
        .catch((err) => {
          if (!cancelled) setError(err instanceof Error ? err.message : String(err));
        })
        .finally(() => {
          if (!cancelled) setLoading(false);
        });
      return () => {
        cancelled = true;
      };
    }
    void loadDirectory(cwd);
    return undefined;
  }, [vault.id, cwd, searchQuery, loadDirectory]);

  const openNewFolderModal = () => {
    setError(null);
    setNewFolderName("");
    setNewFolderOpen(true);
  };

  const submitNewFolder = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = newFolderName.trim();
    if (!cleaned) return;
    if (cleaned.includes("/") || cleaned.includes("\\") || cleaned === "." || cleaned === "..") {
      setError("Folder name cannot contain slashes or relative path segments.");
      return;
    }
    setModalBusy(true);
    setError(null);
    try {
      await backend.createDir(vault.id, joinPath(cwd, cleaned));
      setNewFolderOpen(false);
      setNewFolderName("");
      await loadDirectory(cwd);
      setNotice(`Created encrypted folder "${cleaned}"`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setModalBusy(false);
    }
  };

  const handleImportFiles = async () => {
    setError(null);
    setNotice(null);
    const paths = await backend.pickFilesToImport();
    if (paths.length === 0) return;
    try {
      const bytes = await backend.importPaths(vault.id, paths, cwd);
      await loadDirectory(cwd);
      setNotice(`Encrypted ${paths.length} file${paths.length > 1 ? "s" : ""} (${formatBytes(bytes)}) into ${cwd}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleImportFolder = async () => {
    setError(null);
    setNotice(null);
    const folder = await backend.pickFolder("Select folder to encrypt into vault");
    if (!folder) return;
    try {
      const bytes = await backend.importPaths(vault.id, [folder], cwd);
      await loadDirectory(cwd);
      setNotice(`Encrypted entire folder (${formatBytes(bytes)}) into ${cwd}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const executeMovePaths = async (paths: string[]) => {
    setError(null);
    setNotice(null);
    setModalBusy(true);
    try {
      const res = await backend.movePathsIntoVault(vault.id, paths, cwd, secureWipeOriginals);
      setPendingMove(null);
      await loadDirectory(cwd);
      if (res.originals_deleted > 0 && res.staged_only_count === 0) {
        setNotice(
          `Moved ${res.files_moved} file${res.files_moved !== 1 ? "s" : ""} (${formatBytes(
            res.bytes_imported
          )}) into ${cwd} & ${
            secureWipeOriginals ? "zero-wiped" : "deleted"
          } ${res.originals_deleted} original${res.originals_deleted !== 1 ? "s" : ""}.`
        );
      } else if (res.staged_only_count > 0) {
        setNotice(
          `Encrypted & verified ${res.files_moved} file${res.files_moved !== 1 ? "s" : ""} (${formatBytes(
            res.bytes_imported
          )}) into ${cwd}. Note: iOS file picker provides read-only copies for single files — use "Move Folder" on folders to delete originals directly.`
        );
      } else {
        setNotice(
          `Moved ${res.files_moved} file${res.files_moved !== 1 ? "s" : ""} (${formatBytes(
            res.bytes_imported
          )}) into ${cwd}.`
        );
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setModalBusy(false);
    }
  };

  const handleMoveFiles = async () => {
    setError(null);
    setNotice(null);
    const paths = await backend.pickFilesToImport();
    if (paths.length === 0) return;
    if (confirmBeforeMove) {
      setPendingMove({
        paths,
        label: `${paths.length} selected file${paths.length > 1 ? "s" : ""}`,
      });
    } else {
      await executeMovePaths(paths);
    }
  };

  const handleMoveFolder = async () => {
    setError(null);
    setNotice(null);
    const folder = await backend.pickFolder("Select folder to MOVE (encrypt & delete original)");
    if (!folder) return;
    const name = folder.split(/[\\/]/).filter(Boolean).pop() || folder;
    if (confirmBeforeMove) {
      setPendingMove({
        paths: [folder],
        label: `folder "${name}"`,
      });
    } else {
      await executeMovePaths([folder]);
    }
  };

  const handleExport = async (entry: VaultEntry) => {
    setError(null);
    setNotice(null);
    const dst = await backend.pickExportDestination(entry.name);
    if (!dst) return;
    try {
      const bytes = await backend.exportFile(vault.id, entry.path, dst);
      setNotice(`Exported "${entry.name}" (${formatBytes(bytes)}) → ${dst}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleExportDir = async (entry: VaultEntry) => {
    setError(null);
    setNotice(null);
    const dstParent = await backend.pickFolder(`Select destination folder for "${entry.name}"`);
    if (!dstParent) return;
    try {
      const bytes = await backend.exportDir(vault.id, entry.path, dstParent);
      setNotice(`Exported folder "${entry.name}" (${formatBytes(bytes)}) → ${dstParent}/${entry.name}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleImportArchive = async () => {
    setError(null);
    setNotice(null);
    const picked = await backend.pickArchiveFile();
    if (!picked) return;
    setArchiveBusy(true);
    try {
      const bytes = await backend.importArchive(vault.id, picked, cwd);
      await loadDirectory(cwd);
      setNotice(`Extracted & encrypted archive (${formatBytes(bytes)}) into ${cwd}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setArchiveBusy(false);
    }
  };

  const handleExportZip = async () => {
    setError(null);
    setNotice(null);
    const baseName =
      cwd === "/"
        ? `${vault.name.replace(/[^a-zA-Z0-9._-]+/g, "_") || "vault"}.zip`
        : `${cwd.split("/").filter(Boolean).pop() || "folder"}.zip`;
    const dstZip = await backend.pickExportDestination(baseName);
    if (!dstZip) return;
    setArchiveBusy(true);
    try {
      const savedPath = await backend.exportAsZip(vault.id, cwd, dstZip);
      setNotice(`Exported ZIP archive → ${savedPath}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setArchiveBusy(false);
    }
  };

  const handlePreview = async (entry: VaultEntry) => {
    setError(null);
    try {
      const payload = await backend.previewFile(vault.id, entry.path);
      setPreview({ name: entry.name, payload });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const openRenameModal = (entry: VaultEntry) => {
    setError(null);
    setRenameTarget(entry);
    setRenameValue(entry.name);
  };

  const submitRename = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!renameTarget) return;
    const next = renameValue.trim();
    if (!next || next === renameTarget.name) {
      setRenameTarget(null);
      return;
    }
    setModalBusy(true);
    setError(null);
    try {
      await backend.renameEntry(vault.id, renameTarget.path, next);
      setRenameTarget(null);
      await loadDirectory(cwd);
      setNotice(`Renamed to "${next}"`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setModalBusy(false);
    }
  };

  const confirmDelete = async () => {
    if (!deleteTarget) return;
    setModalBusy(true);
    setError(null);
    try {
      await backend.deleteEntry(vault.id, deleteTarget.path);
      const removedName = deleteTarget.name;
      setDeleteTarget(null);
      await loadDirectory(cwd);
      setNotice(`Permanently deleted "${removedName}"`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setModalBusy(false);
    }
  };

  const crumbs = cwd.split("/").filter(Boolean);
  const visibleEntries = entries.filter((e) => matchesFilter(e, filter));
  const transferPct =
    transfer && transfer.total > 0
      ? Math.round((transfer.done / transfer.total) * 100)
      : 0;

  return (
    <div className="relative flex h-full flex-col">
      {dragActive && (
        <div className="pointer-events-none absolute inset-0 z-40 flex items-center justify-center bg-background/85 backdrop-blur-sm">
          <div className="rounded-xl border-2 border-dashed border-primary bg-card px-10 py-8 text-center shadow-lg">
            <Upload className="mx-auto mb-3 h-8 w-8 text-primary" />
            <p className="text-base font-semibold">Drop files or folders to encrypt</p>
            <p className="mt-1 font-mono text-xs text-muted-foreground">Destination: {cwd}</p>
          </div>
        </div>
      )}

      <header className="flex flex-col gap-3 border-b border-border px-4 py-3.5 sm:px-6 sm:py-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-0 space-y-0.5">
            <div className="flex flex-wrap items-center gap-2">
              <h1 className={cn("truncate font-semibold tracking-tight", uiLayout === "touch-bento" ? "text-xl font-extrabold" : "text-lg")}>
                {vault.name}
              </h1>
              {vault.summary && <Badge variant="outline">{vault.summary.suite}</Badge>}
            </div>
            <nav className="flex flex-wrap items-center gap-1 text-xs text-muted-foreground" aria-label="Breadcrumb">
              <button
                type="button"
                className="hover:text-foreground"
                onClick={() => {
                  setSearchQuery("");
                  setCwd("/");
                }}
              >
                Root
              </button>
              {crumbs.map((part, idx) => {
                const pathTo = `/${crumbs.slice(0, idx + 1).join("/")}`;
                return (
                  <React.Fragment key={pathTo}>
                    <span>/</span>
                    <button
                      type="button"
                      className="hover:text-foreground"
                      onClick={() => {
                        setSearchQuery("");
                        setCwd(pathTo);
                      }}
                    >
                      {part}
                    </button>
                  </React.Fragment>
                );
              })}
            </nav>
          </div>

          {uiLayout === "classic" ? (
            <div className="flex flex-wrap items-center gap-1.5 sm:gap-2">
              {cwd !== "/" && (
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => setCwd(parentPath(cwd))}
                  aria-label="Go to parent directory"
                >
                  <ArrowUp className="h-4 w-4" />
                  Up
                </Button>
              )}
              <Button variant="outline" size="sm" onClick={openNewFolderModal}>
                <FolderPlus className="h-4 w-4" />
                New Folder
              </Button>
              <Button variant="outline" size="sm" onClick={() => void handleImportFolder()}>
                <FolderUp className="h-4 w-4" />
                Copy Folder
              </Button>
              <Button variant="outline" size="sm" onClick={() => void handleMoveFolder()}>
                <FolderInput className="h-4 w-4 text-primary" />
                Move Folder
              </Button>
              <Button
                variant="outline"
                size="sm"
                disabled={archiveBusy}
                onClick={() => void handleImportArchive()}
              >
                <FileArchive className="h-4 w-4" />
                Import .zip/.7z
              </Button>
              <Button
                variant="outline"
                size="sm"
                disabled={archiveBusy}
                onClick={() => void handleExportZip()}
              >
                <Download className="h-4 w-4" />
                Export .zip
              </Button>
              <Button variant="outline" size="sm" onClick={() => void handleMoveFiles()}>
                <FolderInput className="h-4 w-4 text-primary" />
                Move Files
              </Button>
              <Button size="sm" onClick={() => void handleImportFiles()}>
                <Upload className="h-4 w-4" />
                Copy Files
              </Button>
              <Button variant="secondary" size="sm" onClick={() => onLock(vault.id)}>
                <Lock className="h-4 w-4" />
                Lock
              </Button>
            </div>
          ) : (
            <div className="flex items-center gap-2">
              {cwd !== "/" && (
                <button
                  type="button"
                  onClick={() => setCwd(parentPath(cwd))}
                  className={cn(
                    "inline-flex items-center gap-1.5 border border-border bg-card px-3.5 text-xs font-bold transition hover:bg-accent active:scale-95",
                    uiLayout === "touch-bento" ? "h-11 rounded-2xl" : uiLayout === "neo-studio" ? "h-10 rounded-full" : "h-10 rounded-xl"
                  )}
                >
                  <ArrowUp className="h-4 w-4" />
                  Back
                </button>
              )}
              <button
                type="button"
                onClick={() => onLock(vault.id)}
                className={cn(
                  "inline-flex items-center gap-1.5 border border-border bg-secondary px-4 text-xs font-bold text-secondary-foreground transition hover:brightness-110 active:scale-95",
                  uiLayout === "touch-bento" ? "h-11 rounded-2xl" : uiLayout === "neo-studio" ? "h-10 rounded-full" : "h-10 rounded-xl"
                )}
              >
                <Lock className="h-4 w-4 text-primary" />
                Lock Vault
              </button>
            </div>
          )}
        </div>

        {/* Bitwarden Pro & Neo Studio: Clean Primary Action Bar + Practical Expandable Menu */}
        {(uiLayout === "vault-pro" || uiLayout === "neo-studio") && (
          <div className="space-y-2.5">
            <div className="grid grid-cols-2 gap-2 sm:flex sm:flex-wrap sm:items-center">
              <button
                type="button"
                onClick={() => void handleImportFiles()}
                className={cn(
                  "inline-flex h-11 items-center justify-center gap-2 bg-primary px-4 text-xs font-bold text-primary-foreground shadow-sm transition hover:brightness-110 active:scale-95 sm:text-sm",
                  uiLayout === "neo-studio" ? "rounded-full" : "rounded-xl"
                )}
              >
                <Upload className="h-4.5 w-4.5" />
                <span>Copy Files</span>
              </button>
              <button
                type="button"
                onClick={() => void handleMoveFiles()}
                className={cn(
                  "inline-flex h-11 items-center justify-center gap-2 border border-primary/45 bg-primary/10 px-4 text-xs font-bold text-primary transition hover:bg-primary/20 active:scale-95 sm:text-sm",
                  uiLayout === "neo-studio" ? "rounded-full" : "rounded-xl"
                )}
              >
                <FolderInput className="h-4.5 w-4.5" />
                <span>Move Files</span>
              </button>
              <button
                type="button"
                onClick={openNewFolderModal}
                className={cn(
                  "inline-flex h-11 items-center justify-center gap-2 border border-border bg-card px-4 text-xs font-bold text-foreground transition hover:bg-accent active:scale-95 sm:text-sm",
                  uiLayout === "neo-studio" ? "rounded-full" : "rounded-xl"
                )}
              >
                <FolderPlus className="h-4.5 w-4.5 text-primary" />
                <span>New Folder</span>
              </button>
              <button
                type="button"
                onClick={() => setMoreMenuOpen((v) => !v)}
                aria-expanded={moreMenuOpen}
                className={cn(
                  "inline-flex h-11 items-center justify-center gap-1.5 border border-border bg-card px-4 text-xs font-bold text-foreground transition hover:bg-accent active:scale-95 sm:text-sm",
                  uiLayout === "neo-studio" ? "rounded-full" : "rounded-xl",
                  moreMenuOpen && "border-primary/60 bg-accent"
                )}
              >
                <span>Folders &amp; ZIP</span>
                <ChevronDown className={cn("h-4 w-4 transition-transform", moreMenuOpen && "rotate-180")} />
              </button>
            </div>

            {moreMenuOpen && (
              <div className="grid grid-cols-2 gap-2 rounded-2xl border border-border bg-card/90 p-2.5 shadow-sm sm:grid-cols-4">
                <button
                  type="button"
                  onClick={() => {
                    setMoreMenuOpen(false);
                    void handleImportFolder();
                  }}
                  className="inline-flex h-11 items-center justify-center gap-2 rounded-xl border border-border bg-background px-3 text-xs font-bold transition hover:border-primary/50"
                >
                  <FolderUp className="h-4 w-4 text-primary" />
                  <span>Copy Folder</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setMoreMenuOpen(false);
                    void handleMoveFolder();
                  }}
                  className="inline-flex h-11 items-center justify-center gap-2 rounded-xl border border-primary/40 bg-primary/10 px-3 text-xs font-bold text-primary transition hover:bg-primary/20"
                >
                  <FolderInput className="h-4 w-4" />
                  <span>Move Folder</span>
                </button>
                <button
                  type="button"
                  disabled={archiveBusy}
                  onClick={() => {
                    setMoreMenuOpen(false);
                    void handleImportArchive();
                  }}
                  className="inline-flex h-11 items-center justify-center gap-2 rounded-xl border border-border bg-background px-3 text-xs font-bold transition hover:border-primary/50 disabled:opacity-50"
                >
                  <FileArchive className="h-4 w-4 text-primary" />
                  <span>Import .zip/.7z</span>
                </button>
                <button
                  type="button"
                  disabled={archiveBusy}
                  onClick={() => {
                    setMoreMenuOpen(false);
                    void handleExportZip();
                  }}
                  className="inline-flex h-11 items-center justify-center gap-2 rounded-xl border border-border bg-background px-3 text-xs font-bold transition hover:border-primary/50 disabled:opacity-50"
                >
                  <Download className="h-4 w-4 text-primary" />
                  <span>Export .zip</span>
                </button>
              </div>
            )}
          </div>
        )}

        {/* Touch Pro (Bento XL): Big Ergonomic 1-Tap Action Tile Grid */}
        {uiLayout === "touch-bento" && (
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
            <button
              type="button"
              onClick={() => void handleImportFiles()}
              className="flex h-14 items-center justify-center gap-2 rounded-2xl bg-primary px-3 text-xs font-extrabold text-primary-foreground shadow-sm transition active:scale-95"
            >
              <Upload className="h-5 w-5 shrink-0" />
              <span>Copy Files</span>
            </button>
            <button
              type="button"
              onClick={() => void handleMoveFiles()}
              className="flex h-14 items-center justify-center gap-2 rounded-2xl border-2 border-primary/50 bg-primary/12 px-3 text-xs font-extrabold text-primary transition active:scale-95"
            >
              <FolderInput className="h-5 w-5 shrink-0" />
              <span>Move Files</span>
            </button>
            <button
              type="button"
              onClick={() => void handleImportFolder()}
              className="flex h-13 items-center justify-center gap-2 rounded-2xl border border-border bg-card px-3 text-xs font-bold transition active:scale-95"
            >
              <FolderUp className="h-4.5 w-4.5 shrink-0 text-primary" />
              <span>Copy Folder</span>
            </button>
            <button
              type="button"
              onClick={() => void handleMoveFolder()}
              className="flex h-13 items-center justify-center gap-2 rounded-2xl border border-border bg-card px-3 text-xs font-bold transition active:scale-95"
            >
              <FolderInput className="h-4.5 w-4.5 shrink-0 text-primary" />
              <span>Move Folder</span>
            </button>
            <button
              type="button"
              onClick={openNewFolderModal}
              className="flex h-12 items-center justify-center gap-2 rounded-2xl border border-border bg-card px-3 text-xs font-bold transition active:scale-95"
            >
              <FolderPlus className="h-4.5 w-4.5 shrink-0 text-primary" />
              <span>New Folder</span>
            </button>
            <button
              type="button"
              disabled={archiveBusy}
              onClick={() => void handleImportArchive()}
              className="flex h-12 items-center justify-center gap-2 rounded-2xl border border-border bg-card px-3 text-xs font-bold transition active:scale-95 disabled:opacity-50"
            >
              <FileArchive className="h-4.5 w-4.5 shrink-0 text-primary" />
              <span>Import ZIP/7z</span>
            </button>
            <button
              type="button"
              disabled={archiveBusy}
              onClick={() => void handleExportZip()}
              className="col-span-2 flex h-12 items-center justify-center gap-2 rounded-2xl border border-border bg-card px-3 text-xs font-bold transition active:scale-95 disabled:opacity-50 sm:col-span-2"
            >
              <Download className="h-4.5 w-4.5 shrink-0 text-primary" />
              <span>Export Current Folder (.zip)</span>
            </button>
          </div>
        )}
      </header>

      <div className="hidden flex-wrap items-center justify-between gap-3 border-b border-border bg-card/70 px-6 py-2.5 text-xs md:flex">
        <div className="flex min-w-0 items-center gap-2">
          <HardDrive className="h-4 w-4 shrink-0 text-primary" />
          {mountInfo ? (
            <div className="flex min-w-0 items-center gap-2">
              <span className="font-medium text-foreground">Virtual Drive:</span>
              <code className="truncate rounded bg-background px-2 py-0.5 font-mono text-foreground">
                {mountInfo.mount_point}
              </code>
              <span className="hidden text-muted-foreground sm:inline">
                (auto-unmounts on lock)
              </span>
            </div>
          ) : (
            <span className="text-muted-foreground">
              Drag &amp; drop files/folders anywhere below, or mount a Windows virtual drive letter.
            </span>
          )}
        </div>
        <div className="flex items-center gap-2">
          {mountInfo ? (
            <>
              <Button variant="outline" size="sm" onClick={handleRevealMount}>
                <ExternalLink className="h-3.5 w-3.5" />
                Open Drive
              </Button>
              <Button variant="ghost" size="sm" onClick={handleUnmount}>
                Unmount
              </Button>
            </>
          ) : (
            <Button variant="outline" size="sm" disabled={mounting} onClick={handleMount}>
              <HardDrive className="h-3.5 w-3.5" />
              {mounting ? "Mounting…" : "Mount Virtual Drive"}
            </Button>
          )}
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border bg-card/40 px-4 py-3 sm:px-6">
        <div className="relative w-full max-w-xs">
          <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
          <Input
            className={cn("pl-8", uiLayout !== "classic" && "h-11 rounded-xl")}
            placeholder="Search decrypted names…"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
        </div>
        <div className="flex items-center gap-1.5">
          {(["all", "images", "documents"] as const).map((f) => (
            <Button
              key={f}
              size="sm"
              variant={filter === f ? "secondary" : "ghost"}
              className={uiLayout !== "classic" ? "h-10 rounded-xl px-3.5 font-bold" : undefined}
              onClick={() => setFilter(f)}
            >
              {f === "all" ? "All" : f === "images" ? "Images" : "Documents"}
            </Button>
          ))}
        </div>
      </div>

      {transfer && (
        <div className="border-b border-border bg-card px-6 py-3">
          <div className="mb-1 flex items-center justify-between text-xs text-muted-foreground">
            <span className="capitalize">{transfer.operation} in progress…</span>
            <span>
              {formatBytes(transfer.done)} / {formatBytes(transfer.total)} ({transferPct}%)
            </span>
          </div>
          <Progress value={transferPct} />
        </div>
      )}

      {error && (
        <div className="border-b border-destructive/40 bg-destructive/10 px-4 py-3 text-xs text-destructive sm:px-6 sm:text-sm">
          {error}
        </div>
      )}

      {notice && (
        <div className="flex items-start justify-between gap-3 border-b border-primary/35 bg-primary/10 px-4 py-2.5 text-xs text-primary sm:px-6">
          <span className="break-all font-mono">{notice}</span>
          <button
            type="button"
            className="shrink-0 rounded px-2 py-0.5 text-[11px] font-semibold hover:bg-primary/15"
            onClick={() => setNotice(null)}
          >
            Dismiss
          </button>
        </div>
      )}

      <div className="flex-1 overflow-y-auto px-3 py-4 sm:px-6">
        {loading ? (
          <p className="py-12 text-center text-sm text-muted-foreground">Decrypting listing…</p>
        ) : visibleEntries.length === 0 ? (
          <div className="my-8 rounded-2xl border border-dashed border-border p-10 text-center">
            <Upload className="mx-auto mb-2 h-7 w-7 text-muted-foreground" />
            <p className="text-sm font-medium">
              {searchQuery ? "No matching entries." : "This folder is empty"}
            </p>
            {!searchQuery && (
              <p className="mt-1 text-xs text-muted-foreground">
                Use New Folder, Copy Files, or Move Files above to add encrypted items.
              </p>
            )}
          </div>
        ) : (
          <div
            className={cn(
              uiLayout === "touch-bento"
                ? "grid grid-cols-1 gap-2.5"
                : "divide-y divide-border rounded-xl border border-border bg-card/50"
            )}
          >
            {visibleEntries.map((entry) => (
              <div
                key={entry.path}
                className={cn(
                  "flex flex-wrap items-center justify-between gap-2 transition hover:bg-accent/30 sm:flex-nowrap",
                  uiLayout === "touch-bento"
                    ? "rounded-2xl border border-border bg-card p-3.5 shadow-sm"
                    : uiLayout !== "classic"
                      ? "px-4 py-3.5"
                      : "px-3 py-2.5 sm:px-4"
                )}
              >
                <div className="min-w-0 flex-1">
                  {entry.kind === "directory" ? (
                    <button
                      type="button"
                      className="flex max-w-full items-center gap-2.5 text-left font-medium hover:underline"
                      onClick={() => {
                        setSearchQuery("");
                        setCwd(entry.path);
                      }}
                    >
                      <Folder className={cn("shrink-0 text-primary", uiLayout === "classic" ? "h-4 w-4" : "h-5 w-5")} />
                      <span className={cn("truncate", uiLayout === "classic" ? "text-sm" : "text-sm font-bold")}>
                        {entry.name}
                      </span>
                    </button>
                  ) : entry.kind === "unreadable" ? (
                    <div className="flex items-center gap-2 text-destructive">
                      <AlertTriangle className="h-4 w-4 shrink-0" />
                      <span className="truncate font-mono text-xs">{entry.name}</span>
                      <Badge variant="destructive">Unreadable</Badge>
                    </div>
                  ) : (
                    <button
                      type="button"
                      className="flex max-w-full items-center gap-2.5 text-left hover:text-primary"
                      onClick={() => void handlePreview(entry)}
                    >
                      <FileText className={cn("shrink-0 text-muted-foreground", uiLayout === "classic" ? "h-4 w-4" : "h-5 w-5")} />
                      <div className="min-w-0">
                        <div className={cn("truncate", uiLayout === "classic" ? "text-sm font-medium" : "text-sm font-bold")}>
                          {entry.name}
                        </div>
                        <div className="text-[11px] text-muted-foreground">
                          {formatBytes(entry.size)} · {formatDate(entry.modified_ms)}
                        </div>
                      </div>
                    </button>
                  )}
                </div>

                {entry.kind !== "unreadable" && (
                  <div className="flex shrink-0 items-center gap-1.5">
                    {entry.kind === "directory" && (
                      <Button
                        variant={uiLayout === "classic" ? "ghost" : "outline"}
                        size="icon"
                        className={uiLayout === "classic" ? "h-8 w-8" : "h-10 w-10 rounded-xl"}
                        title={`Export folder "${entry.name}"`}
                        aria-label={`Export folder ${entry.name}`}
                        onClick={() => void handleExportDir(entry)}
                      >
                        <Download className="h-4 w-4" />
                      </Button>
                    )}
                    {entry.kind === "file" && (
                      <>
                        <Button
                          variant={uiLayout === "classic" ? "ghost" : "outline"}
                          size="icon"
                          className={uiLayout === "classic" ? "h-8 w-8" : "h-10 w-10 rounded-xl"}
                          title={`Preview "${entry.name}"`}
                          aria-label={`Preview ${entry.name}`}
                          onClick={() => void handlePreview(entry)}
                        >
                          <Eye className="h-4 w-4" />
                        </Button>
                        <Button
                          variant={uiLayout === "classic" ? "ghost" : "outline"}
                          size="icon"
                          className={uiLayout === "classic" ? "h-8 w-8" : "h-10 w-10 rounded-xl"}
                          title={`Export "${entry.name}" to any folder`}
                          aria-label={`Export ${entry.name}`}
                          onClick={() => void handleExport(entry)}
                        >
                          <Download className="h-4 w-4" />
                        </Button>
                      </>
                    )}
                    <Button
                      variant={uiLayout === "classic" ? "ghost" : "outline"}
                      size="icon"
                      className={uiLayout === "classic" ? "h-8 w-8" : "h-10 w-10 rounded-xl"}
                      title={`Rename "${entry.name}"`}
                      aria-label={`Rename ${entry.name}`}
                      onClick={() => openRenameModal(entry)}
                    >
                      <Pencil className="h-4 w-4" />
                    </Button>
                    <Button
                      variant={uiLayout === "classic" ? "ghost" : "outline"}
                      size="icon"
                      className={uiLayout === "classic" ? "h-8 w-8" : "h-10 w-10 rounded-xl"}
                      title={`Delete "${entry.name}"`}
                      aria-label={`Delete ${entry.name}`}
                      onClick={() => setDeleteTarget(entry)}
                    >
                      <Trash2 className="h-4 w-4 text-muted-foreground" />
                    </Button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* New Folder Dialog (iOS WKWebView safe — zero window.prompt) */}
      <Dialog open={newFolderOpen} onOpenChange={(o) => !modalBusy && setNewFolderOpen(o)}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle>New Encrypted Folder</DialogTitle>
            <DialogDescription>
              Create a new encrypted directory inside <code className="font-mono">{cwd}</code>.
            </DialogDescription>
          </DialogHeader>
          <form onSubmit={(e) => void submitNewFolder(e)} className="space-y-4">
            <div className="space-y-1.5">
              <Label htmlFor="new-folder-name">Folder Name</Label>
              <Input
                id="new-folder-name"
                autoFocus
                value={newFolderName}
                onChange={(e) => setNewFolderName(e.target.value)}
                placeholder="e.g. Passports, Tax_2026, Private"
              />
            </div>
            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                disabled={modalBusy}
                onClick={() => setNewFolderOpen(false)}
              >
                Cancel
              </Button>
              <Button type="submit" disabled={modalBusy || !newFolderName.trim()}>
                {modalBusy ? "Creating…" : "Create Folder"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Rename Dialog (iOS WKWebView safe) */}
      <Dialog open={Boolean(renameTarget)} onOpenChange={(o) => !o && !modalBusy && setRenameTarget(null)}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle>Rename Entry</DialogTitle>
            <DialogDescription>
              Re-encrypt the entry name inside the vault without writing plaintext to disk.
            </DialogDescription>
          </DialogHeader>
          <form onSubmit={(e) => void submitRename(e)} className="space-y-4">
            <div className="space-y-1.5">
              <Label htmlFor="rename-entry-input">New Name</Label>
              <Input
                id="rename-entry-input"
                autoFocus
                value={renameValue}
                onChange={(e) => setRenameValue(e.target.value)}
              />
            </div>
            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                disabled={modalBusy}
                onClick={() => setRenameTarget(null)}
              >
                Cancel
              </Button>
              <Button type="submit" disabled={modalBusy || !renameValue.trim()}>
                {modalBusy ? "Saving…" : "Rename"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Delete Confirmation Dialog (iOS WKWebView safe — zero window.confirm) */}
      <Dialog open={Boolean(deleteTarget)} onOpenChange={(o) => !o && !modalBusy && setDeleteTarget(null)}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle>Delete Permanently?</DialogTitle>
            <DialogDescription>
              Permanently remove <strong className="text-foreground">{deleteTarget?.name}</strong> from
              this encrypted vault. This action cannot be undone.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              disabled={modalBusy}
              onClick={() => setDeleteTarget(null)}
            >
              Cancel
            </Button>
            <Button
              type="button"
              variant="destructive"
              disabled={modalBusy}
              onClick={() => void confirmDelete()}
            >
              {modalBusy ? "Deleting…" : "Delete Permanently"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* In-Memory Preview Dialog */}
      <Dialog open={Boolean(preview)} onOpenChange={(o) => !o && setPreview(null)}>
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <DialogTitle>{preview?.name}</DialogTitle>
            <DialogDescription>
              Decrypted in memory only. No plaintext file was written to disk.
            </DialogDescription>
          </DialogHeader>
          {preview && (
            <div className="max-h-[60vh] overflow-auto rounded-md border border-border bg-background p-4">
              {preview.payload.mime.startsWith("image/") ? (
                <img
                  src={`data:${preview.payload.mime};base64,${preview.payload.base64}`}
                  alt={preview.name}
                  className="mx-auto max-h-[52vh] object-contain"
                />
              ) : preview.payload.mime === "text/plain" ? (
                <pre className="whitespace-pre-wrap font-mono text-xs">
                  {(() => {
                    try {
                      const raw = atob(preview.payload.base64);
                      const bytes = Uint8Array.from(raw, (c) => c.charCodeAt(0));
                      return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
                    } catch {
                      return "[Unable to decode text preview safely]";
                    }
                  })()}
                </pre>
              ) : (
                <p className="text-sm text-muted-foreground">
                  Binary preview unavailable ({preview.payload.mime},{" "}
                  {formatBytes(preview.payload.size)}). Use Export to write a decrypted copy outside
                  the vault.
                </p>
              )}
            </div>
          )}
          <DialogFooter>
            <Button variant="outline" onClick={() => setPreview(null)}>
              Close
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Move-to-Vault Confirmation Dialog */}
      <Dialog
        open={Boolean(pendingMove)}
        onOpenChange={(o) => !o && !modalBusy && setPendingMove(null)}
      >
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle>Move into Encrypted Vault?</DialogTitle>
            <DialogDescription>
              CipherVault will encrypt <strong className="text-foreground">{pendingMove?.label}</strong>{" "}
              into <code className="font-mono">{cwd}</code>, verify its exact size inside the vault,
              and then{" "}
              <strong className="text-foreground">
                {secureWipeOriginals ? "zero-wipe (0x00) and delete" : "delete"}
              </strong>{" "}
              the unencrypted originals from disk.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              disabled={modalBusy}
              onClick={() => setPendingMove(null)}
            >
              Cancel
            </Button>
            <Button
              type="button"
              disabled={modalBusy}
              onClick={() => pendingMove && void executeMovePaths(pendingMove.paths)}
            >
              {modalBusy ? "Moving & Verifying…" : "Move & Delete Original"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
};
