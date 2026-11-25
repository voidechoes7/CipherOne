import React, { useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { MasterHub, type CipherOneModule } from "./components/MasterHub";
import { QuickSwitcherBar } from "./components/QuickSwitcherBar";
import { CipherVaultApp } from "./modules/vault/CipherVaultApp";
import { CipherPassApp } from "./modules/pass/CipherPassApp";
import { CipherGenApp } from "./modules/genx/CipherGenApp";

type ActiveScreen = "hub" | CipherOneModule;

interface CipherOneSecurityStatus {
  vault_unlocked_count: number;
  pass_unlocked: boolean;
}

function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export const App: React.FC = () => {
  const [activeScreen, setActiveScreen] = useState<ActiveScreen>("hub");
  const [mountedModules, setMountedModules] = useState<Record<CipherOneModule, boolean>>({
    vault: false,
    pass: false,
    genx: false,
  });
  const [vaultUnlockedCount, setVaultUnlockedCount] = useState(0);
  const [passUnlocked, setPassUnlocked] = useState(false);
  const [lockSignal, setLockSignal] = useState(0);
  const [lockingAll, setLockingAll] = useState(false);

  const openModule = useCallback((mod: CipherOneModule) => {
    setMountedModules((prev) => (prev[mod] ? prev : { ...prev, [mod]: true }));
    setActiveScreen(mod);
  }, []);

  const refreshGlobalStatus = useCallback(async () => {
    if (!isTauriRuntime()) return;
    try {
      const status = await invoke<CipherOneSecurityStatus>("cipherone_security_status");
      setVaultUnlockedCount(status.vault_unlocked_count);
      setPassUnlocked(status.pass_unlocked);
    } catch {
      // Ignore outside Tauri runtime
    }
  }, []);

  useEffect(() => {
    void refreshGlobalStatus();
  }, [refreshGlobalStatus, activeScreen]);

  const handleLockAll = useCallback(async () => {
    setLockingAll(true);
    try {
      if (isTauriRuntime()) {
        await invoke<CipherOneSecurityStatus>("cipherone_lock_all");
      }
      setVaultUnlockedCount(0);
      setPassUnlocked(false);
      setLockSignal((n) => n + 1);
    } finally {
      setLockingAll(false);
    }
  }, []);

  // Ensure document root font-size returns to default whenever leaving CipherPass
  useEffect(() => {
    if (activeScreen !== "pass") {
      document.documentElement.style.fontSize = "";
    }
  }, [activeScreen]);

  return (
    <div className="flex h-[100dvh] w-screen flex-col overflow-hidden bg-[#07090F]">
      {activeScreen !== "hub" && (
        <QuickSwitcherBar
          activeModule={activeScreen}
          vaultUnlockedCount={vaultUnlockedCount}
          passUnlocked={passUnlocked}
          onGoHub={() => setActiveScreen("hub")}
          onSwitchModule={openModule}
          onLockAll={() => void handleLockAll()}
        />
      )}

      <div className="relative flex-1 min-h-0 overflow-hidden">
        {activeScreen === "hub" && (
          <MasterHub
            vaultUnlockedCount={vaultUnlockedCount}
            passUnlocked={passUnlocked}
            lockingAll={lockingAll}
            onSelectModule={openModule}
            onLockAll={() => void handleLockAll()}
          />
        )}

        {mountedModules.vault && (
          <div className={activeScreen === "vault" ? "h-full w-full" : "hidden"}>
            <CipherVaultApp
              isActive={activeScreen === "vault"}
              lockSignal={lockSignal}
              onUnlockedCountChange={setVaultUnlockedCount}
            />
          </div>
        )}

        {mountedModules.pass && (
          <div className={activeScreen === "pass" ? "h-full w-full" : "hidden"}>
            <CipherPassApp
              isActive={activeScreen === "pass"}
              lockSignal={lockSignal}
              onUnlockedChange={setPassUnlocked}
            />
          </div>
        )}

        {mountedModules.genx && (
          <div className={activeScreen === "genx" ? "h-full w-full" : "hidden"}>
            <CipherGenApp
              isActive={activeScreen === "genx"}
              lockSignal={lockSignal}
            />
          </div>
        )}
      </div>
    </div>
  );
};

export default App;
