import React, { useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { MasterHub, type CipherOneModule } from "./components/MasterHub";
import { ModuleSplashGate } from "./components/ModuleSplashGate";
import { QuickSwitcherBar } from "./components/QuickSwitcherBar";
import {
  checkHubBiometrics,
  loadBiometricGates,
  loadHubLogo,
  loadHubTheme,
  loadShowIntro,
  saveBiometricGates,
  saveHubLogo,
  saveHubTheme,
  saveShowIntro,
  type BiometricGateMap,
  type HubBiometricCapability,
  type HubLogoId,
  type HubThemeId,
} from "./lib/hubPrefs";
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
  const [pendingModule, setPendingModule] = useState<CipherOneModule | null>(null);
  const [mountedModules, setMountedModules] = useState<Record<CipherOneModule, boolean>>({
    vault: false,
    pass: false,
    genx: false,
  });

  // Hub personalization & independent per-app biometric locks
  const [hubLogo, setHubLogo] = useState<HubLogoId>(() => loadHubLogo());
  const [hubTheme, setHubTheme] = useState<HubThemeId>(() => loadHubTheme());
  const [biometricGates, setBiometricGates] = useState<BiometricGateMap>(() =>
    loadBiometricGates()
  );
  const [showIntro, setShowIntro] = useState<boolean>(() => loadShowIntro());
  const [biometricCap, setBiometricCap] = useState<HubBiometricCapability>({
    available: false,
    label: "Face ID",
  });
  const [gateUnlocked, setGateUnlocked] = useState<Record<CipherOneModule, boolean>>({
    vault: false,
    pass: false,
    genx: false,
  });
  const [introSeen, setIntroSeen] = useState<Record<CipherOneModule, boolean>>({
    vault: false,
    pass: false,
    genx: false,
  });

  const [vaultUnlockedCount, setVaultUnlockedCount] = useState(0);
  const [passUnlocked, setPassUnlocked] = useState(false);
  const [lockSignal, setLockSignal] = useState(0);
  const [lockingAll, setLockingAll] = useState(false);

  useEffect(() => {
    void checkHubBiometrics().then(setBiometricCap);
  }, []);

  // Re-lock independent biometric gates whenever app goes to background
  useEffect(() => {
    const onVisChange = () => {
      if (document.hidden) {
        setGateUnlocked({ vault: false, pass: false, genx: false });
        setActiveScreen((current) => {
          if (current !== "hub" && biometricGates[current]) {
            setPendingModule(current);
            return "hub";
          }
          return current;
        });
      }
    };
    document.addEventListener("visibilitychange", onVisChange);
    return () => document.removeEventListener("visibilitychange", onVisChange);
  }, [biometricGates]);

  const handleChangeLogo = useCallback((id: HubLogoId) => {
    setHubLogo(id);
    saveHubLogo(id);
  }, []);

  const handleChangeTheme = useCallback((id: HubThemeId) => {
    setHubTheme(id);
    saveHubTheme(id);
  }, []);

  const handleToggleBiometricGate = useCallback((mod: CipherOneModule, enabled: boolean) => {
    setBiometricGates((prev) => {
      const next = { ...prev, [mod]: enabled };
      saveBiometricGates(next);
      return next;
    });
    if (enabled) {
      setGateUnlocked((prev) => ({ ...prev, [mod]: false }));
    }
  }, []);

  const handleToggleShowIntro = useCallback((show: boolean) => {
    setShowIntro(show);
    saveShowIntro(show);
  }, []);

  const enterModuleDirectly = useCallback((mod: CipherOneModule) => {
    setPendingModule(null);
    setGateUnlocked((prev) => ({ ...prev, [mod]: true }));
    setIntroSeen((prev) => ({ ...prev, [mod]: true }));
    setMountedModules((prev) => (prev[mod] ? prev : { ...prev, [mod]: true }));
    setActiveScreen(mod);
  }, []);

  const requestOpenModule = useCallback(
    (mod: CipherOneModule) => {
      const needsBio = biometricGates[mod] && !gateUnlocked[mod];
      const needsIntro = showIntro && !introSeen[mod];
      if (needsBio || needsIntro) {
        setPendingModule(mod);
        return;
      }
      enterModuleDirectly(mod);
    },
    [biometricGates, gateUnlocked, showIntro, introSeen, enterModuleDirectly]
  );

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
      setGateUnlocked({ vault: false, pass: false, genx: false });
      setIntroSeen({ vault: false, pass: false, genx: false });
      setPendingModule(null);
      setActiveScreen("hub");
      setLockSignal((n) => n + 1);
    } finally {
      setLockingAll(false);
    }
  }, []);

  // Ensure document root font-size returns to default whenever leaving CipherPass
  useEffect(() => {
    if (activeScreen !== "pass" || pendingModule !== null) {
      document.documentElement.style.fontSize = "";
    }
  }, [activeScreen, pendingModule]);

  const showingModule = activeScreen !== "hub" && pendingModule === null;

  return (
    <div className="flex h-[100dvh] w-screen flex-col overflow-hidden bg-[#07090F]">
      {showingModule && (
        <QuickSwitcherBar
          activeModule={activeScreen}
          vaultUnlockedCount={vaultUnlockedCount}
          passUnlocked={passUnlocked}
          hubLogo={hubLogo}
          hubTheme={hubTheme}
          biometricGates={biometricGates}
          gateUnlocked={gateUnlocked}
          onGoHub={() => {
            setPendingModule(null);
            setActiveScreen("hub");
          }}
          onSwitchModule={requestOpenModule}
          onLockAll={() => void handleLockAll()}
        />
      )}

      <div className="relative flex-1 min-h-0 overflow-hidden">
        {pendingModule !== null ? (
          <ModuleSplashGate
            moduleId={pendingModule}
            hubTheme={hubTheme}
            biometricLocked={biometricGates[pendingModule] && !gateUnlocked[pendingModule]}
            biometricGateEnabled={biometricGates[pendingModule]}
            biometricCap={biometricCap}
            onToggleBiometricGate={handleToggleBiometricGate}
            onEnter={enterModuleDirectly}
            onBackToHub={() => {
              setPendingModule(null);
              setActiveScreen("hub");
            }}
          />
        ) : activeScreen === "hub" ? (
          <MasterHub
            vaultUnlockedCount={vaultUnlockedCount}
            passUnlocked={passUnlocked}
            lockingAll={lockingAll}
            hubLogo={hubLogo}
            hubTheme={hubTheme}
            biometricGates={biometricGates}
            biometricCap={biometricCap}
            showIntro={showIntro}
            onChangeLogo={handleChangeLogo}
            onChangeTheme={handleChangeTheme}
            onToggleBiometricGate={handleToggleBiometricGate}
            onToggleShowIntro={handleToggleShowIntro}
            onSelectModule={requestOpenModule}
            onLockAll={() => void handleLockAll()}
          />
        ) : null}

        {mountedModules.vault && (
          <div className={showingModule && activeScreen === "vault" ? "h-full w-full" : "hidden"}>
            <CipherVaultApp
              isActive={showingModule && activeScreen === "vault"}
              lockSignal={lockSignal}
              onUnlockedCountChange={setVaultUnlockedCount}
            />
          </div>
        )}

        {mountedModules.pass && (
          <div className={showingModule && activeScreen === "pass" ? "h-full w-full" : "hidden"}>
            <CipherPassApp
              isActive={showingModule && activeScreen === "pass"}
              lockSignal={lockSignal}
              onUnlockedChange={setPassUnlocked}
            />
          </div>
        )}

        {mountedModules.genx && (
          <div className={showingModule && activeScreen === "genx" ? "h-full w-full" : "hidden"}>
            <CipherGenApp
              isActive={showingModule && activeScreen === "genx"}
              lockSignal={lockSignal}
            />
          </div>
        )}
      </div>
    </div>
  );
};

export default App;
