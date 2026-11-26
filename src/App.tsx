import React, { useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { MasterHub, type CipherOneModule } from "./components/MasterHub";
import { ModuleSplashGate } from "./components/ModuleSplashGate";
import { QuickSwitcherBar } from "./components/QuickSwitcherBar";
import {
  authenticateHubBiometric,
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

const MODULE_DISPLAY_NAME: Record<CipherOneModule, string> = {
  vault: "CipherVault",
  pass: "CipherPass",
  genx: "CipherGenX",
};

export const App: React.FC = () => {
  const [activeScreen, setActiveScreen] = useState<ActiveScreen>("hub");
  const [pendingModule, setPendingModule] = useState<CipherOneModule | null>(null);
  const [mountedModules, setMountedModules] = useState<Record<CipherOneModule, boolean>>({
    vault: false,
    pass: false,
    genx: false,
  });

  // Hub personalization & independent per-app biometric locks (managed securely inside each module's Settings)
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
          if (current !== "hub" && current !== "genx" && biometricGates[current]) {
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

  /**
   * Authenticated toggle for per-module Face ID / Biometric lock, invoked strictly
   * from inside each module's Settings (never from an unauthenticated Hub icon).
   */
  const handleAuthenticatedGateToggle = useCallback(
    async (mod: "vault" | "pass", nextEnabled: boolean): Promise<boolean> => {
      const actionLabel = nextEnabled ? "activar" : "desactivar";
      const ok = await authenticateHubBiometric(
        `Confirma tu identidad para ${actionLabel} el bloqueo biométrico de ${MODULE_DISPLAY_NAME[mod]}`
      );
      if (!ok) return false;

      setBiometricGates((prev) => {
        const next = { ...prev, [mod]: nextEnabled };
        saveBiometricGates(next);
        return next;
      });
      // Since the user just authenticated inside the module, keep current session unlocked
      // until backgrounded or locked via Lock All.
      setGateUnlocked((prev) => ({ ...prev, [mod]: true }));
      return true;
    },
    []
  );

  const handleGenxBiometricSync = useCallback((enabled: boolean) => {
    setBiometricGates((prev) => {
      const next = { ...prev, genx: enabled };
      saveBiometricGates(next);
      return next;
    });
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
      // CipherGenX owns its native Face ID splash lock screen; avoid duplicate double prompts.
      const needsHubBio = mod !== "genx" && biometricGates[mod] && !gateUnlocked[mod];
      const needsIntro = mod !== "genx" && showIntro && !introSeen[mod];
      if (needsHubBio || needsIntro) {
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
            biometricLocked={
              pendingModule !== "genx" &&
              biometricGates[pendingModule] &&
              !gateUnlocked[pendingModule]
            }
            biometricCap={biometricCap}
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
              biometricGateEnabled={biometricGates.vault}
              biometricLabel={biometricCap.label}
              onToggleBiometricGate={(next) => handleAuthenticatedGateToggle("vault", next)}
            />
          </div>
        )}

        {mountedModules.pass && (
          <div className={showingModule && activeScreen === "pass" ? "h-full w-full" : "hidden"}>
            <CipherPassApp
              isActive={showingModule && activeScreen === "pass"}
              lockSignal={lockSignal}
              onUnlockedChange={setPassUnlocked}
              biometricGateEnabled={biometricGates.pass}
              biometricLabel={biometricCap.label}
              onToggleBiometricGate={(next) => handleAuthenticatedGateToggle("pass", next)}
            />
          </div>
        )}

        {mountedModules.genx && (
          <div className={showingModule && activeScreen === "genx" ? "h-full w-full" : "hidden"}>
            <CipherGenApp
              isActive={showingModule && activeScreen === "genx"}
              lockSignal={lockSignal}
              onBiometricLockChange={handleGenxBiometricSync}
            />
          </div>
        )}
      </div>
    </div>
  );
};

export default App;
