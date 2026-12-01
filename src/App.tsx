import React, { useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { MasterHub, type CipherOneModule } from "./components/MasterHub";
import { ModuleSplashGate } from "./components/ModuleSplashGate";
import { QuickSwitcherBar } from "./components/QuickSwitcherBar";
import {
  authenticateHubBiometric,
  checkHubBiometrics,
  getHubLogoOption,
  loadBiometricGates,
  loadHubLogo,
  loadHubTheme,
  loadHubUiStyle,
  loadShowIntro,
  saveBiometricGates,
  saveHubLogo,
  saveHubTheme,
  saveHubUiStyle,
  saveShowIntro,
  type BiometricGateMap,
  type HubBiometricCapability,
  type HubLogoId,
  type HubThemeId,
  type HubUiStyleId,
} from "./lib/hubPrefs";
import {
  applyUiLayoutToAll,
  loadUiLayoutMap,
  resolveUiLayout,
  saveUiLayoutMap,
  setHubUiLayout,
  setModuleUiLayout,
  type ModuleUiLayoutChoice,
  type UiLayoutId,
  type UiLayoutMap,
} from "./lib/uiLayoutPrefs";
import { CipherVaultApp } from "./modules/vault/CipherVaultApp";
import { CipherPassApp } from "./modules/pass/CipherPassApp";
import { CipherGenApp } from "./modules/genx/CipherGenApp";
import { CipherSignApp } from "./modules/sign/CipherSignApp";
import { CipherKitApp } from "./modules/kit/CipherKitApp";
import { CipherKeysApp } from "./modules/keys/CipherKeysApp";

type ActiveScreen = "hub" | CipherOneModule;

interface CipherOneSecurityStatus {
  vault_unlocked_count: number;
  pass_unlocked: boolean;
  sign_unlocked_count: number;
  keys_unlocked: boolean;
}

function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

const MODULE_DISPLAY_NAME: Record<CipherOneModule, string> = {
  vault: "CipherVault",
  pass: "CipherPass",
  keys: "CipherKeys",
  genx: "CipherGenX",
  sign: "CipherSign",
  kit: "CipherKit",
};

const EMPTY_MODULE_MAP = (): Record<CipherOneModule, boolean> => ({
  vault: false,
  pass: false,
  keys: false,
  genx: false,
  sign: false,
  kit: false,
});

export const App: React.FC = () => {
  const [activeScreen, setActiveScreen] = useState<ActiveScreen>("hub");
  const [pendingModule, setPendingModule] = useState<CipherOneModule | null>(null);
  const [mountedModules, setMountedModules] =
    useState<Record<CipherOneModule, boolean>>(EMPTY_MODULE_MAP);

  // Hub personalization, per-app structural UI layouts & independent biometric locks
  const [hubLogo, setHubLogo] = useState<HubLogoId>(() => loadHubLogo());
  const [hubTheme, setHubTheme] = useState<HubThemeId>(() => loadHubTheme());
  const [hubUiStyle, setHubUiStyle] = useState<HubUiStyleId>(() => loadHubUiStyle());
  const [uiLayoutMap, setUiLayoutMap] = useState<UiLayoutMap>(() => loadUiLayoutMap());
  const [iconStatus, setIconStatus] = useState<string | null>(null);
  const [biometricGates, setBiometricGates] = useState<BiometricGateMap>(() =>
    loadBiometricGates()
  );
  const [showIntro, setShowIntro] = useState<boolean>(() => loadShowIntro());
  const [biometricCap, setBiometricCap] = useState<HubBiometricCapability>({
    available: false,
    label: "Face ID",
  });
  const [gateUnlocked, setGateUnlocked] =
    useState<Record<CipherOneModule, boolean>>(EMPTY_MODULE_MAP);
  const [introSeen, setIntroSeen] =
    useState<Record<CipherOneModule, boolean>>(EMPTY_MODULE_MAP);

  const [vaultUnlockedCount, setVaultUnlockedCount] = useState(0);
  const [passUnlocked, setPassUnlocked] = useState(false);
  const [signUnlockedCount, setSignUnlockedCount] = useState(0);
  const [keysUnlocked, setKeysUnlocked] = useState(false);
  const [lockSignal, setLockSignal] = useState(0);
  const [lockingAll, setLockingAll] = useState(false);

  useEffect(() => {
    void checkHubBiometrics().then(setBiometricCap);
  }, []);

  // Re-lock independent biometric gates (and zeroize CipherSign/CipherKeys RAM keys if gated) on background
  useEffect(() => {
    const onVisChange = () => {
      if (document.hidden) {
        setGateUnlocked(EMPTY_MODULE_MAP());
        if (biometricGates.sign && isTauriRuntime()) {
          void invoke("sign_lock_all").catch(() => undefined);
          setSignUnlockedCount(0);
        }
        if (biometricGates.keys && isTauriRuntime()) {
          void invoke("keys_lock_vault").catch(() => undefined);
          setKeysUnlocked(false);
        }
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

  const handleChangeLogo = useCallback(async (id: HubLogoId) => {
    setHubLogo(id);
    saveHubLogo(id);
    setIconStatus(null);
    const opt = getHubLogoOption(id);
    if (isTauriRuntime() && /iPhone|iPad|iPod/i.test(navigator.userAgent)) {
      try {
        const applied = await invoke<boolean>("cipherone_set_ios_app_icon", {
          iconName: opt.iosIconName,
        });
        if (applied) {
          setIconStatus(`Ícono de pantalla de inicio de iOS actualizado a ${opt.name}.`);
        }
      } catch (err) {
        setIconStatus(
          `Logo in-app actualizado (${opt.name}). iOS Home Screen: ${
            err instanceof Error ? err.message : String(err)
          }`
        );
      }
    }
  }, []);

  const handleChangeTheme = useCallback((id: HubThemeId) => {
    setHubTheme(id);
    saveHubTheme(id);
  }, []);

  const handleChangeUiStyle = useCallback((id: HubUiStyleId) => {
    setHubUiStyle(id);
    saveHubUiStyle(id);
  }, []);

  const handleChangeHubUiLayout = useCallback((layout: UiLayoutId) => {
    setUiLayoutMap((prev) => {
      const next = setHubUiLayout(prev, layout);
      saveUiLayoutMap(next);
      return next;
    });
  }, []);

  const handleChangeModuleUiLayout = useCallback(
    (mod: CipherOneModule, choice: ModuleUiLayoutChoice) => {
      setUiLayoutMap((prev) => {
        const next = setModuleUiLayout(prev, mod, choice);
        saveUiLayoutMap(next);
        return next;
      });
    },
    []
  );

  const handleApplyUiLayoutAll = useCallback((layout: UiLayoutId) => {
    const next = applyUiLayoutToAll(layout);
    setUiLayoutMap(next);
    saveUiLayoutMap(next);
  }, []);

  /**
   * Authenticated toggle for per-module Face ID / Biometric lock, invoked strictly
   * from inside each module's Settings (never from an unauthenticated Hub icon).
   */
  const handleAuthenticatedGateToggle = useCallback(
    async (
      mod: "vault" | "pass" | "keys" | "sign" | "kit",
      nextEnabled: boolean
    ): Promise<boolean> => {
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

  const handleLockSingleModule = useCallback(
    (mod: "vault" | "pass" | "keys" | "sign" | "kit") => {
      setGateUnlocked((prev) => ({ ...prev, [mod]: false }));
      setIntroSeen((prev) => ({ ...prev, [mod]: false }));
      setPendingModule(mod);
    },
    []
  );

  const enterModuleDirectly = useCallback((mod: CipherOneModule) => {
    setPendingModule(null);
    setGateUnlocked((prev) => ({ ...prev, [mod]: true }));
    setIntroSeen((prev) => ({ ...prev, [mod]: true }));
    setMountedModules((prev) => (prev[mod] ? prev : { ...prev, [mod]: true }));
    setActiveScreen(mod);
  }, []);

  const requestOpenModule = useCallback(
    (mod: CipherOneModule) => {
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
      setSignUnlockedCount(status.sign_unlocked_count);
      setKeysUnlocked(status.keys_unlocked);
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
      setSignUnlockedCount(0);
      setKeysUnlocked(false);
      setGateUnlocked(EMPTY_MODULE_MAP());
      setIntroSeen(EMPTY_MODULE_MAP());
      setPendingModule(null);
      setActiveScreen("hub");
      setLockSignal((n) => n + 1);
    } finally {
      setLockingAll(false);
    }
  }, []);

  useEffect(() => {
    if (activeScreen !== "pass" || pendingModule !== null) {
      document.documentElement.style.fontSize = "";
    }
  }, [activeScreen, pendingModule]);

  const showingModule = activeScreen !== "hub" && pendingModule === null;
  const activeUiLayout: UiLayoutId =
    showingModule
      ? resolveUiLayout(uiLayoutMap, activeScreen)
      : resolveUiLayout(uiLayoutMap, "hub");

  return (
    <div
      data-cipherone-style={activeUiLayout === "classic" ? hubUiStyle : "liquid-glass"}
      data-ui-layout={activeUiLayout}
      className="flex h-[100dvh] w-screen flex-col overflow-hidden bg-[#07090F]"
    >
      {showingModule && (
        <QuickSwitcherBar
          activeModule={activeScreen}
          vaultUnlockedCount={vaultUnlockedCount}
          passUnlocked={passUnlocked}
          signUnlockedCount={signUnlockedCount}
          keysUnlocked={keysUnlocked}
          hubLogo={hubLogo}
          hubTheme={hubTheme}
          uiLayout={activeUiLayout}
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
            signUnlockedCount={signUnlockedCount}
            keysUnlocked={keysUnlocked}
            lockingAll={lockingAll}
            hubLogo={hubLogo}
            hubTheme={hubTheme}
            hubUiStyle={hubUiStyle}
            uiLayoutMap={uiLayoutMap}
            iconStatus={iconStatus}
            biometricGates={biometricGates}
            biometricCap={biometricCap}
            showIntro={showIntro}
            onChangeLogo={(id) => void handleChangeLogo(id)}
            onChangeTheme={handleChangeTheme}
            onChangeUiStyle={handleChangeUiStyle}
            onChangeHubUiLayout={handleChangeHubUiLayout}
            onChangeModuleUiLayout={handleChangeModuleUiLayout}
            onApplyUiLayoutAll={handleApplyUiLayoutAll}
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
              uiLayout={resolveUiLayout(uiLayoutMap, "vault")}
              uiLayoutChoice={uiLayoutMap.vault}
              hubUiLayout={uiLayoutMap.hub}
              onChangeUiLayout={(choice) => handleChangeModuleUiLayout("vault", choice)}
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
              onLockModule={() => handleLockSingleModule("pass")}
              uiLayout={resolveUiLayout(uiLayoutMap, "pass")}
              uiLayoutChoice={uiLayoutMap.pass}
              hubUiLayout={uiLayoutMap.hub}
              onChangeUiLayout={(choice) => handleChangeModuleUiLayout("pass", choice)}
            />
          </div>
        )}

        {mountedModules.keys && (
          <div className={showingModule && activeScreen === "keys" ? "h-full w-full" : "hidden"}>
            <CipherKeysApp
              isActive={showingModule && activeScreen === "keys"}
              lockSignal={lockSignal}
              appVersion="1.7.1"
              onUnlockedChange={setKeysUnlocked}
              biometricGateEnabled={biometricGates.keys}
              biometricLabel={biometricCap.label}
              onToggleBiometricGate={(next) => handleAuthenticatedGateToggle("keys", next)}
              uiLayout={resolveUiLayout(uiLayoutMap, "keys")}
              uiLayoutChoice={uiLayoutMap.keys}
              hubUiLayout={uiLayoutMap.hub}
              onChangeUiLayout={(choice) => handleChangeModuleUiLayout("keys", choice)}
            />
          </div>
        )}

        {mountedModules.genx && (
          <div className={showingModule && activeScreen === "genx" ? "h-full w-full" : "hidden"}>
            <CipherGenApp
              isActive={showingModule && activeScreen === "genx"}
              lockSignal={lockSignal}
              onBiometricLockChange={handleGenxBiometricSync}
              uiLayout={resolveUiLayout(uiLayoutMap, "genx")}
              uiLayoutChoice={uiLayoutMap.genx}
              hubUiLayout={uiLayoutMap.hub}
              onChangeUiLayout={(choice) => handleChangeModuleUiLayout("genx", choice)}
            />
          </div>
        )}

        {mountedModules.sign && (
          <div className={showingModule && activeScreen === "sign" ? "h-full w-full" : "hidden"}>
            <CipherSignApp
              isActive={showingModule && activeScreen === "sign"}
              lockSignal={lockSignal}
              onUnlockedCountChange={setSignUnlockedCount}
              biometricGateEnabled={biometricGates.sign}
              biometricLabel={biometricCap.label}
              onToggleBiometricGate={(next) => handleAuthenticatedGateToggle("sign", next)}
              uiLayout={resolveUiLayout(uiLayoutMap, "sign")}
              uiLayoutChoice={uiLayoutMap.sign}
              hubUiLayout={uiLayoutMap.hub}
              onChangeUiLayout={(choice) => handleChangeModuleUiLayout("sign", choice)}
            />
          </div>
        )}

        {mountedModules.kit && (
          <div className={showingModule && activeScreen === "kit" ? "h-full w-full" : "hidden"}>
            <CipherKitApp
              isActive={showingModule && activeScreen === "kit"}
              lockSignal={lockSignal}
              biometricGateEnabled={biometricGates.kit}
              biometricLabel={biometricCap.label}
              onToggleBiometricGate={(next) => handleAuthenticatedGateToggle("kit", next)}
              uiLayout={resolveUiLayout(uiLayoutMap, "kit")}
              uiLayoutChoice={uiLayoutMap.kit}
              hubUiLayout={uiLayoutMap.hub}
              onChangeUiLayout={(choice) => handleChangeModuleUiLayout("kit", choice)}
            />
          </div>
        )}
      </div>
    </div>
  );
};

export default App;
