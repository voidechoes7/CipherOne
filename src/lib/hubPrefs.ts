import type { CipherOneModule } from "../components/MasterHub";

export type HubLogoId =
  | "n4-reactor"
  | "n1-c1"
  | "n2-lock"
  | "n3-blade"
  | "obsidian-shield";

export type HubThemeId =
  | "liquid-obsidian"
  | "cyber-neon"
  | "quantum-violet"
  | "matrix-emerald"
  | "liquid-porcelain"
  | "arctic-frost";

export type HubUiStyleId =
  | "liquid-glass"
  | "clean-vault"
  | "swiss-minimal"
  | "cyber-hud";

export interface HubLogoOption {
  id: HubLogoId;
  name: string;
  tag: string;
  src: string;
  iosIconName: string | null;
}

export interface HubUiStyleOption {
  id: HubUiStyleId;
  name: string;
  badge: string;
  subtitle: string;
}

export interface HubThemeOption {
  id: HubThemeId;
  name: string;
  mode: "dark" | "light";
  swatch: [string, string, string];
  subtitle: string;
}

export type BiometricGateMap = Record<CipherOneModule, boolean>;

export const HUB_UI_STYLES: HubUiStyleOption[] = [
  {
    id: "liquid-glass",
    name: "iOS Liquid Glass",
    badge: "FROSTED",
    subtitle: "Cristal translúcido, bordes especulares y controles pill suaves",
  },
  {
    id: "clean-vault",
    name: "Modern Vault",
    badge: "CLEAN",
    subtitle: "Estilo Bitwarden / 1Password: sobrio, limpio, profesional y sin neón",
  },
  {
    id: "swiss-minimal",
    name: "Swiss Minimal",
    badge: "EDITORIAL",
    subtitle: "Geometría nítida, líneas finas 1px, botones planos y cero ruido visual",
  },
  {
    id: "cyber-hud",
    name: "Cyber Neon HUD",
    badge: "TACTICAL",
    subtitle: "Estética cyberpunk de alto contraste con acentos luminosos HUD",
  },
];

export const HUB_LOGOS: HubLogoOption[] = [
  {
    id: "n4-reactor",
    name: "Trinity Reactor",
    tag: "N4 · Default",
    src: "/logos/n4-reactor.png",
    iosIconName: null,
  },
  {
    id: "n1-c1",
    name: "Cyber C1 Monolith",
    tag: "N1",
    src: "/logos/n1-c1.png",
    iosIconName: "AppIconN1",
  },
  {
    id: "n2-lock",
    name: "Neon Lock Core",
    tag: "N2",
    src: "/logos/n2-lock.png",
    iosIconName: "AppIconN2",
  },
  {
    id: "n3-blade",
    name: "Holo Katana",
    tag: "N3",
    src: "/logos/n3-blade.png",
    iosIconName: "AppIconN3",
  },
  {
    id: "obsidian-shield",
    name: "Obsidian Shield",
    tag: "Classic",
    src: "/logos/obsidian-shield.png",
    iosIconName: "AppIconObsidian",
  },
];

export const HUB_THEMES: HubThemeOption[] = [
  {
    id: "liquid-obsidian",
    name: "Liquid Obsidian",
    mode: "dark",
    swatch: ["#060913", "#00E5FF", "#6366F1"],
    subtitle: "iOS Dark Glass · Cyan Specular",
  },
  {
    id: "cyber-neon",
    name: "Cyber Neon",
    mode: "dark",
    swatch: ["#070514", "#00F5FF", "#EC4899"],
    subtitle: "Neon Cyberpunk · Magenta Pulse",
  },
  {
    id: "quantum-violet",
    name: "Quantum Violet",
    mode: "dark",
    swatch: ["#0B0718", "#A855F7", "#38BDF8"],
    subtitle: "Post-Quantum · Amethyst Glass",
  },
  {
    id: "matrix-emerald",
    name: "Matrix Emerald",
    mode: "dark",
    swatch: ["#04100D", "#10B981", "#22D3EE"],
    subtitle: "Bioluminescent · Stealth Green",
  },
  {
    id: "liquid-porcelain",
    name: "Liquid Porcelain",
    mode: "light",
    swatch: ["#EFF4FA", "#0284C7", "#6366F1"],
    subtitle: "iOS Light Glass · Frosted Pearl",
  },
  {
    id: "arctic-frost",
    name: "Arctic Frost",
    mode: "light",
    swatch: ["#E6F3F7", "#0D9488", "#2563EB"],
    subtitle: "Glacial Light · Crystal Silver",
  },
];

const KEY_LOGO = "cipherone_hub_logo_v1";
const KEY_THEME = "cipherone_hub_theme_v1";
const KEY_UI_STYLE = "cipherone_hub_ui_style_v1";
const KEY_GATES = "cipherone_hub_biometric_gates_v1";
const KEY_INTRO = "cipherone_hub_show_intro_v1";

export function loadHubUiStyle(): HubUiStyleId {
  try {
    const raw = localStorage.getItem(KEY_UI_STYLE);
    if (raw && HUB_UI_STYLES.some((s) => s.id === raw)) return raw as HubUiStyleId;
  } catch {
    // ignore
  }
  return "liquid-glass";
}

export function saveHubUiStyle(id: HubUiStyleId): void {
  try {
    localStorage.setItem(KEY_UI_STYLE, id);
  } catch {
    // ignore
  }
}

export function getHubUiStyleOption(id: HubUiStyleId): HubUiStyleOption {
  return HUB_UI_STYLES.find((s) => s.id === id) ?? HUB_UI_STYLES[0];
}

export function loadHubLogo(): HubLogoId {
  try {
    const raw = localStorage.getItem(KEY_LOGO);
    if (raw && HUB_LOGOS.some((l) => l.id === raw)) return raw as HubLogoId;
  } catch {
    // ignore storage errors
  }
  return "n4-reactor";
}

export function saveHubLogo(id: HubLogoId): void {
  try {
    localStorage.setItem(KEY_LOGO, id);
  } catch {
    // ignore
  }
}

export function getHubLogoOption(id: HubLogoId): HubLogoOption {
  return HUB_LOGOS.find((l) => l.id === id) ?? HUB_LOGOS[0];
}

export function loadHubTheme(): HubThemeId {
  try {
    const raw = localStorage.getItem(KEY_THEME);
    if (raw && HUB_THEMES.some((t) => t.id === raw)) return raw as HubThemeId;
  } catch {
    // ignore
  }
  return "liquid-obsidian";
}

export function saveHubTheme(id: HubThemeId): void {
  try {
    localStorage.setItem(KEY_THEME, id);
  } catch {
    // ignore
  }
}

export function getHubThemeOption(id: HubThemeId): HubThemeOption {
  return HUB_THEMES.find((t) => t.id === id) ?? HUB_THEMES[0];
}

export function loadBiometricGates(): BiometricGateMap {
  let genxNative = false;
  try {
    genxNative = localStorage.getItem("cipherone_genx_biometric_lock_v1") === "1";
  } catch {
    genxNative = false;
  }
  try {
    const raw = localStorage.getItem(KEY_GATES);
    if (raw) {
      const parsed = JSON.parse(raw) as Partial<BiometricGateMap>;
      return {
        vault: Boolean(parsed.vault),
        pass: Boolean(parsed.pass),
        genx: genxNative || Boolean(parsed.genx),
        sign: Boolean(parsed.sign),
        kit: Boolean(parsed.kit),
        keys: Boolean(parsed.keys),
      };
    }
  } catch {
    // ignore
  }
  return { vault: false, pass: false, genx: genxNative, sign: false, kit: false, keys: false };
}

export function saveBiometricGates(gates: BiometricGateMap): void {
  try {
    localStorage.setItem(KEY_GATES, JSON.stringify(gates));
  } catch {
    // ignore
  }
}

export function loadShowIntro(): boolean {
  try {
    const raw = localStorage.getItem(KEY_INTRO);
    if (raw === "false") return false;
  } catch {
    // ignore
  }
  return true;
}

export function saveShowIntro(show: boolean): void {
  try {
    localStorage.setItem(KEY_INTRO, show ? "true" : "false");
  } catch {
    // ignore
  }
}

export interface HubBiometricCapability {
  available: boolean;
  label: string;
}

export async function checkHubBiometrics(): Promise<HubBiometricCapability> {
  if (typeof window === "undefined" || !("__TAURI_INTERNALS__" in window)) {
    return { available: false, label: "Face ID / Biometría" };
  }
  try {
    const mod = await import("@tauri-apps/plugin-biometric");
    const status = await mod.checkStatus();
    if (!status.isAvailable) {
      return { available: false, label: "Face ID / Biometría" };
    }
    const isIOS = /iPhone|iPad|iPod/i.test(navigator.userAgent);
    const label =
      status.biometryType === mod.BiometryType.FaceID
        ? "Face ID"
        : status.biometryType === mod.BiometryType.TouchID
          ? "Touch ID"
          : isIOS
            ? "Face ID"
            : "Biometría";
    return { available: true, label };
  } catch {
    return { available: false, label: "Face ID / Biometría" };
  }
}

export async function authenticateHubBiometric(reason: string): Promise<boolean> {
  if (typeof window === "undefined" || !("__TAURI_INTERNALS__" in window)) {
    return true;
  }
  try {
    const mod = await import("@tauri-apps/plugin-biometric");
    const status = await mod.checkStatus();
    if (!status.isAvailable) {
      throw new Error(
        "La biometría nativa (Face ID / Touch ID) no está disponible en este dispositivo."
      );
    }
    await mod.authenticate(reason, {
      allowDeviceCredential: true,
      cancelTitle: "Cancelar",
      title: "CipherOne · Acceso Protegido",
      subtitle: reason,
    });
    return true;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (/cancel/i.test(msg)) {
      return false;
    }
    throw new Error(msg);
  }
}
