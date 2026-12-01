import type { CipherOneModule } from "../components/MasterHub";

/**
 * Structural UI Layout Modes for CipherOne (independent from color themes).
 * - "classic": Original CipherOne Liquid Glass UI — preserved 100% untouched.
 * - "vault-pro": Bitwarden / 1Password inspired — clean, super legible, practical menus & clear labels.
 * - "touch-bento": Oversized ergonomic buttons (52px+), Bento tiles & one-handed ease of use.
 * - "neo-studio": Modern stylish Apple/Linear-inspired studio aesthetic with floating capsule docks.
 */
export type UiLayoutId = "classic" | "vault-pro" | "touch-bento" | "neo-studio";

export type UiTargetId = "hub" | CipherOneModule;

export type ModuleUiLayoutChoice = "inherit" | UiLayoutId;

export interface UiLayoutMap {
  hub: UiLayoutId;
  vault: ModuleUiLayoutChoice;
  pass: ModuleUiLayoutChoice;
  genx: ModuleUiLayoutChoice;
  sign: ModuleUiLayoutChoice;
  kit: ModuleUiLayoutChoice;
  keys: ModuleUiLayoutChoice;
}

export interface UiLayoutOption {
  id: UiLayoutId;
  name: string;
  shortName: string;
  badge: string;
  tagline: string;
  description: string;
  highlights: string[];
}

export const UI_LAYOUT_OPTIONS: UiLayoutOption[] = [
  {
    id: "classic",
    name: "Base Original (Liquid Glass)",
    shortName: "Base",
    badge: "BASE UI",
    tagline: "La interfaz original de CipherOne intacta",
    description:
      "Conserva exactamente el diseño original con paneles Liquid Glass, menús clásicos y todos tus temas.",
    highlights: ["Diseño original", "Cristal translúcido", "Sin cambios"],
  },
  {
    id: "vault-pro",
    name: "Bitwarden Pro",
    shortName: "Bitwarden Pro",
    badge: "CLARO & PRÁCTICO",
    tagline: "Estilo Bitwarden / 1Password: nítido, limpio y ultra distinguible",
    description:
      "Jerarquía clara sin neón invasivo, menús desplegables prácticos, filas amplias y botones grandes con texto claro.",
    highlights: ["Estilo Bitwarden", "Menús prácticos", "Alta legibilidad"],
  },
  {
    id: "touch-bento",
    name: "Touch Pro (Bento XL)",
    shortName: "Touch XL",
    badge: "BOTONES GRANDES",
    tagline: "Botones XL táctiles y bloques Bento para uso rápido con una mano",
    description:
      "Controles ergonómicos de gran tamaño (52px+), grillas Bento de acceso directo y cero botones diminutos.",
    highlights: ["Botones XL 52px+", "Grilla Bento", "1 mano en móvil"],
  },
  {
    id: "neo-studio",
    name: "Neo Studio",
    shortName: "Neo Studio",
    badge: "MODERNO & STYLISH",
    tagline: "Estética contemporánea tipo Apple / Linear con dock flotante",
    description:
      "Superficies elevadas limpias, dock flotante tipo cápsula, tipografía audaz y controles estilizados.",
    highlights: ["Dock flotante", "Superficies clean", "Look premium"],
  },
];

export const UI_MODULE_LABELS: Record<CipherOneModule, string> = {
  vault: "CipherVault",
  pass: "CipherPass",
  genx: "CipherGenX",
  sign: "CipherSign",
  kit: "CipherKit",
  keys: "CipherKeys",
};

const STORAGE_KEY = "cipherone_ui_layout_map_v1";

export const DEFAULT_UI_LAYOUT_MAP: UiLayoutMap = {
  hub: "classic",
  vault: "inherit",
  pass: "inherit",
  genx: "inherit",
  sign: "inherit",
  kit: "inherit",
  keys: "inherit",
};

export function isValidUiLayout(value: unknown): value is UiLayoutId {
  return (
    value === "classic" ||
    value === "vault-pro" ||
    value === "touch-bento" ||
    value === "neo-studio"
  );
}

export function isValidModuleUiChoice(value: unknown): value is ModuleUiLayoutChoice {
  return value === "inherit" || isValidUiLayout(value);
}

export function getUiLayoutOption(id: UiLayoutId): UiLayoutOption {
  return UI_LAYOUT_OPTIONS.find((o) => o.id === id) ?? UI_LAYOUT_OPTIONS[0];
}

export function loadUiLayoutMap(): UiLayoutMap {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as Partial<UiLayoutMap>;
      return {
        hub: isValidUiLayout(parsed.hub) ? parsed.hub : "classic",
        vault: isValidModuleUiChoice(parsed.vault) ? parsed.vault : "inherit",
        pass: isValidModuleUiChoice(parsed.pass) ? parsed.pass : "inherit",
        genx: isValidModuleUiChoice(parsed.genx) ? parsed.genx : "inherit",
        sign: isValidModuleUiChoice(parsed.sign) ? parsed.sign : "inherit",
        kit: isValidModuleUiChoice(parsed.kit) ? parsed.kit : "inherit",
        keys: isValidModuleUiChoice(parsed.keys) ? parsed.keys : "inherit",
      };
    }
  } catch {
    // ignore storage restrictions
  }
  return { ...DEFAULT_UI_LAYOUT_MAP };
}

export function saveUiLayoutMap(map: UiLayoutMap): void {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(map));
  } catch {
    // ignore storage errors
  }
}

export function resolveUiLayout(map: UiLayoutMap, target: UiTargetId): UiLayoutId {
  if (target === "hub") return map.hub;
  const choice = map[target];
  return choice === "inherit" ? map.hub : choice;
}

export function setHubUiLayout(map: UiLayoutMap, layout: UiLayoutId): UiLayoutMap {
  return { ...map, hub: layout };
}

export function setModuleUiLayout(
  map: UiLayoutMap,
  mod: CipherOneModule,
  choice: ModuleUiLayoutChoice
): UiLayoutMap {
  return { ...map, [mod]: choice };
}

export function applyUiLayoutToAll(layout: UiLayoutId): UiLayoutMap {
  return {
    hub: layout,
    vault: "inherit",
    pass: "inherit",
    genx: "inherit",
    sign: "inherit",
    kit: "inherit",
    keys: "inherit",
  };
}
