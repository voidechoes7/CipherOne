import { describe, expect, it, beforeEach } from "vitest";
import {
  applyUiLayoutToAll,
  DEFAULT_UI_LAYOUT_MAP,
  loadUiLayoutMap,
  resolveUiLayout,
  saveUiLayoutMap,
  setHubUiLayout,
  setModuleUiLayout,
  UI_LAYOUT_OPTIONS,
} from "../uiLayoutPrefs";

describe("uiLayoutPrefs", () => {
  beforeEach(() => {
    try {
      localStorage.clear();
    } catch {
      // ignore in non-DOM test env
    }
  });

  it("defaults to Base Original (classic) without altering the base UI", () => {
    const loaded = loadUiLayoutMap();
    expect(loaded).toEqual(DEFAULT_UI_LAYOUT_MAP);
    expect(resolveUiLayout(loaded, "hub")).toBe("classic");
    expect(resolveUiLayout(loaded, "vault")).toBe("classic");
    expect(resolveUiLayout(loaded, "pass")).toBe("classic");
    expect(resolveUiLayout(loaded, "genx")).toBe("classic");
    expect(resolveUiLayout(loaded, "sign")).toBe("classic");
    expect(resolveUiLayout(loaded, "kit")).toBe("classic");
    expect(resolveUiLayout(loaded, "keys")).toBe("classic");
  });

  it("supports independent UI layouts for Hub and each of the 6 apps", () => {
    let map = setHubUiLayout(DEFAULT_UI_LAYOUT_MAP, "neo-studio");
    map = setModuleUiLayout(map, "vault", "vault-pro");
    map = setModuleUiLayout(map, "pass", "vault-pro");
    map = setModuleUiLayout(map, "keys", "touch-bento");
    map = setModuleUiLayout(map, "genx", "touch-bento");
    map = setModuleUiLayout(map, "sign", "classic");
    // kit remains "inherit"

    expect(resolveUiLayout(map, "hub")).toBe("neo-studio");
    expect(resolveUiLayout(map, "vault")).toBe("vault-pro");
    expect(resolveUiLayout(map, "pass")).toBe("vault-pro");
    expect(resolveUiLayout(map, "keys")).toBe("touch-bento");
    expect(resolveUiLayout(map, "genx")).toBe("touch-bento");
    expect(resolveUiLayout(map, "sign")).toBe("classic");
    expect(resolveUiLayout(map, "kit")).toBe("neo-studio");

    saveUiLayoutMap(map);
    expect(loadUiLayoutMap()).toEqual(map);
  });

  it("applies a single layout globally while preserving 4 curated options", () => {
    expect(UI_LAYOUT_OPTIONS.map((o) => o.id)).toEqual([
      "classic",
      "vault-pro",
      "touch-bento",
      "neo-studio",
    ]);

    const applied = applyUiLayoutToAll("touch-bento");
    expect(resolveUiLayout(applied, "hub")).toBe("touch-bento");
    expect(resolveUiLayout(applied, "vault")).toBe("touch-bento");
    expect(resolveUiLayout(applied, "pass")).toBe("touch-bento");
    expect(resolveUiLayout(applied, "keys")).toBe("touch-bento");
    expect(resolveUiLayout(applied, "genx")).toBe("touch-bento");
    expect(resolveUiLayout(applied, "sign")).toBe("touch-bento");
    expect(resolveUiLayout(applied, "kit")).toBe("touch-bento");
  });
});
