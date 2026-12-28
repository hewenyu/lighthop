export type TouchMode = "trackpad" | "direct";

export type StickyModifier = "ctrl" | "alt" | "meta" | "shift";

export const STICKY_MODIFIER_FLAGS: Record<StickyModifier, number> = {
  ctrl: 1,
  shift: 2,
  alt: 4,
  meta: 8,
};

export function modifierMaskOf(mods: readonly StickyModifier[]): number {
  return mods.reduce((mask, mod) => mask | STICKY_MODIFIER_FLAGS[mod], 0);
}

export interface SpecialKeyDef {
  id: string;
  label: string;
  hidUsage: number;
}

export const SPECIAL_KEYS: readonly SpecialKeyDef[] = [
  { id: "esc", label: "Esc", hidUsage: 0x29 },
  { id: "tab", label: "Tab", hidUsage: 0x2b },
  { id: "left", label: "←", hidUsage: 0x50 },
  { id: "up", label: "↑", hidUsage: 0x52 },
  { id: "down", label: "↓", hidUsage: 0x51 },
  { id: "right", label: "→", hidUsage: 0x4f },
  { id: "f1", label: "F1", hidUsage: 0x3a },
  { id: "f2", label: "F2", hidUsage: 0x3b },
  { id: "f3", label: "F3", hidUsage: 0x3c },
  { id: "f4", label: "F4", hidUsage: 0x3d },
  { id: "f5", label: "F5", hidUsage: 0x3e },
  { id: "f6", label: "F6", hidUsage: 0x3f },
  { id: "f7", label: "F7", hidUsage: 0x40 },
  { id: "f8", label: "F8", hidUsage: 0x41 },
  { id: "f9", label: "F9", hidUsage: 0x42 },
  { id: "f10", label: "F10", hidUsage: 0x43 },
  { id: "f11", label: "F11", hidUsage: 0x44 },
  { id: "f12", label: "F12", hidUsage: 0x45 },
];

export const STICKY_MODIFIERS: readonly { id: StickyModifier; label: string }[] = [
  { id: "ctrl", label: "Ctrl" },
  { id: "alt", label: "Alt" },
  { id: "meta", label: "Cmd/Win" },
  { id: "shift", label: "Shift" },
];

export interface MobileInputSnapshot {
  mode: TouchMode;
  stickyModifiers: readonly StickyModifier[];
  resetCount: number;
}

export class MobileTouchController {
  private mode: TouchMode = "trackpad";
  private sticky = new Set<StickyModifier>();
  private resetCount = 0;

  snapshot(): MobileInputSnapshot {
    return {
      mode: this.mode,
      stickyModifiers: [...this.sticky],
      resetCount: this.resetCount,
    };
  }

  setMode(mode: TouchMode): MobileInputSnapshot {
    if (this.mode !== mode) {
      this.mode = mode;
      this.resetInput();
    }
    return this.snapshot();
  }

  toggleModifier(mod: StickyModifier): MobileInputSnapshot {
    if (this.sticky.has(mod)) {
      this.sticky.delete(mod);
    } else {
      this.sticky.add(mod);
    }
    return this.snapshot();
  }

  consumeModifiersForKey(): readonly StickyModifier[] {
    const active = [...this.sticky];
    this.sticky.clear();
    return active;
  }

  resetInput(): MobileInputSnapshot {
    this.sticky.clear();
    this.resetCount += 1;
    return this.snapshot();
  }
}
