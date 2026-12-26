export type TouchMode = "trackpad" | "direct";

export type StickyModifier = "ctrl" | "alt" | "meta" | "shift";

export interface ViewportSize {
  width: number;
  height: number;
}

export interface ViewportTransform {
  scale: number;
  panX: number;
  panY: number;
}

export interface MappedRemotePoint {
  insideVideo: boolean;
  normX: number;
  normY: number;
  absX: number;
  absY: number;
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

export function clampTransform(
  transform: ViewportTransform,
  view: ViewportSize,
): ViewportTransform {
  const scale = Math.max(1, Math.min(5, transform.scale));
  if (scale <= 1) {
    return { scale: 1, panX: 0, panY: 0 };
  }
  const maxPanX = view.width * (scale - 1) * 0.5;
  const maxPanY = view.height * (scale - 1) * 0.5;
  return {
    scale,
    panX: Math.max(-maxPanX, Math.min(maxPanX, transform.panX)),
    panY: Math.max(-maxPanY, Math.min(maxPanY, transform.panY)),
  };
}

export function mapDirectTouchPoint(
  px: number,
  py: number,
  view: ViewportSize,
  video: ViewportSize,
  transform: ViewportTransform = { scale: 1, panX: 0, panY: 0 },
): MappedRemotePoint {
  const empty: MappedRemotePoint = {
    insideVideo: false,
    normX: 0,
    normY: 0,
    absX: 0,
    absY: 0,
  };
  if (view.width <= 0 || view.height <= 0 || video.width <= 0 || video.height <= 0) {
    return empty;
  }
  const clamped = clampTransform(transform, view);
  const cx = view.width * 0.5;
  const cy = view.height * 0.5;
  const ux = (px - cx - clamped.panX) / clamped.scale + cx;
  const uy = (py - cy - clamped.panY) / clamped.scale + cy;

  const viewAspect = view.width / view.height;
  const videoAspect = video.width / video.height;
  let rx = 0;
  let ry = 0;
  let rw = 0;
  let rh = 0;
  if (videoAspect > viewAspect) {
    rw = view.width;
    rh = view.width / videoAspect;
    rx = 0;
    ry = (view.height - rh) * 0.5;
  } else {
    rh = view.height;
    rw = view.height * videoAspect;
    rx = (view.width - rw) * 0.5;
    ry = 0;
  }
  if (ux < rx || ux >= rx + rw || uy < ry || uy >= ry + rh) {
    return empty;
  }
  const normX = Math.max(0, Math.min(1, (ux - rx) / rw));
  const normY = Math.max(0, Math.min(1, (uy - ry) / rh));
  return {
    insideVideo: true,
    normX,
    normY,
    absX: Math.round(normX * 65535),
    absY: Math.round(normY * 65535),
  };
}

export interface MobileInputSnapshot {
  mode: TouchMode;
  transform: ViewportTransform;
  stickyModifiers: readonly StickyModifier[];
  resetCount: number;
}

export class MobileTouchController {
  private mode: TouchMode = "trackpad";
  private transform: ViewportTransform = { scale: 1, panX: 0, panY: 0 };
  private sticky = new Set<StickyModifier>();
  private resetCount = 0;

  snapshot(): MobileInputSnapshot {
    return {
      mode: this.mode,
      transform: { ...this.transform },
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

  applyPinchPan(scaleFactor: number, panDx: number, panDy: number, view: ViewportSize): MobileInputSnapshot {
    if (scaleFactor <= 0) return this.snapshot();
    this.transform = clampTransform(
      {
        scale: this.transform.scale * scaleFactor,
        panX: this.transform.panX + panDx,
        panY: this.transform.panY + panDy,
      },
      view,
    );
    return this.snapshot();
  }

  resetZoom(): MobileInputSnapshot {
    this.transform = { scale: 1, panX: 0, panY: 0 };
    return this.snapshot();
  }

  resetInput(): MobileInputSnapshot {
    this.sticky.clear();
    this.resetCount += 1;
    return this.snapshot();
  }
}
