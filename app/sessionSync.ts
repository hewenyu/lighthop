export type MainRoute = "tofu" | "settings" | "session" | "devices";

export function resolveMainRoute(state: {
  alert: boolean;
  settings: boolean;
  inSession: boolean;
}): MainRoute {
  if (state.alert) return "tofu";
  if (state.settings) return "settings";
  if (state.inSession) return "session";
  return "devices";
}

export function parseEventSeq(seq: unknown): bigint | null {
  if (typeof seq !== "string" && typeof seq !== "number") return null;
  const raw = String(seq).trim();
  if (!/^[0-9]+$/.test(raw)) return null;
  try {
    return BigInt(raw);
  } catch {
    return null;
  }
}

/**
 * Tracks monotonic event sequence numbers and per-domain request epochs so
 * out-of-order IPC responses cannot overwrite fresher pushed state or
 * resurrect cancelled sessions.
 */
export class SessionSyncGuard {
  private lastEventSeq: bigint | null = null;
  private refreshEpoch = 0;
  private hostEpoch = 0;
  private authEpoch = 0;
  private sessionAttemptEpoch = 0;
  private metricsVersion = 0;

  resetForConnection(): void {
    this.lastEventSeq = null;
  }

  acceptEventSeq(seq: unknown): boolean {
    const parsed = parseEventSeq(seq);
    if (parsed === null) return true;
    if (this.lastEventSeq !== null && parsed <= this.lastEventSeq) {
      return false;
    }
    this.lastEventSeq = parsed;
    return true;
  }

  beginRefresh(): number {
    return ++this.refreshEpoch;
  }

  invalidateRefresh(): void {
    this.refreshEpoch += 1;
  }

  isLatestRefresh(token: number): boolean {
    return token === this.refreshEpoch;
  }

  beginHostUpdate(): number {
    return ++this.hostEpoch;
  }

  invalidateHostUpdate(): void {
    this.hostEpoch += 1;
  }

  currentHostEpoch(): number {
    return this.hostEpoch;
  }

  isLatestHostEpoch(token: number): boolean {
    return token === this.hostEpoch;
  }

  currentAuthEpoch(): number {
    return this.authEpoch;
  }

  invalidateAuth(): void {
    this.authEpoch += 1;
  }

  isLatestAuthEpoch(token: number): boolean {
    return token === this.authEpoch;
  }

  beginSessionAttempt(): number {
    return ++this.sessionAttemptEpoch;
  }

  currentSessionAttempt(): number {
    return this.sessionAttemptEpoch;
  }

  isLatestSessionAttempt(token: number): boolean {
    return token === this.sessionAttemptEpoch;
  }

  recordMetricsUpdate(): number {
    return ++this.metricsVersion;
  }

  currentMetricsVersion(): number {
    return this.metricsVersion;
  }

  isLatestMetricsVersion(version: number): boolean {
    return version === this.metricsVersion;
  }
}
