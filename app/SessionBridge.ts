import { connect as connectWebSocket } from "websocket";

export interface IpcEndpointConfig {
  url: string;
  token: string;
  port?: number;
}

export type HostPermissionTarget = "screen_capture" | "accessibility";

export interface HostPermissionStatus {
  hostSupported: boolean;
  canShareDesktop: boolean;
  screenCaptureOk: boolean;
  accessibilityOk: boolean;
  screenCaptureRestartRequired: boolean;
}

export interface EngineStatusResult {
  abiVersion: number;
  coreVersion: string;
  activeSessions: number;
  hostSupported?: boolean;
  canShareDesktop?: boolean;
  screenCaptureOk?: boolean;
  accessibilityOk?: boolean;
  screenCaptureRestartRequired?: boolean;
}

export interface SessionCreateResult {
  handle: string;
  state: string;
}

export interface SessionStateResult {
  handle: string;
  state: string;
  windowOpen: boolean;
}

export interface SessionDestroyResult {
  handle: string;
  destroyed: boolean;
}

export interface SessionEmitEventResult {
  handle: string;
  emitted: boolean;
}

export type RelayPolicy = "p2p_only" | "public_fallback" | "private_relay";
export type QualityProfile = "office" | "gaming";

export interface RuntimeStatusResult {
  configured: boolean;
  loggedIn: boolean;
  insecureHttp: boolean;
  serverUrl: string;
  userId: string;
  username: string;
  deviceId: string;
  deviceName: string;
  canHost: boolean;
  relayPolicy: RelayPolicy;
}

export interface DeviceEntry {
  id: string;
  name: string;
  platform: string;
  canHost: boolean;
  identityPubkeyHex: string;
  online: boolean;
  busy: boolean;
  isSelf: boolean;
  lastSeenAtMs: number;
}

export interface DevicesListResult {
  localDeviceId: string;
  devices: DeviceEntry[];
}

export interface RelayPolicyResult {
  policy: RelayPolicy;
}

export interface SessionMetricsSnapshot {
  active: boolean;
  role: string;
  peerDeviceId: string;
  path: string;
  rttMs: number;
  fps: number;
  bitrateKbps: number;
  profile: QualityProfile;
  relativeMouse: boolean;
  muted: boolean;
}

export interface TofuMismatchEvent {
  v: 1;
  event: "session.tofu_mismatch";
  seq: string;
  targetDeviceId: string;
  expectedPubkeyHex: string;
  receivedPubkeyHex: string;
}

export type SessionEvent =
  | {
      v: 1;
      event: "session.state";
      seq: string;
      handle: string;
      state: string;
      windowOpen: boolean;
    }
  | {
      v: 1;
      event: "session.custom";
      seq: string;
      handle: string;
      eventType: number;
      eventValue: string;
    }
  | {
      v: 1;
      event: "presence.updated";
      seq: string;
      handle?: string;
      deviceId: string;
      online: boolean;
      busy: boolean;
    }
  | {
      v: 1;
      event: "auth.revoked";
      seq: string;
      handle?: string;
      reason: string;
    }
  | (TofuMismatchEvent & { handle?: string })
  | ({
      v: 1;
      event: "session.metrics";
      seq: string;
      handle?: string;
    } & SessionMetricsSnapshot)
  | {
      v: 1;
      event: "session.error";
      seq: string;
      handle?: string;
      code: string;
      targetDeviceId?: string;
    }
  | {
      v: 1;
      event: "clipboard.received";
      seq: string;
      handle?: string;
      text: string;
    }
  | {
      v: 1;
      event: "session.input_reset";
      seq: string;
      handle?: string;
      reason: string;
    };

export interface WebSocketTransport {
  write(data: string | Uint8Array): Promise<void>;
  read(): Promise<string | Uint8Array | null>;
  close(code?: number | null, reason?: string | null): Promise<void>;
  dispose?: () => void;
}

export type WebSocketConnector = (
  url: string,
  options: { headers: Record<string, string> },
) => Promise<WebSocketTransport>;

export interface SessionBridgeOptions {
  connector?: WebSocketConnector;
  requestTimeoutMs?: number;
}

export class IpcRpcError extends Error {
  readonly code: number;

  constructor(code: number, message: string) {
    super(message);
    this.name = "IpcRpcError";
    this.code = code;
  }
}

const LOOPBACK_WS_URL = /^ws:\/\/127\.0\.0\.1:([1-9][0-9]{0,4})\/ipc$/;

export function validateLoopbackEndpoint(url: string, token: string): void {
  const match = LOOPBACK_WS_URL.exec(url);
  if (!match) {
    throw new Error(`Refusing non-loopback IPC URL: ${url}`);
  }
  const port = Number(match[1]);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid IPC port in URL: ${url}`);
  }
  if (typeof token !== "string" || token.length === 0 || /[\s\r\n]/.test(token)) {
    throw new Error("IPC bearer token must be a non-empty token without whitespace");
  }
}

export function parseEndpointConfig(raw: string): IpcEndpointConfig {
  const parsed: unknown = JSON.parse(raw);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Invalid LH_ENDPOINT JSON object");
  }
  const obj = parsed as Record<string, unknown>;
  if (typeof obj.url !== "string" || typeof obj.token !== "string") {
    throw new Error("LH_ENDPOINT must contain string url and token");
  }
  validateLoopbackEndpoint(obj.url, obj.token);
  return {
    url: obj.url,
    token: obj.token,
    port: typeof obj.port === "number" ? obj.port : undefined,
  };
}

export function readEndpointFromEnv(): IpcEndpointConfig | null {
  try {
    const raw = process.env.LH_ENDPOINT;
    if (typeof raw !== "string" || raw.trim().length === 0) {
      return null;
    }
    return parseEndpointConfig(raw);
  } catch {
    return null;
  }
}

interface PendingRequest {
  resolve: (value: unknown) => void;
  reject: (error: Error) => void;
  timer: number;
}

export class SessionBridge {
  private readonly transport: WebSocketTransport;
  private readonly defaultTimeoutMs: number;
  private readonly pending = new Map<number, PendingRequest>();
  private readonly listeners = new Set<(event: SessionEvent) => void>();
  private nextId = 1;
  private closed = false;
  private readonly closedListeners = new Set<() => void>();

  private constructor(transport: WebSocketTransport, defaultTimeoutMs: number) {
    this.transport = transport;
    this.defaultTimeoutMs = defaultTimeoutMs;
    void this.readLoop();
  }

  static async connect(
    endpoint: IpcEndpointConfig,
    options?: SessionBridgeOptions,
  ): Promise<SessionBridge> {
    validateLoopbackEndpoint(endpoint.url, endpoint.token);
    const connector: WebSocketConnector =
      options?.connector ??
      ((url, connectOptions) => connectWebSocket(url, connectOptions));
    const transport = await connector(endpoint.url, {
      headers: {
        Authorization: `Bearer ${endpoint.token}`,
      },
    });
    return new SessionBridge(transport, options?.requestTimeoutMs ?? 5000);
  }

  get isClosed(): boolean {
    return this.closed;
  }

  onClosed(listener: () => void): () => void {
    if (this.closed) listener();
    else this.closedListeners.add(listener);
    return () => this.closedListeners.delete(listener);
  }

  onEvent(listener: (event: SessionEvent) => void): () => void {
    if (this.closed) {
      return () => {};
    }
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  onSessionEvent(
    getActiveHandle: () => string | null,
    listener: (event: SessionEvent) => void,
  ): () => void {
    return this.onEvent((event) => {
      const activeHandle = getActiveHandle();
      if (activeHandle !== null && event.handle === activeHandle) {
        listener(event);
      }
    });
  }

  request<T>(
    method: string,
    params?: Record<string, unknown>,
    timeoutMs?: number,
  ): Promise<T> {
    if (this.closed) {
      return Promise.reject(new Error("SessionBridge is closed"));
    }
    const id = this.nextId++;
    const effectiveTimeout = timeoutMs ?? this.defaultTimeoutMs;
    const payload = JSON.stringify({
      v: 1,
      id,
      method,
      params: params ?? {},
    });

    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        const entry = this.pending.get(id);
        if (entry) {
          this.pending.delete(id);
          entry.reject(new Error(`IPC request timed out: ${method}`));
        }
      }, effectiveTimeout);

      this.pending.set(id, {
        resolve: resolve as (value: unknown) => void,
        reject,
        timer,
      });

      this.transport.write(payload).catch((err: unknown) => {
        const entry = this.pending.get(id);
        if (entry) {
          clearTimeout(entry.timer);
          this.pending.delete(id);
          entry.reject(err instanceof Error ? err : new Error(String(err)));
        }
      });
    });
  }

  engineStatus(): Promise<EngineStatusResult> {
    return this.request<EngineStatusResult>("engine.status");
  }

  permissionsStatus(): Promise<HostPermissionStatus> {
    return this.request<HostPermissionStatus>("permissions.status");
  }

  openPermissionSettings(target: HostPermissionTarget): Promise<{ opened: boolean }> {
    return this.request<{ opened: boolean }>("permissions.open_settings", { target });
  }

  createSession(): Promise<SessionCreateResult> {
    return this.request<SessionCreateResult>("session.create");
  }

  startSession(handle: string): Promise<SessionStateResult> {
    return this.request<SessionStateResult>("session.start", { handle });
  }

  stopSession(handle: string): Promise<SessionStateResult> {
    return this.request<SessionStateResult>("session.stop", { handle });
  }

  getSessionState(handle: string): Promise<SessionStateResult> {
    return this.request<SessionStateResult>("session.get_state", { handle });
  }

  destroySession(handle: string): Promise<SessionDestroyResult> {
    return this.request<SessionDestroyResult>("session.destroy", { handle });
  }

  emitSessionEvent(
    handle: string,
    eventType: number,
    eventValue: string,
  ): Promise<SessionEmitEventResult> {
    return this.request<SessionEmitEventResult>("session.emit_event", {
      handle,
      eventType,
      eventValue,
    });
  }

  configureServer(params: {
    url: string;
    allowInsecureHttp?: boolean;
    caCertPem?: string;
    stateDir?: string;
    deviceName?: string;
    canHost?: boolean;
    desktop?: boolean;
  }): Promise<RuntimeStatusResult> {
    return this.request<RuntimeStatusResult>("server.configure", params);
  }

  authRegister(username: string, password: string): Promise<RuntimeStatusResult> {
    return this.request<RuntimeStatusResult>("auth.register", { username, password });
  }

  authLogin(username: string, password: string): Promise<RuntimeStatusResult> {
    return this.request<RuntimeStatusResult>("auth.login", { username, password });
  }

  authStatus(): Promise<RuntimeStatusResult> {
    return this.request<RuntimeStatusResult>("auth.status");
  }

  authLogout(): Promise<{ loggedIn: boolean }> {
    return this.request<{ loggedIn: boolean }>("auth.logout");
  }

  listDevices(): Promise<DevicesListResult> {
    return this.request<DevicesListResult>("devices.list");
  }

  setHostEnabled(enabled: boolean): Promise<{ enabled: boolean }> {
    return this.request<{ enabled: boolean }>("devices.set_host_enabled", { enabled });
  }

  renameDevice(name: string): Promise<{ name: string }> {
    return this.request<{ name: string }>("devices.rename", { name });
  }

  getRelayPolicy(): Promise<RelayPolicyResult> {
    return this.request<RelayPolicyResult>("relays.get_policy");
  }

  setRelayPolicy(policy: RelayPolicy): Promise<RelayPolicyResult> {
    return this.request<RelayPolicyResult>("relays.set_policy", { policy });
  }

  connectDevice(
    targetDeviceId: string,
    profile: QualityProfile = "office",
    options?: { p2pOverridePort?: number; disableP2p?: boolean },
  ): Promise<SessionMetricsSnapshot> {
    const params: Record<string, unknown> = { targetDeviceId, profile };
    if (options?.p2pOverridePort !== undefined) {
      params.p2pOverridePort = options.p2pOverridePort;
    }
    if (options?.disableP2p !== undefined) {
      params.disableP2p = options.disableP2p;
    }
    return this.request<SessionMetricsSnapshot>("devices.connect", params, 10000);
  }

  sendClipboard(text: string): Promise<{ sent: boolean }> {
    return this.request<{ sent: boolean }>("session.send_clipboard", { text });
  }

  probeP2p(ip = "", port = 0): Promise<{ probed: boolean }> {
    return this.request<{ probed: boolean }>("session.probe_p2p", { ip, port });
  }

  resolveTofu(
    targetDeviceId: string,
    accept: boolean,
    newPubkeyHex = "",
  ): Promise<{ resolved: boolean; accepted: boolean }> {
    return this.request<{ resolved: boolean; accepted: boolean }>("tofu.resolve", {
      targetDeviceId,
      accept,
      newPubkeyHex,
    });
  }

  setSessionControls(params: {
    profile?: QualityProfile;
    relativeMouse?: boolean;
    muted?: boolean;
  }): Promise<SessionMetricsSnapshot> {
    return this.request<SessionMetricsSnapshot>("session.set_controls", params);
  }

  resetInputState(): Promise<{ reset: boolean }> {
    return this.request<{ reset: boolean }>("input.reset");
  }

  sendKey(
    hidUsage: number,
    pressed: boolean,
    modifierMask = 0,
  ): Promise<{ sent: boolean }> {
    return this.request<{ sent: boolean }>("input.key", {
      hidUsage,
      pressed,
      modifierMask,
    });
  }

  tapKey(hidUsage: number, modifierMask = 0): Promise<{ sent: boolean }> {
    return this.request<{ sent: boolean }>("input.key_tap", { hidUsage, modifierMask });
  }

  sendCtrlAltDel(): Promise<{ sent: boolean }> {
    return this.request<{ sent: boolean }>("input.ctrl_alt_del");
  }

  disconnectRemoteSession(): Promise<{ disconnected: boolean }> {
    return this.request<{ disconnected: boolean }>("session.disconnect");
  }

  async close(): Promise<void> {
    if (this.closed) {
      return;
    }
    this.failAllAndClear(new Error("SessionBridge closed"));
    try {
      await this.transport.close(1000, "client close");
    } catch {
      void 0;
    }
    try {
      this.transport.dispose?.();
    } catch {
      void 0;
    }
  }

  private async readLoop(): Promise<void> {
    try {
      while (!this.closed) {
        const frame = await this.transport.read();
        if (frame === null) {
          this.failAllAndClear(new Error("SessionBridge disconnected"));
          return;
        }
        if (typeof frame !== "string") {
          continue;
        }
        this.handleIncomingText(frame);
      }
    } catch (err: unknown) {
      const reason = err instanceof Error ? err : new Error(String(err));
      this.failAllAndClear(reason);
    }
  }

  private handleIncomingText(text: string): void {
    let message: Record<string, unknown>;
    try {
      const parsed: unknown = JSON.parse(text);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return;
      }
      message = parsed as Record<string, unknown>;
    } catch {
      return;
    }

    if (typeof message.id === "number") {
      const entry = this.pending.get(message.id);
      if (!entry) {
        return;
      }
      clearTimeout(entry.timer);
      this.pending.delete(message.id);
      if (message.error && typeof message.error === "object") {
        const errObj = message.error as Record<string, unknown>;
        const code = typeof errObj.code === "number" ? errObj.code : -4;
        const errMessage =
          typeof errObj.message === "string" ? errObj.message : "IPC error";
        entry.reject(new IpcRpcError(code, errMessage));
      } else {
        entry.resolve(message.result);
      }
      return;
    }

    if (message.v === 1 && typeof message.event === "string") {
      const event = message as unknown as SessionEvent;
      for (const listener of [...this.listeners]) {
        listener(event);
      }
    }
  }

  private failAllAndClear(error: Error): void {
    this.closed = true;
    for (const [id, entry] of this.pending.entries()) {
      clearTimeout(entry.timer);
      this.pending.delete(id);
      entry.reject(error);
    }
    this.listeners.clear();
    for (const listener of this.closedListeners) listener();
    this.closedListeners.clear();
  }
}
