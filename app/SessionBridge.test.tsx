import { expect, test } from "nsh/test";
import {
  IpcRpcError,
  SessionBridge,
  type SessionEvent,
  type WebSocketTransport,
} from "./SessionBridge";

class MemoryTransport implements WebSocketTransport {
  readonly sent: string[] = [];
  closed = false;
  dispose?: () => void;
  private readonly incoming: Array<string | null> = [];
  private waiter: ((value: string | null) => void) | null = null;
  private failWaiter: ((error: Error) => void) | null = null;

  pushServerMessage(message: string): void {
    if (this.waiter) {
      const resolve = this.waiter;
      this.waiter = null;
      this.failWaiter = null;
      resolve(message);
    } else {
      this.incoming.push(message);
    }
  }

  disconnect(error?: Error): void {
    this.closed = true;
    if (error && this.failWaiter) {
      const reject = this.failWaiter;
      this.waiter = null;
      this.failWaiter = null;
      reject(error);
    } else if (this.waiter) {
      const resolve = this.waiter;
      this.waiter = null;
      this.failWaiter = null;
      resolve(null);
    } else {
      this.incoming.push(null);
    }
  }

  async write(data: string | Uint8Array): Promise<void> {
    if (this.closed) {
      throw new Error("socket closed");
    }
    this.sent.push(typeof data === "string" ? data : "");
  }

  read(): Promise<string | Uint8Array | null> {
    if (this.incoming.length > 0) {
      return Promise.resolve(this.incoming.shift() ?? null);
    }
    if (this.closed) {
      return Promise.resolve(null);
    }
    return new Promise<string | null>((resolve, reject) => {
      this.waiter = resolve;
      this.failWaiter = reject;
    });
  }

  async close(): Promise<void> {
    this.disconnect();
  }
}

test("rejects non-127.0.0.1 URLs and invalid tokens without invoking connector", async () => {
  let connectAttempts = 0;
  const connector = async () => {
    connectAttempts += 1;
    return new MemoryTransport();
  };

  const invalidCases = [
    { url: "ws://localhost:9000/ipc", token: "a".repeat(64) },
    { url: "ws://192.168.1.10:9000/ipc", token: "a".repeat(64) },
    { url: "wss://127.0.0.1:9000/ipc", token: "a".repeat(64) },
    { url: "ws://127.0.0.1:9000/other", token: "a".repeat(64) },
    { url: "ws://127.0.0.1:9000/ipc?token=abc", token: "a".repeat(64) },
    { url: "ws://127.0.0.1:0/ipc", token: "a".repeat(64) },
    { url: "ws://127.0.0.1:70000/ipc", token: "a".repeat(64) },
    { url: "ws://127.0.0.1:9000/ipc", token: "" },
    { url: "ws://127.0.0.1:9000/ipc", token: "bad token" },
  ];

  for (const invalid of invalidCases) {
    let threw = false;
    try {
      await SessionBridge.connect(invalid, { connector });
    } catch {
      threw = true;
    }
    expect(threw).toBe(true);
  }
  expect(connectAttempts).toBe(0);
});

test("one virtual key tap sends the modifiers and release in a single request", async () => {
  const transport = new MemoryTransport();
  const bridge = await SessionBridge.connect(
    { url: "ws://127.0.0.1:4242/ipc", token: "a".repeat(64) },
    { connector: async () => transport },
  );
  const tap = bridge.tapKey(6, 2);
  const request = JSON.parse(transport.sent[0]);
  expect(request.method).toBe("input.key_tap");
  expect(request.params).toEqual({ hidUsage: 6, modifierMask: 2 });
  transport.pushServerMessage(JSON.stringify({ v: 1, id: request.id, result: { sent: true } }));
  expect((await tap).sent).toBe(true);
  expect(transport.sent.length).toBe(1);
  await bridge.close();
});

test("matches out-of-order concurrent RPC responses, maps errors, and dispatches push events", async () => {
  const transport = new MemoryTransport();
  let capturedAuth = "";
  const token = "0123456789abcdef".repeat(4);

  const bridge = await SessionBridge.connect(
    { url: "ws://127.0.0.1:4242/ipc", token },
    {
      connector: async (_url, options) => {
        capturedAuth = options.headers.Authorization;
        return transport;
      },
    },
  );
  expect(capturedAuth).toBe(`Bearer ${token}`);

  const receivedEvents: SessionEvent[] = [];
  const unsubscribe = bridge.onEvent((event) => {
    receivedEvents.push(event);
  });

  const p1 = bridge.engineStatus();
  const p2 = bridge.requestKeyframe();
  const p3 = bridge.connectDevice("missing-dev");

  expect(transport.sent.length).toBe(3);
  const req1 = JSON.parse(transport.sent[0]) as { id: number; method: string };
  const req2 = JSON.parse(transport.sent[1]) as { id: number; method: string };
  const req3 = JSON.parse(transport.sent[2]) as { id: number; method: string };
  expect(req2.method).toBe("session.request_keyframe");

  // Deliver responses out of order and interleave push events.
  transport.pushServerMessage(
    JSON.stringify({
      v: 1,
      event: "presence.updated",
      seq: "1",
      deviceId: "dev-h1",
      online: true,
      busy: false,
    }),
  );
  transport.pushServerMessage(
    JSON.stringify({
      v: 1,
      id: req2.id,
      result: { requested: true },
    }),
  );
  transport.pushServerMessage(
    JSON.stringify({
      v: 1,
      id: req3.id,
      error: { code: -15, message: "host busy" },
    }),
  );
  transport.pushServerMessage(
    JSON.stringify({
      v: 1,
      id: req1.id,
      result: { abiVersion: 1, coreVersion: "0.1.0", activeSessions: 1 },
    }),
  );

  const [status, keyframe] = await Promise.all([p1, p2]);
  expect(status.abiVersion).toBe(1);
  expect(status.activeSessions).toBe(1);
  expect(keyframe.requested).toBe(true);

  let caughtError: unknown = null;
  try {
    await p3;
  } catch (err) {
    caughtError = err;
  }
  expect(caughtError instanceof IpcRpcError).toBe(true);
  expect((caughtError as IpcRpcError).code).toBe(-15);

  expect(receivedEvents.length).toBe(1);
  expect(receivedEvents[0].event).toBe("presence.updated");

  unsubscribe();
  transport.pushServerMessage(
    JSON.stringify({
      v: 1,
      event: "session.input_reset",
      seq: "2",
      reason: "disconnect",
    }),
  );
  await Promise.resolve();
  expect(receivedEvents.length).toBe(1);

  await bridge.close();
});

test("rejects all pending requests immediately when disconnected", async () => {
  const transport = new MemoryTransport();
  const bridge = await SessionBridge.connect(
    { url: "ws://127.0.0.1:4243/ipc", token: "f".repeat(64) },
    { connector: async () => transport },
  );

  const pendingA = bridge.engineStatus();
  const pendingB = bridge.requestKeyframe();

  transport.disconnect();

  let rejectedA = false;
  let rejectedB = false;
  try {
    await pendingA;
  } catch {
    rejectedA = true;
  }
  try {
    await pendingB;
  } catch {
    rejectedB = true;
  }
  expect(rejectedA).toBe(true);
  expect(rejectedB).toBe(true);
  expect(bridge.isClosed).toBe(true);
});

test("forwards control-plane, TOFU, metrics, and clipboard events", async () => {
  const transport = new MemoryTransport();
  const bridge = await SessionBridge.connect(
    { url: "ws://127.0.0.1:4245/ipc", token: "a".repeat(64) },
    { connector: async () => transport },
  );
  const events: SessionEvent[] = [];
  bridge.onEvent((e) => events.push(e));

  const pClip = bridge.sendClipboard("hello");
  const req = JSON.parse(transport.sent[0]) as { id: number; method: string; params: { text: string } };
  expect(req.method).toBe("session.send_clipboard");
  expect(req.params.text).toBe("hello");
  transport.pushServerMessage(
    JSON.stringify({ v: 1, id: req.id, result: { sent: true } }),
  );
  const res = await pClip;
  expect(res.sent).toBe(true);

  transport.pushServerMessage(
    JSON.stringify({
      v: 1,
      event: "session.tofu_mismatch",
      seq: "10",
      targetDeviceId: "dev-h1",
      expectedPubkeyHex: "aa".repeat(32),
      receivedPubkeyHex: "bb".repeat(32),
    }),
  );
  transport.pushServerMessage(
    JSON.stringify({
      v: 1,
      event: "clipboard.received",
      seq: "11",
      text: "remote-text",
    }),
  );
  await new Promise<void>((resolve) => setTimeout(resolve, 0));
  expect(events.length).toBe(2);
  expect(events[0].event).toBe("session.tofu_mismatch");
  expect(events[1].event).toBe("clipboard.received");
  await bridge.close();
});

test("connect times out on stalled handshakes and closes late transport", async () => {
  const deferred: { resolve: ((t: WebSocketTransport) => void) | null } = { resolve: null };
  let closeCalls = 0;
  let disposeCalls = 0;
  const lateTransport = new MemoryTransport();
  const origClose = lateTransport.close.bind(lateTransport);
  lateTransport.close = async () => {
    closeCalls += 1;
    await origClose();
  };
  lateTransport.dispose = () => {
    disposeCalls += 1;
  };

  let caught: Error | null = null;
  try {
    await SessionBridge.connect(
      { url: "ws://127.0.0.1:4246/ipc", token: "a".repeat(64) },
      {
        connectTimeoutMs: 25,
        connector: () => new Promise<WebSocketTransport>((resolve) => {
          deferred.resolve = resolve;
        }),
      },
    );
  } catch (err) {
    caught = err instanceof Error ? err : new Error(String(err));
  }

  expect(caught).not.toBeNull();
  expect(caught?.message.toLowerCase().includes("timeout") || caught?.message.toLowerCase().includes("timed out")).toBe(true);
  deferred.resolve?.(lateTransport);
  await new Promise<void>((resolve) => setTimeout(resolve, 20));
  expect(closeCalls).toBe(1);
  expect(disposeCalls).toBe(1);
});

test("readLoop failure closes and disposes transport once and isolates throwing listeners", async () => {
  const transport = new MemoryTransport();
  let closeCalls = 0;
  let disposeCalls = 0;
  const origClose = transport.close.bind(transport);
  transport.close = async () => {
    closeCalls += 1;
    await origClose();
  };
  transport.dispose = () => {
    disposeCalls += 1;
  };

  const earlyEvents: SessionEvent[] = [];
  transport.pushServerMessage(
    JSON.stringify({ v: 1, event: "session.input_reset", seq: "1", reason: "early" }),
  );
  const bridge = await SessionBridge.connect(
    { url: "ws://127.0.0.1:4247/ipc", token: "b".repeat(64) },
    {
      connector: async () => transport,
      onEvent: (event: SessionEvent) => {
        earlyEvents.push(event);
      },
    },
  );

  const seen: string[] = [];
  bridge.onEvent(() => {
    throw new Error("boom listener");
  });
  bridge.onEvent((event) => {
    seen.push(event.seq);
  });

  transport.pushServerMessage(
    JSON.stringify({ v: 1, event: "session.input_reset", seq: "2", reason: "after_throw" }),
  );
  transport.pushServerMessage(
    JSON.stringify({ v: 1, event: "session.input_reset", seq: "3", reason: "still_alive" }),
  );
  await new Promise<void>((resolve) => setTimeout(resolve, 10));
  expect(earlyEvents.length).toBeGreaterThanOrEqual(1);
  expect(seen).toEqual(["2", "3"]);

  transport.disconnect(new Error("read failed"));
  await new Promise<void>((resolve) => setTimeout(resolve, 10));
  expect(bridge.isClosed).toBe(true);
  expect(closeCalls).toBe(1);
  expect(disposeCalls).toBe(1);

  await bridge.close();
  expect(closeCalls).toBe(1);
  expect(disposeCalls).toBe(1);
});

test("connectDevice uses 15000ms timeout and sends session.disconnect on timeout", async () => {
  const transport = new MemoryTransport();
  const bridge = await SessionBridge.connect(
    { url: "ws://127.0.0.1:4248/ipc", token: "c".repeat(64) },
    { connector: async () => transport },
  );

  const realSetTimeout = globalThis.setTimeout;
  const realClearTimeout = globalThis.clearTimeout;
  const timerState: { delay: number; fire: (() => void) | null } = { delay: -1, fire: null };
  globalThis.setTimeout = ((fn: (...args: any[]) => void, delay?: number) => {
    if (delay !== undefined && delay >= 5000) {
      timerState.delay = delay;
      timerState.fire = () => fn();
      return 999999;
    }
    return realSetTimeout(fn, delay);
  }) as typeof setTimeout;
  globalThis.clearTimeout = ((id: number | undefined) => {
    if (id !== 999999) realClearTimeout(id);
  }) as typeof clearTimeout;

  let caught: Error | null = null;
  try {
    const connectPromise = bridge.connectDevice("dev-host-1", "office");
    expect(timerState.delay).toBe(15000);
    expect(timerState.fire).not.toBeNull();
    timerState.fire?.();
    await connectPromise;
  } catch (err) {
    caught = err instanceof Error ? err : new Error(String(err));
  } finally {
    globalThis.setTimeout = realSetTimeout;
    globalThis.clearTimeout = realClearTimeout;
  }

  expect(caught).not.toBeNull();
  expect(caught?.message).toBe("IPC request timed out: devices.connect");
  const methods = transport.sent.map((raw) => (JSON.parse(raw) as { method: string }).method);
  expect(methods).toContain("devices.connect");
  expect(methods).toContain("session.disconnect");
  await bridge.close();
});

