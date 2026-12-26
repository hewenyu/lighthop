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
  const p2 = bridge.createSession();
  const p3 = bridge.startSession("999999999999999999");

  expect(transport.sent.length).toBe(3);
  const req1 = JSON.parse(transport.sent[0]) as { id: number };
  const req2 = JSON.parse(transport.sent[1]) as { id: number };
  const req3 = JSON.parse(transport.sent[2]) as { id: number };

  // Deliver responses out of order and interleave push events.
  transport.pushServerMessage(
    JSON.stringify({
      v: 1,
      event: "session.state",
      seq: "1",
      handle: "4294967297",
      state: "running",
      windowOpen: true,
    }),
  );
  transport.pushServerMessage(
    JSON.stringify({
      v: 1,
      id: req2.id,
      result: { handle: "4294967297", state: "stopped" },
    }),
  );
  transport.pushServerMessage(
    JSON.stringify({
      v: 1,
      id: req3.id,
      error: { code: -5, message: "invalid handle" },
    }),
  );
  transport.pushServerMessage(
    JSON.stringify({
      v: 1,
      id: req1.id,
      result: { abiVersion: 1, coreVersion: "0.1.0", activeSessions: 1 },
    }),
  );

  const [status, created] = await Promise.all([p1, p2]);
  expect(status.abiVersion).toBe(1);
  expect(status.activeSessions).toBe(1);
  expect(created.handle).toBe("4294967297");

  let caughtError: unknown = null;
  try {
    await p3;
  } catch (err) {
    caughtError = err;
  }
  expect(caughtError instanceof IpcRpcError).toBe(true);
  expect((caughtError as IpcRpcError).code).toBe(-5);

  expect(receivedEvents.length).toBe(1);
  expect(receivedEvents[0].event).toBe("session.state");

  unsubscribe();
  transport.pushServerMessage(
    JSON.stringify({
      v: 1,
      event: "session.custom",
      seq: "2",
      handle: "4294967297",
      eventType: 1001,
      eventValue: "9001",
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
  const pendingB = bridge.createSession();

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

test("isolates broadcast events across two concurrent session handles", async () => {
  const transportA = new MemoryTransport();
  const transportB = new MemoryTransport();
  const token = "1234567890abcdef".repeat(4);

  const bridgeA = await SessionBridge.connect(
    { url: "ws://127.0.0.1:4244/ipc", token },
    { connector: async () => transportA },
  );
  const bridgeB = await SessionBridge.connect(
    { url: "ws://127.0.0.1:4244/ipc", token },
    { connector: async () => transportB },
  );

  let activeHandleA: string | null = null;
  let activeHandleB: string | null = "8589934594";
  const eventsA: SessionEvent[] = [];
  const eventsB: SessionEvent[] = [];

  bridgeA.onSessionEvent(
    () => activeHandleA,
    (event) => eventsA.push(event),
  );
  bridgeB.onSessionEvent(
    () => activeHandleB,
    (event) => eventsB.push(event),
  );

  const broadcastBoth = (payload: SessionEvent) => {
    const raw = JSON.stringify(payload);
    transportA.pushServerMessage(raw);
    transportB.pushServerMessage(raw);
  };

  const flush = () => new Promise<void>((resolve) => {
    setTimeout(resolve, 0);
  });

  broadcastBoth({
    v: 1,
    event: "session.state",
    seq: "1",
    handle: "4294967297",
    state: "running",
    windowOpen: true,
  });
  await flush();
  expect(eventsA.length).toBe(0);
  expect(eventsB.length).toBe(0);

  activeHandleA = "4294967297";
  broadcastBoth({
    v: 1,
    event: "session.state",
    seq: "2",
    handle: "4294967297",
    state: "running",
    windowOpen: true,
  });
  broadcastBoth({
    v: 1,
    event: "session.custom",
    seq: "3",
    handle: "8589934594",
    eventType: 1001,
    eventValue: "7777",
  });
  broadcastBoth({
    v: 1,
    event: "session.state",
    seq: "4",
    handle: "8589934594",
    state: "stopped",
    windowOpen: false,
  });
  broadcastBoth({
    v: 1,
    event: "session.custom",
    seq: "5",
    handle: "4294967297",
    eventType: 1001,
    eventValue: "9001",
  });
  await flush();

  expect(eventsA.length).toBe(2);
  expect(eventsA.every((e) => e.handle === "4294967297")).toBe(true);
  expect(eventsA[0].event).toBe("session.state");
  expect(eventsA[1].event).toBe("session.custom");

  expect(eventsB.length).toBe(2);
  expect(eventsB.every((e) => e.handle === "8589934594")).toBe(true);
  expect(eventsB[0].event).toBe("session.custom");
  expect(eventsB[1].event).toBe("session.state");

  activeHandleA = null;
  broadcastBoth({
    v: 1,
    event: "session.state",
    seq: "6",
    handle: "4294967297",
    state: "stopped",
    windowOpen: false,
  });
  await flush();
  expect(eventsA.length).toBe(2);
  expect(eventsB.length).toBe(2);

  await bridgeA.close();
  await bridgeB.close();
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
