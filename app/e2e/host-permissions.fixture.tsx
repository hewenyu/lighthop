import { host, mount, signal, Text, View } from "nsh";
import { Devices } from "../Devices";
import { Login } from "../Login";
import type {
  DeviceEntry,
  HostPermissionStatus,
  HostPermissionTarget,
  SessionMetricsSnapshot,
} from "../SessionBridge";

const idle: SessionMetricsSnapshot = {
  active: false, role: "", peerDeviceId: "", path: "", rttMs: 0,
  fps: 0, bitrateKbps: 0, profile: "office", relativeMouse: false, muted: false,
};

function Fixture() {
  const mode = signal(host.params.screen === "devices" ? "devices" : "login");
  const perms = signal<HostPermissionStatus>({
    hostSupported: host.params.hostSupported !== false,
    canShareDesktop: Boolean(host.params.screenCaptureOk) && Boolean(host.params.accessibilityOk) && host.params.hostSupported !== false,
    screenCaptureOk: Boolean(host.params.screenCaptureOk),
    accessibilityOk: Boolean(host.params.accessibilityOk),
    screenCaptureRestartRequired: host.params.screenCaptureOk === false,
  });
  const sharing = signal(false);
  const opened = signal("");
  const rechecks = signal(0);
  const selfDevice: DeviceEntry = {
    id: "dev-mac",
    name: "MacBook Pro",
    platform: "macos",
    canHost: sharing(),
    identityPubkeyHex: "aa".repeat(32),
    online: true,
    busy: false,
    isSelf: true,
    lastSeenAtMs: 1,
  };

  const openSettings = (target: HostPermissionTarget) => {
    opened.set(target);
  };
  const recheck = () => {
    rechecks.update((n) => n + 1);
  };

  return (
    <View class="flex-1 bg-background">
      <Text testID="opened-target">{opened() ? "opened:" + opened() : "opened:none"}</Text>
      <Text testID="recheck-count">{"rechecks:" + rechecks()}</Text>
      <If when={mode() === "login"}>
        <Login
          server="https://lighthop.local"
          saved="https://lighthop.local"
          updateServer={() => {}}
          save={() => {}}
          insecure={false}
          httpBlocked={false}
          toggleHttp={() => {}}
          username=""
          updateUser={() => {}}
          submit={() => {}}
          settings={() => {}}
          busy={false}
          notice=""
          clearNotice={() => {}}
          online
          status="核心已连接 v0.1.0"
          sharing={sharing()}
          hostPermissions={perms()}
          toggleSharing={perms().hostSupported ? () => {
            if (perms().canShareDesktop) sharing.set(!sharing());
          } : undefined}
          openPermissionSettings={openSettings}
          recheckPermissions={recheck}
        />
      </If>
      <If when={mode() === "devices"}>
        <Devices
          username="alice"
          sharing={sharing()}
          hostPermissions={perms()}
          toggleHost={perms().hostSupported ? () => {
            if (perms().canShareDesktop) sharing.set(!sharing());
          } : undefined}
          openPermissionSettings={openSettings}
          recheckPermissions={recheck}
          devices={[selfDevice]}
          syncError=""
          metrics={idle}
          notice=""
          busy={false}
          connecting=""
          openSettings={() => {}}
          refresh={() => {}}
          connect={() => {}}
          disconnect={() => {}}
          profile={() => {}}
          mute={() => {}}
          mouse={() => {}}
        />
      </If>
    </View>
  );
}

mount(Fixture);
