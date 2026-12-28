import { host, mount, signal, Text, View } from "nsh";
import { TrustPrompt } from "../Devices";
import type { TofuMismatchEvent } from "../SessionBridge";

const initialAlert: TofuMismatchEvent = {
  v: 1,
  event: "session.tofu_mismatch",
  seq: "1",
  targetDeviceId: "dev-host-1",
  expectedPubkeyHex: "aa".repeat(32),
  receivedPubkeyHex: "bb".repeat(32),
};

function TofuPromptFixture() {
  const alert = signal<TofuMismatchEvent>(initialAlert);
  const resolved = signal("none");
  host.on("test.tofu", (data) => {
    if (data && typeof data === "object") {
      alert.set(data as unknown as TofuMismatchEvent);
    }
  });
  return (
    <View class="flex-1 bg-background">
      <Text testID="fx-resolved">{`resolved:${resolved()}`}</Text>
      <TrustPrompt
        alert={alert()}
        notice=""
        disabled={false}
        resolve={(trust) => {
          resolved.set(`${trust ? "accept" : "reject"}:${alert().receivedPubkeyHex}`);
        }}
      />
    </View>
  );
}

mount(TofuPromptFixture);
