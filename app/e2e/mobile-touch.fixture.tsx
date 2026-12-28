import { host, mount, signal, Text, View } from "nsh";
import { MobileSessionView } from "../MobileSessionView";

function MobileTouchFixture() {
  const bg = signal(0);
  const inputReset = signal(0);
  const resets = signal(0);
  const disconnects = signal(0);
  const cadCount = signal(0);
  const lastKey = signal("none");
  const lastText = signal("");
  host.on("app.backgrounded", () => {
    bg.set(bg() + 1);
  });
  host.on("test.input_reset", () => {
    inputReset.set(inputReset() + 1);
  });
  return (
    <View>
      <View class="flex-row gap-2">
        <Text testID="fx-resets">{`resets:${resets()}`}</Text>
        <Text testID="fx-disconnects">{`disconnects:${disconnects()}`}</Text>
        <Text testID="fx-cad">{`cad:${cadCount()}`}</Text>
        <Text testID="fx-key">{`key:${lastKey()}`}</Text>
        <Text testID="fx-text">{`text:${lastText()}`}</Text>
      </View>
      <MobileSessionView
        sessionId="dev-host-1"
        profile="office"
        backgroundToken={bg}
        inputResetToken={inputReset}
        onDisconnect={() => disconnects.set(disconnects() + 1)}
        onInputReset={() => resets.set(resets() + 1)}
        onCtrlAltDel={() => cadCount.set(cadCount() + 1)}
        onSendText={(value) => lastText.set(value)}
        onSpecialKey={(label, _hid, mods) => {
          lastKey.set(`${mods.join("+")}${mods.length ? "+" : ""}${label}`);
        }}
      />
    </View>
  );
}

mount(MobileTouchFixture);

