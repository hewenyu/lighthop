import { host, mount, signal, Text, View } from "nsh";
import { MobileSessionView } from "../MobileSessionView";

function MobileTouchFixture() {
  const bg = signal(0);
  const resets = signal(0);
  const cadCount = signal(0);
  const lastKey = signal("none");
  host.on("app.backgrounded", () => {
    bg.set(bg() + 1);
  });
  return (
    <View>
      <Text testID="fx-resets">{`resets:${resets()}`}</Text>
      <Text testID="fx-cad">{`cad:${cadCount()}`}</Text>
      <Text testID="fx-key">{`key:${lastKey()}`}</Text>
      <MobileSessionView
        sessionId="dev-host-1"
        profile="office"
        backgroundToken={bg}
        onInputReset={() => resets.set(resets() + 1)}
        onCtrlAltDel={() => cadCount.set(cadCount() + 1)}
        onSpecialKey={(label, _hid, mods) => {
          lastKey.set(`${mods.join("+")}${mods.length ? "+" : ""}${label}`);
        }}
      />
    </View>
  );
}

mount(MobileTouchFixture);
