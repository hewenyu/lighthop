import { mount, signal, Text, View } from "nsh";
import { Input } from "nsh/base";

const defaultServer = "https://lighthop.local";
const paths = ["P2P 直连", "盲转发中继"] as const;
const qualityModes = ["文字清晰", "高帧率低延迟"] as const;

type ConnectionPath = (typeof paths)[number];
type QualityMode = (typeof qualityModes)[number];

function next<T extends string>(options: readonly T[], current: T): T {
  return options[(options.indexOf(current) + 1) % options.length];
}

function App() {
  const draftServer = signal(defaultServer);
  const savedServer = signal(defaultServer);
  const connectionPath = signal<ConnectionPath>(paths[0]);
  const qualityMode = signal<QualityMode>(qualityModes[0]);

  return (
    <View class="flex-1 pt-[env(safe-area-inset-top)] pr-[env(safe-area-inset-right)] pb-[env(safe-area-inset-bottom)] pl-[env(safe-area-inset-left)] items-center justify-center gap-4 bg-background">
      <Text class="text-3xl font-semibold text-foreground">Lighthop</Text>

      <View class="w-full max-w-md gap-2">
        <Text class="text-sm text-muted-foreground">Server 地址</Text>
        <Input
          testID="server-address"
          value={draftServer()}
          placeholder="https://server.example.com"
          onChange={(event) => draftServer.set(event.value)}
        />
        <View
          testID="save-server"
          role="button"
          class="rounded-(--radius) bg-primary px-5 py-3 active:bg-primary/90"
          onPress={() => savedServer.set(draftServer())}
        >
          <Text class="text-primary-foreground">保存地址</Text>
        </View>
        <Text>{savedServer()}</Text>
      </View>

      <View class="w-full max-w-md gap-2">
        <Text class="text-sm text-muted-foreground">个人设备</Text>
        <Text>暂无设备</Text>
      </View>

      <View class="w-full max-w-md gap-2">
        <Text class="text-sm text-muted-foreground">连接路径</Text>
        <View
          testID="toggle-path"
          role="button"
          class="rounded-(--radius) bg-primary px-5 py-3 active:bg-primary/90"
          onPress={() => connectionPath.update((current) => next(paths, current))}
        >
          <Text>{connectionPath()}</Text>
        </View>
        <Text class="text-sm text-muted-foreground">画质模式</Text>
        <View
          testID="toggle-quality"
          role="button"
          class="rounded-(--radius) bg-primary px-5 py-3 active:bg-primary/90"
          onPress={() => qualityMode.update((current) => next(qualityModes, current))}
        >
          <Text>{qualityMode()}</Text>
        </View>
      </View>
    </View>
  );
}

mount(App);
