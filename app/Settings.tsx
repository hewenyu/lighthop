import { Scroll, signal, Text, View, type JSX } from "nsh";
import { Input } from "nsh/base";
import { Action, Icon, IconButton, Notice, Panel, Status, type SymbolName } from "./Design";
import type { QualityProfile, RelayPolicy } from "./SessionBridge";

const routes: Record<RelayPolicy, string> = {
  p2p_only: "仅 P2P 直连",
  private_relay: "私有自建中继",
  public_fallback: "公共盲中继兜底",
};

function Preference(props: {
  id: string;
  icon: SymbolName;
  name: string;
  value: string;
  press: () => void;
}) {
  return (
    <View role="button" testID={props.id} class="flex-row gap-3 items-center min-h-14 active:opacity-60"
      onPress={props.press}>
      <View class="size-11 rounded-xl bg-muted justify-center items-center">
        <Icon name={props.icon} />
      </View>
      <View class="flex-1 gap-1">
        <Text class="text-base font-medium text-foreground">{props.name}</Text>
        <Text class="text-sm text-muted-foreground">{props.value}</Text>
      </View>
      <Icon name="swap" size={18} />
    </View>
  );
}

export function Settings(props: {
  back: () => void;
  username: string | null;
  server: string;
  deviceName?: string;
  rename: (name: string) => Promise<boolean>;
  status: string;
  online: boolean;
  retry?: () => void;
  busy: boolean;
  logout: () => void;
  profile: QualityProfile;
  policy: RelayPolicy;
  cycleProfile: () => void;
  cyclePolicy: () => void;
  notice: string;
  diagnostics?: JSX.Element;
}) {
  const editing = signal(false);
  const name = signal("");
  const invalid = signal(false);
  async function save() {
    if (props.busy) return;
    const value = name().trim();
    invalid.set(!value);
    if (value && (value === props.deviceName || await props.rename(value))) editing.set(false);
  }
  return (
    <Scroll class="flex-1" contentClass="items-center px-5 py-6" keyboardShouldPersistTaps="handled">
      <View class="w-full max-w-[620px] gap-5">
        <View class="flex-row gap-3 items-center">
          <IconButton id="close-settings" label="返回" icon="back" press={props.back} />
          <Text class="text-2xl font-bold text-foreground">设置</Text>
        </View>
        <Notice message={props.notice} />
        <If when={!!props.username}>
          <Panel>
            <View class="flex-row items-center gap-3">
              <View class="size-12 rounded-full items-center justify-center"
                style={{ backgroundImage: "linear-gradient(145deg, #59b6ff, #1d54e6 65%, #083996)" }}>
                <Text class="text-xl font-bold text-white">{props.username?.slice(0, 1).toUpperCase() ?? ""}</Text>
              </View>
              <View class="gap-1 flex-1">
                <Text class="text-lg font-semibold text-foreground" style={{ numberOfLines: 1 }}>{props.username ?? ""}</Text>
                <Text class="text-sm text-muted-foreground">{props.server}</Text>
              </View>
            </View>
            <If when={!!props.deviceName}>
              <View class="h-px bg-border" />
              <If when={!editing()}>
                <View class="flex-row items-center gap-3">
                  <View class="flex-1 gap-1">
                    <Text class="text-[13px] text-muted-foreground">本机名称</Text>
                    <Text class="text-base text-foreground font-medium">{props.deviceName ?? ""}</Text>
                  </View>
                  <IconButton id="edit-device-name" icon="pencil" label="修改本机名称" press={() => {
                    name.set(props.deviceName ?? "");
                    invalid.set(false);
                    editing.set(true);
                  }} />
                </View>
              </If>
              <If when={editing()}>
                <View class="gap-2">
                  <Text class="text-[13px] text-muted-foreground">本机名称</Text>
                  <Input testID="device-name" accessibilityLabel="本机名称" value={name()} autoCorrect={false}
                    class="rounded-xl bg-muted text-foreground text-base h-12 px-3"
                    onChange={e => { name.set(e.value); invalid.set(false); }} onSubmit={save} readonly={props.busy} />
                  <If when={invalid()}><Text class="text-sm text-destructive dark:text-[#ffafba]">请输入设备名称</Text></If>
                  <View class="flex-row justify-end gap-2">
                    <Action id="cancel-device-name" label="取消" tone="plain" disabled={props.busy} press={() => editing.set(false)} />
                    <Action id="save-device-name" label="保存" disabled={props.busy} press={save} />
                  </View>
                </View>
              </If>
            </If>
          </Panel>
        </If>
        <Panel>
          <Preference id="toggle-quality" name="画质偏好" icon="display" press={props.cycleProfile}
            value={props.profile === "office" ? "文字清晰" : "高帧率低延迟"} />
          <View class="h-px bg-border" />
          <Preference id="cycle-relay-policy" name="连接策略" icon="link" press={props.cyclePolicy}
            value={routes[props.policy]} />
        </Panel>
        <Panel>
          <View class="flex-row items-center gap-2 justify-between">
            <Status text={props.status} live={props.online} />
            <If when={!props.online && !!props.retry}>
              <Action id="connect-core" label="重试" tone="plain" press={() => props.retry?.()} disabled={props.busy} />
            </If>
          </View>
          {props.diagnostics}
        </Panel>
        <If when={!!props.username}>
          <Action id="auth-logout" label="退出登录" tone="plain" disabled={props.busy} press={props.logout} />
        </If>
      </View>
    </Scroll>
  );
}
