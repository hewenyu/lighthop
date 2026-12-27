import { Image, Scroll, signal, Text, View, windowSize } from "nsh";
import { Input } from "nsh/base";
import beacon from "./assets/beacon.svg";
import { Action, Icon, IconButton, Notice, Status, Wordmark, type SymbolName } from "./Design";
import { HostPermissionGuide } from "./HostPermissionGuide";
import type { HostPermissionStatus, HostPermissionTarget } from "./SessionBridge";

function Field(props: {
  id: string;
  label: string;
  icon: SymbolName;
  value: string;
  placeholder: string;
  update: (text: string) => void;
  disabled: boolean;
  submit?: () => void;
  save?: () => void;
  password?: "current-password" | "new-password";
}) {
  const reveal = signal(false);
  const focused = signal(false);
  return (
    <View class="gap-2">
      <Text class="text-[14px] font-medium text-foreground">{props.label}</Text>
      <View class={focused()
        ? "h-[50px] flex-row items-center rounded-xl border border-ring bg-card pl-3.5 gap-2.5"
        : "h-[50px] flex-row items-center rounded-xl border border-input bg-card pl-3.5 gap-2.5"}>
        <Icon name={props.icon} size={19} />
        <Input
          testID={props.id}
          accessibilityLabel={props.label}
          class="flex-1 h-12 text-[15px] text-foreground placeholder:text-muted-foreground bg-transparent border-0 px-0 py-0"
          value={props.value}
          placeholder={props.placeholder}
          keyboardType={props.id === "server-address" ? "url" : "default"}
          masked={!!props.password && !reveal()}
          autoComplete={props.password ?? (props.id === "server-address" ? "off" : "username")}
          autoCorrect={false}
          autoCapitalize="none"
          readonly={props.disabled}
          onChange={(ev) => props.update(ev.value)}
          onFocus={() => focused.set(true)}
          onBlur={() => focused.set(false)}
          onSubmit={() => props.submit?.()}
        />
        <If when={!!props.password}>
          <View role="button" class="size-11 items-center justify-center"
            testID="toggle-password" accessibilityLabel={reveal() ? "隐藏密码" : "显示密码"}
            onPress={() => reveal.set(!reveal())}>
            <Icon name={reveal() ? "hidden" : "eye"} />
          </View>
        </If>
        <If when={!!props.save}>
          <View testID="save-server" role="button" class="h-11 justify-center px-3"
            disabled={props.disabled} onPress={() => props.save?.()}>
            <Text class="text-sm font-medium text-ring">保存</Text>
          </View>
        </If>
      </View>
    </View>
  );
}

export function Login(props: {
  server: string;
  saved: string;
  updateServer: (value: string) => void;
  save: () => void;
  insecure: boolean;
  httpBlocked: boolean;
  toggleHttp: () => void;
  username: string;
  updateUser: (name: string) => void;
  submit: (password: string, register: boolean) => Promise<boolean>;
  settings: () => void;
  busy: boolean;
  notice: string;
  clearNotice: () => void;
  online: boolean;
  status: string;
  retry?: () => void;
  sharing: boolean;
  hostPermissions: HostPermissionStatus;
  toggleSharing?: () => void;
  openPermissionSettings: (target: HostPermissionTarget) => void;
  recheckPermissions: () => void;
}) {
  const register = signal(false);
  const password = signal("");
  const wide = () => windowSize().width >= 780;
  const submit = () => {
    if (props.busy || props.httpBlocked) return;
    const submitted = password();
    void props.submit(submitted, register()).then((ok) => {
      if (ok && password() === submitted) password.set("");
    });
  };
  return (
    <Scroll class="flex-1 bg-card mb-[env(safe-area-inset-bottom)]" contentClass={wide() ? "grow flex-row" : "grow"}
      keyboardShouldPersistTaps="handled" keyboardDismissMode="on-drag">
      <View class="relative overflow-hidden bg-[#0d3174] shrink-0"
        style={wide() ? { width: "44%" } : { height: Math.min(240, Math.max(110, windowSize().height * 0.25)) }}>
        <Image src={beacon} fadeDuration={0} class="absolute inset-0 w-full h-full"
          style={{ objectFit: "cover", objectPosition: wide() ? "53% center" : "center 40%" }} />
        <View class={wide() ? "flex-1 p-9 justify-between" : "flex-1 px-6 pt-[env(safe-area-inset-top)]"}>
          <View class={wide() ? "flex-row items-center" : "mt-4 flex-row items-center justify-between"}>
            <Wordmark inverse />
            <If when={!wide()}>
              <IconButton id="open-settings" label="设置" icon="settings" inverse press={props.settings} />
            </If>
          </View>
          <If when={wide()}>
            <View class="gap-2 pb-3">
              <Text class="text-[28px] text-white font-bold">远程连接你的设备</Text>
              <Text class="text-[15px] text-[#d4e6ff]">在两台设备上登录同一账号，即可开始。</Text>
            </View>
          </If>
        </View>
      </View>
      <View class={wide() ? "flex-1 px-9 py-6" : "grow px-6 pt-5"}>
        <If when={wide()}>
          <View class="flex-row justify-end">
            <IconButton id="open-settings" label="设置" icon="settings" press={props.settings} />
          </View>
        </If>
        <View class={wide() ? "grow w-full max-w-[380px] self-center justify-center gap-5"
          : "grow w-full max-w-[380px] self-center justify-center gap-4"}>
          <View class="gap-1.5">
            <Text class="text-[28px] font-bold text-foreground">{register() ? "创建账号" : "登录"}</Text>
            <Text class="text-[14px] text-muted-foreground">
              {register() ? "在下方服务器上注册一个新账号" : "使用你的 Lighthop 服务器和账号"}
            </Text>
          </View>
          <View class="gap-4">
            <Field id="server-address" label="服务器地址" icon="server"
              value={props.server} placeholder="https://server.example.com" disabled={props.busy}
              update={props.updateServer} save={!props.httpBlocked && props.server !== props.saved ? props.save : undefined} />
            <If when={props.httpBlocked}>
              <Notice message="请使用 HTTPS。Android 仅允许本机或模拟器宿主使用 HTTP 调试。" />
            </If>
            <If when={!props.httpBlocked && props.server.trim().startsWith("http://")}>
              <View class="gap-1 rounded-xl bg-muted px-4 pt-3">
                <Text class="text-sm text-foreground">明文 HTTP 会暴露账号和密码，仅限本地调试。</Text>
                <View testID="allow-insecure-http" role="button" class="h-11 flex-row items-center gap-2"
                  disabled={props.busy} onPress={props.toggleHttp}>
                  <Icon name={props.insecure ? "check" : "shield"} size={18} />
                  <Text class="text-sm font-semibold text-foreground">
                    {props.insecure ? "已允许 HTTP 调试" : "允许此地址使用 HTTP"}
                  </Text>
                </View>
              </View>
            </If>
            <Field id="auth-username" label="用户名" icon="user" value={props.username}
              placeholder={register() ? "3–32 位，字母或数字开头和结尾" : "请输入用户名"}
              disabled={props.busy} update={props.updateUser} />
            <Field id="auth-password" label="密码" icon="lock" value={password()}
              password={register() ? "new-password" : "current-password"}
              placeholder={register() ? "至少 8 个字节" : "请输入密码"} disabled={props.busy}
              update={password.set} submit={submit} />
            <If when={!!props.toggleSharing}>
              <View class="gap-2.5">
                <View testID="allow-host" role="button" class="flex-row gap-2 items-center min-h-9"
                  disabled={props.busy} onPress={() => props.toggleSharing?.()}>
                  <View class={props.sharing
                    ? "size-5 bg-primary rounded-md justify-center items-center"
                    : "size-5 border border-input rounded-md"}>
                    <If when={props.sharing}><Icon name="check" size={16} color="#ffffff" /></If>
                  </View>
                  <Text class="flex-1 text-sm text-foreground">允许同一账号的设备远程控制本机</Text>
                </View>
                <If when={props.hostPermissions.hostSupported && !props.hostPermissions.canShareDesktop}>
                  <HostPermissionGuide
                    permissions={props.hostPermissions}
                    disabled={props.busy}
                    surface="login"
                    openSettings={props.openPermissionSettings}
                    recheck={props.recheckPermissions}
                  />
                </If>
              </View>
            </If>
          </View>
          <Notice message={props.notice} />
          <View class="gap-1.5">
            <Action id={register() ? "auth-register" : "auth-login"} icon="arrow"
              label={props.busy ? "请稍候…" : register() ? "注册并登录" : "登录"}
              press={submit} disabled={props.busy || props.httpBlocked} />
            <View class="h-11 flex-row items-center justify-center gap-1.5" testID="switch-auth"
              role="button" disabled={props.busy} onPress={() => {
                register.set(!register());
                password.set("");
                props.clearNotice();
              }}>
              <Text class="text-sm text-muted-foreground">{register() ? "已有账号？" : "还没有账号？"}</Text>
              <Text class="text-sm text-ring font-semibold">{register() ? "返回登录" : "创建账号"}</Text>
            </View>
          </View>
        </View>
        <If when={!props.online || wide()}>
          <If when={!!props.retry}>
            <View testID="connect-core" class="min-h-11 flex-row justify-center items-center gap-2"
              role="button" disabled={props.online || props.busy} onPress={props.retry}>
              <Status live={props.online} text={props.online ? "核心已连接" : props.status} />
              <If when={!props.online && !props.busy}>
                <Text class="text-sm text-ring">重试</Text>
              </If>
            </View>
          </If>
          <If when={!props.retry}>
            <View testID="connect-core" class="min-h-11 flex-row justify-center items-center gap-2">
              <Status live={props.online} text={props.online ? "核心已连接" : props.status} />
            </View>
          </If>
        </If>
      </View>
    </Scroll>
  );
}
