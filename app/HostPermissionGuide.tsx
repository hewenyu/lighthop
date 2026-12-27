import { Text, View } from "nsh";
import { Action } from "./Design";
import type { HostPermissionStatus, HostPermissionTarget } from "./SessionBridge";

export function missingPermissionsSummary(perms: HostPermissionStatus): string {
  if (!perms.screenCaptureOk && !perms.accessibilityOk) {
    return "缺少「屏幕与系统音频录制」和「辅助功能」权限，暂无法被远控";
  }
  if (!perms.screenCaptureOk) {
    return "缺少「屏幕与系统音频录制」权限，暂无法被远控";
  }
  if (!perms.accessibilityOk) {
    return "缺少「辅助功能」权限，暂无法被远控";
  }
  return "";
}

export function permissionActionHint(perms: HostPermissionStatus): string {
  if (!perms.screenCaptureOk || perms.screenCaptureRestartRequired) {
    return "在系统设置中开启「屏幕与系统音频录制」后需退出并重新打开 Lighthop 生效；授权完成后请手动开启远控。";
  }
  return "在系统设置中开启「辅助功能」后返回应用即可检测；授权完成后请手动开启远控。";
}

export function HostPermissionGuide(props: {
  permissions: HostPermissionStatus;
  disabled: boolean;
  surface: "login" | "devices";
  openSettings: (target: HostPermissionTarget) => void;
  recheck: () => void;
}) {
  return (
    <View
      testID="host-permission-guide"
      class={props.surface === "devices"
        ? "rounded-2xl border border-border bg-card p-4 gap-2.5"
        : "rounded-xl bg-muted p-3.5 gap-2.5"}
    >
      <Text class="text-sm font-semibold text-foreground">
        {missingPermissionsSummary(props.permissions)}
      </Text>
      <Text class="text-xs text-muted-foreground">
        {permissionActionHint(props.permissions)}
      </Text>
      <View class="flex-row flex-wrap gap-2">
        <If when={!props.permissions.screenCaptureOk}>
          <Action
            id="open-screen-capture-settings"
            label="打开屏幕录制设置"
            tone="plain"
            disabled={props.disabled}
            press={() => props.openSettings("screen_capture")}
          />
        </If>
        <If when={!props.permissions.accessibilityOk}>
          <Action
            id="open-accessibility-settings"
            label="打开辅助功能设置"
            tone="plain"
            disabled={props.disabled}
            press={() => props.openSettings("accessibility")}
          />
        </If>
        <Action
          id="recheck-permissions"
          label="重新检测"
          tone="plain"
          disabled={props.disabled}
          press={props.recheck}
        />
      </View>
    </View>
  );
}
