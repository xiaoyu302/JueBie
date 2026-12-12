# 诀别 · PC 启动器

心动小镇（Heartopia）PC 版注入式启动器：通过 TapTap 启动游戏，启动器负责把模组注入进程，注入成功后自动关闭，游戏目录保持干净。

## 下载

最新版本见 [Releases](https://github.com/xiaoyu302/JueBie/releases/latest)：

- `诀别启动器.exe`：完整版，自带 .NET 运行时，体积约 190 MB
- `诀别.exe`：精简版，约 38 MB，需要系统已装 .NET 6 桌面运行时

单文件 exe，放到哪里都能跑，旁边不需要任何其它文件。

## 使用

1. 双击启动器，确认游戏目录（默认 `D:\TapTap\PC Games\45213`）
2. 点「启动游戏」，等游戏自动起来
3. 游戏内按 `Insert` 打开模组菜单

> 只通过 TapTap 启动，不要直接运行 `xdt.exe`。游戏目录里不会留下 `BepInEx`、`winhttp.dll`、`doorstop_config.ini`、`.doorstop_version`、`dotnet` 等文件。

## 插件

插件目录：`%LocalLow%\诀别\Plugins`，启动器「插件」页签里有一键打开。

## 自动更新

启动器启动时会读本仓库最新的 Release：

- 优先 `https://api.github.com/repos/xiaoyu302/JueBie/releases/latest`
- 被限流或代理挡住时，退回 `https://github.com/xiaoyu302/JueBie/releases/latest` 的跳转地址取版本号

线上版本比本地 `3.5.9` 高时，右下角版本号会变成「已有新版本 vX.X.X，点此查看」，点开即可前往下载页。检查失败不影响启动游戏。

## 版本

当前版本：`3.5.9`
