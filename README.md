# ProxyBridge

ProxyBridge 通过 SSH 反向端口转发，让远端 Linux 程序使用开发机上的 HTTP 代理。远端 Bash 会自动加载当前会话的代理配置。对于已运行的 Codex 和 Antigravity 服务，ProxyBridge 会在连接或重连后检查代理，并按需重启服务。

<img src="docs/preview.png" alt="macOS 上的 ProxyBridge 主窗口，显示 SSH 主机、本机代理、服务器转发端口和流量" width="520">

## 📦 下载

从 [Releases](https://github.com/ChuanyangMa/ProxyBridge/releases/latest) 下载对应版本。两个平台的发行包均自带 .NET 运行时，本机需安装 OpenSSH 客户端。

| 平台 | 下载文件 | 使用方式 |
| --- | --- | --- |
| Windows x64 | [ProxyBridge.exe](https://github.com/ChuanyangMa/ProxyBridge/releases/latest/download/ProxyBridge.exe) | 直接运行 |
| macOS 14 及以上 · Apple Silicon | [ProxyBridge.macOS-arm64.dmg](https://github.com/ChuanyangMa/ProxyBridge/releases/latest/download/ProxyBridge.macOS-arm64.dmg) | 打开磁盘映像，将 `ProxyBridge.app` 拖入「应用程序」 |

macOS 应用采用 ad hoc 签名。Intel Mac 可[从源码构建](#build)。

## 🔌 建立连接

远端需要 Linux、Bash 4.2+、Python 3.8+、`curl` 和 `awk`。SSH 服务须允许在回环地址（`127.0.0.1`）上建立远程端口转发。普通用户权限即可运行。

1. 在 **SSH 主机** 中选择 SSH 别名或输入主机名，确认远端地址、用户名和端口。使用 SSH 密钥登录时，密码栏留空。
2. 启动本机代理软件，确认 **本机代理** 的地址和端口，例如 `127.0.0.1:7890`。ProxyBridge 启动时读取系统 HTTP/HTTPS 代理设置，也可点击「检测代理」重新检测。使用 PAC 或纯 SOCKS 配置时，需手动指定可用的 HTTP 或混合端口。macOS 上未配置系统代理时，程序还会检测 Mesl 的端口。
3. 点击 **连接**。如果 OpenSSH 提示确认主机密钥，请先向服务器管理员核对指纹。「已连接」表示服务器已通过本次代理访问 `https://example.com/`。

在同一账号下打开新的远端 Bash，运行以下命令可检查代理变量并发起一次 HTTPS 请求。`--noproxy ''` 仅对这次请求忽略已有的代理绕过规则。

```sh
test -n "$https_proxy" && curl --noproxy '' -I https://example.com/
```

## 🔄 Codex 与 Antigravity

服务进程在启动时继承环境变量。隧道就绪后，ProxyBridge 在后台检查当前远端账号下的服务，仅在其代理配置与当前会话不一致时尝试重启。

- **Codex** 的 `app-server` 仅在确认空闲后重启。若服务持续繁忙，最多等待约 10 分钟。无法确认状态时跳过本次切换。
- **Antigravity** 的远端 Hub（SSH 模式）在进程身份核验通过后直接重启。ProxyBridge 随后核验新进程的代理配置。**正在运行的任务和内置终端可能中断。**

自动重启需要远端 Python 3.9+ 及 Linux 内核的 `pidfd` 支持。本机的 Codex 和 Antigravity 可以保持关闭。

## ⚙️ 会话与远端配置

每条隧道使用独立的代理凭据，由 SSH 在服务器的 `127.0.0.1` 上分配端口。同一远端账号同时支持一条连接。已建立的连接遇到可恢复的故障时，最多连续重试 5 次。窗口中的 ↑ 和 ↓ 分别统计服务器经隧道发送和接收的字节数，重连后继续累计。

首次连接时，ProxyBridge 在远端 `~/.bashrc` 和必要的 Bash 登录文件中加入带有 `# ProxyBridge` 标记的加载行。它将会话状态和配置保存在 `~/.config/proxybridge/` 下。

| 文件 | 用途 |
| --- | --- |
| `shell.sh` | 加载当前会话的代理环境变量。已加载此脚本的交互式 Bash 会在下次显示提示符时同步代理。 |
| `active` | 保存当前会话的代理地址和凭据，权限为 `0600`。正常断开时删除，Bash 随后恢复原有代理环境。 |
| `backups/` | 保存首次修改前已有的 Bash 启动文件。 |

要移除远端配置，先断开连接，再从 Bash 启动文件中移除带有 `# ProxyBridge` 标记的行。确认所需备份已保留后，可删除 `~/.config/proxybridge/`。

<a name="build"></a>

## 🛠️ 构建与测试

构建需要 .NET 10 SDK 和 Python 3。在仓库根目录执行以下命令，即可将 Apple Silicon 发行包写入 `dist/`。

```sh
python3 packaging/publish.py --target osx-arm64 --output dist
```

Intel Mac 使用 `--target osx-x64`，Windows x64 使用 `--target win-x64`。可在 macOS 上构建这三个目标。构建 macOS 版本时，脚本在 Mac 上使用 `codesign` 签名并生成 DMG，在其他系统上使用 `rcodesign` 签名并生成 ZIP。

桌面端测试覆盖代理检测、HTTP 转发和 SSH 认证。远端测试覆盖 Bash 配置、会话清理和服务切换，全部远端用例需在 Linux 上运行。

```sh
dotnet run --project checks/engine
python3 -B -m unittest discover -s checks/remote -v
```

## 📄 许可证

ProxyBridge 使用 [MIT 许可证](LICENSE)。依赖组件的许可与版权声明见 [ThirdPartyNotices.txt](Assets/ThirdPartyNotices.txt)。
