# ProxyBridge

ProxyBridge 通过 SSH 反向端口转发，让 Linux 服务器上的程序使用客户端电脑上的 HTTP 代理。远端 Bash 会自动加载当前会话的代理配置。对于已运行的 Codex 和 Antigravity 服务，ProxyBridge 会在连接或重连后检查代理，并按需重启服务。

<img src="docs/preview.png" alt="macOS 上的 ProxyBridge 主窗口，显示 SSH 主机、本机代理、服务器转发端口和流量" width="523">

## 📦&ensp;下载

从 [Releases](https://github.com/ChuanyangMa/ProxyBridge/releases/latest) 下载对应版本。两个平台的发行包均自带 .NET 运行时，本机需安装 OpenSSH 客户端。

| 平台 | 下载 |
| --- | --- |
| Windows x64 | [下载 EXE](https://github.com/ChuanyangMa/ProxyBridge/releases/latest/download/ProxyBridge.exe) |
| Mac（Apple 芯片） | [下载 DMG](https://github.com/ChuanyangMa/ProxyBridge/releases/latest/download/ProxyBridge.macOS-arm64.dmg) |

Mac 版支持 macOS 14 及以上版本，Intel Mac 可[从源码构建](#build)。打开 DMG，把左侧的 ProxyBridge 拖入右侧的「应用程序」即可安装。ProxyBridge 是个人开发的小工具。给 Mac 版做 Apple 公证需要按年支付开发者会员费，所以目前先采用 ad hoc 签名，暂时还没做公证。如果是从本项目的 GitHub 发布页下载的，第一次打开时可能会看到「Apple 无法验证」的提示。先点「完成」，再到「系统设置 → 隐私与安全性」里找到 ProxyBridge，点「仍要打开」。

## 🔌&ensp;建立连接

远端需要 Linux、Bash 4.2+、Python 3.8+、`curl` 和 `awk`。SSH 服务须允许在回环地址（`127.0.0.1`）上建立远程端口转发。普通用户权限即可运行。

1. 在 **SSH 主机** 中选择 SSH 别名或输入主机名，确认远端地址、用户名和端口。用 SSH 密钥登录时，密码留空。
2. 启动本机代理软件，确认 **本机代理** 的地址和端口，例如 `127.0.0.1:7890`。ProxyBridge 启动时会优先读取系统 HTTP/HTTPS 代理设置；若未配置系统代理，Windows 会自动检测常见本地 HTTP/混合代理端口，macOS 会检测 Mesl 的本地端口。手动填写代理地址后再点击「检测代理」，会直接验证当前地址是否可用。使用 PAC 或纯 SOCKS 配置时，需手动指定可用的 HTTP 或混合端口。
3. 点击 **连接**。如果 OpenSSH 提示确认主机密钥，请先向服务器管理员核对指纹。「已连接」表示服务器已通过本次代理访问 `https://example.com/`。

Windows 版会检测本机 OpenSSH 支持的参数。OpenSSH 7.7 可对已信任的主机使用免交互密钥登录。首次确认主机指纹、输入密码或解锁私钥时，请使用 OpenSSH 8.1 或更高版本。如果系统自带的客户端过旧，ProxyBridge 会优先使用已安装在 `%ProgramFiles%\OpenSSH` 的新版客户端。

### 断线恢复

连接成功后，客户端每 10 秒经 SSH 发送一次心跳。即使没有代理流量，正常会话仍会保留。远端连续 60 秒收不到心跳时，会清理本次会话的代理记录并释放独占锁。底层 SSH 连接由系统自行回收，无需修改服务器配置。

遇到临时网络故障时，客户端会按 1、2、4、8、16、30 秒的间隔重试，之后每次等待 30 秒，直至恢复或手动断开。重连会等待自己的旧会话释放锁，重新验证转发并使用新的代理凭据。其他客户端持有的连接不会被接管。首次连接失败、认证失败或主机密钥异常时会显示错误。

升级后请用新版建立一次连接，让远端启用心跳。旧版已建立的连接需由原客户端断开或等待 SSH 自行超时。

在同一账号下打开新的远端 Bash，运行以下命令可检查代理变量并发起一次 HTTPS 请求。`--noproxy ''` 仅对这次请求忽略已有的代理绕过规则。

```sh
test -n "$https_proxy" && curl --noproxy '' -I https://example.com/
```

<a name="build"></a>

## 🛠️&ensp;构建与测试

构建需要 .NET 10 SDK 和 Python 3。在 macOS 上制作 DMG 时，还需在用于构建的 Python 环境中安装 `dmgbuild`。在仓库根目录运行以下命令可生成 Apple Silicon 发行包，输出位于 `dist/`。

```sh
python3 -m pip install dmgbuild
python3 packaging/publish.py --target osx-arm64 --output dist
```

Intel Mac 使用 `--target osx-x64`，Windows x64 使用 `--target win-x64`。可在 macOS 上构建这三个目标。构建 macOS 版本时，脚本在 Mac 上使用 `codesign` 签名并生成 DMG，在其他系统上使用 `rcodesign` 签名并生成 ZIP。

桌面端测试覆盖代理检测、HTTP 转发和 SSH 认证。远端测试覆盖 Bash 配置、会话清理和服务切换，全部远端用例需在 Linux 上运行。

```sh
dotnet run --project checks/engine
python3 -B -m unittest discover -s checks/remote -v
```

安装 Python 的 `paramiko` 后，可在本机运行 `dotnet run --project checks/engine -- checks/engine/fixture.py`。测试使用回环 SSH 服务和临时主机记录，模拟认证、断线与自动重连。可在命令末尾追加要验证的 OpenSSH 客户端绝对路径。

## 📄&ensp;许可证

ProxyBridge 使用 [MIT 许可证](LICENSE)。依赖组件的许可与版权声明见 [ThirdPartyNotices.txt](Assets/ThirdPartyNotices.txt)。
