<div align="center">
  <h1>UE Key Finder · macOS</h1>
  <p>在 Mac 上扫描 Unreal Engine 游戏的 AES 密钥</p>
  <p><strong>0.4.0 · build 4</strong> · Apple Silicon · macOS 14+</p>
  <p><a href="https://github.com/lliooly/ue-key-finder-mac/releases/latest">下载安装包</a> · <a href="#使用说明">使用说明</a> · <a href="CHANGELOG.md">更新记录</a></p>
</div>

UE Key Finder 是一个 SwiftUI + Rust 编写的 macOS 小工具。自动识别「应用程序」中的《鸣潮》，获取主密钥与动态密钥，并用 PAK 索引逐一验证。其他 UE 应用可通过文件选择器打开，扫描 ARM64 主程序中的静态主密钥。

## 0.4.0 更新

- 简化窗口，使用游戏图标、应用选择菜单和扫描按钮。
- 实时显示扫描日志，结果按资源包名称排列，支持单项和全部复制。
- 支持 FModel AES endpoint JSON 导出，以及向 macOS 社区版 FModel 的已有游戏配置写入密钥。
- 《鸣潮》Mac 国服 3.8.0 实测恢复 1 把主密钥、14 把动态密钥，60 个加密 PAK 索引全部通过校验。

## 安装

需要 **Apple Silicon Mac 和 macOS 14 或更新版本**。

下载 [UE-Key-Finder-mac-0.4.0-arm64.zip](https://github.com/lliooly/ue-key-finder-mac/releases/download/v0.4.0/UE-Key-Finder-mac-0.4.0-arm64.zip)，解压后将 `UE Key Finder.app` 拖进「应用程序」。同页提供独立 `.sha256`、`SHA256SUMS.txt` 和记录源码提交的 `RELEASE-MANIFEST.json`。

安装包使用 ad-hoc 签名。首次启动若被 macOS 拦截，尝试打开一次后，可在「系统设置 → 隐私与安全性」选择「仍要打开」。

## 使用说明

1. 打开应用，菜单初始显示「请选择应用」。选择自动发现的《鸣潮》，或点「选择应用…」打开其他游戏应用／主程序。
2. 点击「扫描」。终端区域实时显示进度，扫描完成后列出资源包、GUID 和 AES key。
3. 点击每行右侧的复制按钮复制密钥，或使用「复制全部」「导出 FModel JSON…」。

### FModel

推荐搭配 [FModel macOS 社区版](https://github.com/arleckk/fmodel-mac/releases/latest) 浏览资产。

- **写入 FModel**。先在 FModel 中创建或选好对应游戏配置，然后退出 FModel，回到本工具点击「写入 FModel」。工具会合并已验证密钥，并在 FModel 配置目录保存原始 `settings.json` 的备份。已有多个匹配配置时优先匹配资源目录，其次匹配当前游戏配置，仍有歧义时在日志报告。
- **导出 FModel JSON**。导出 AES endpoint 使用的 `mainKey` 和 `dynamicKeys` 格式，动态项包含 `guid`、`key`、`name`。当前社区版的 AES 窗口没有本地文件导入入口，可通过 HTTP endpoint 读取导出文件，JSONPath 使用 `$.['mainKey','dynamicKeys']`。在本机使用可直接点「写入 FModel」。

FModel 配置默认位于 `~/Library/Application Support/FModel/settings.json`。

### 适配范围

| 功能 | 支持情况 |
| --- | --- |
| 鸣潮主密钥与动态密钥 | 完整实测覆盖国服 Mac 3.8.0，对应公开更新配置仍需可访问 |
| 其他 UE 游戏静态主密钥 | 支持薄 ARM64 Mach-O 中特定的常量复制指令模式，具体游戏需实测 |
| PAK 索引验证 | 解析标准 v7–12 页尾，使用 AES-256-ECB 解密并比较索引 SHA-1 |
| 资产浏览与导出 | 交由支持对应游戏格式的 FModel 等资产工具完成 |

《鸣潮》在线恢复从安装包识别版本、主密钥及启动器配置参数，再读取该版本的公开 `KeyList` 和 `PakData`。外部数据经过 SHA-1 比较、RSA 公钥恢复及严格填充检查，导出结果仅保留通过 PAK 校验的密钥。

不同版本、发行渠道、灰度配置和自定义容器格式可能需要适配。其他 UE 应用的静态候选值在缺少可验证资源包时标记为「未验证候选」。当前静态扫描尚未覆盖 Universal Mach-O、加密代码页、混淆或运行时生成的密钥。

## 从源码构建

需要 Xcode Command Line Tools、支持 Rust 2024 edition 与 let-chains 的 Rust 工具链，以及 Git。本版本使用 Rust 1.95 和 Swift 6.4 构建。

```sh
git clone https://github.com/lliooly/ue-key-finder-mac.git
cd ue-key-finder-mac
./script/build_and_run.sh
```

脚本会构建 Rust 引擎、编译 SwiftUI 窗口，生成并签名 `dist/UE Key Finder.app` 后启动。只构建可以使用 `./script/build_and_run.sh --build-only`。首次构建需要下载 Cargo.lock 中锁定的依赖。

检查 Rust 核心。

```sh
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
```

### 命令行

编译后的 Rust 引擎位于 `target/release/wuwa-keyfinder`。

```sh
# 自动恢复鸣潮主密钥和外部密钥，并逐包验证
target/release/wuwa-keyfinder recover '/Applications/鸣潮.app' --output keyring.json

# 保存下载数据，供同一客户端版本离线复现
target/release/wuwa-keyfinder recover '/Applications/鸣潮.app' \
  --output keyring.json --save-inputs recovery-inputs

# 使用保存的 KeyList.txt 与 PakData 离线恢复
target/release/wuwa-keyfinder recover '/Applications/鸣潮.app' \
  --inputs recovery-inputs --output keyring-offline.json

# 对其他 ARM64 UE 应用进行静态主密钥扫描
target/release/wuwa-keyfinder static '/Applications/Game.app' --output static-keys.json

# 使用本工具的 keyring.json 验证 PAK 目录
target/release/wuwa-keyfinder verify --pak '/path/to/Paks' --keyring keyring.json
```

命令行 `keyring.json` 是本工具的格式。窗口的「导出 FModel JSON…」会转换成 FModel endpoint 格式。

退出码 `0` 表示成功，`1` 表示输入、格式或运行错误，`2` 表示仍有未解决的加密索引或没有已验证密钥。部分恢复成功时会保留已验证结果，并在日志和 JSON 中记录未解决的资源包。

## 致谢与许可

感谢 [FModel](https://github.com/4sval/FModel)、[FModel macOS 社区版](https://github.com/arleckk/fmodel-mac) 的 UE 资产浏览工具和公开配置实现，以及 [repak](https://github.com/trumank/repak) 的 PAK 格式资料。

原创代码与文档采用 [MIT](LICENSE)。Rust 依赖及许可文本见 [第三方说明](THIRD_PARTY_NOTICES.md)。本项目为社区工具，Unreal Engine、鸣潮及相关商标归各自权利人所有。应用图标通过 macOS 从用户选择的安装包读取。
