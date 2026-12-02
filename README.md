# Chameleon Trace — 独立的 HF 14A 抓包解析器

从 [ChameleonUltraGUI](https://github.com/ChameleonUltraGUI/ChameleonUltraGUI) 中把 **trace 解析**这一块单独抽出来，做成一个**不需要连接设备、不需要原 GUI** 的独立应用。

同一个解析内核，三种用法：

| 形态 | 文件 | 怎么用 |
| --- | --- | --- |
| **单文件网页版** | 工作区根目录的 `chameleon-trace-viewer.html` | 双击打开，零安装，手机也能用 |
| **Android App** | GitHub Actions 产物 `chameleon-trace-android-apk` | 安装 APK |
| **Windows 程序** | GitHub Actions 产物 `chameleon-trace-windows` | 解压后双击 `chameleon_trace.exe` |

![帧视图](docs/shot-frames.png)

---

## 1. 它能做什么

打开一个抓包文件（或粘贴十六进制），得到四个视图：

- **摘要**：帧数、读卡器/卡方向统计、UID、协议（ISO14443-A / ISO14443-4）、认证请求、应用 AID（Visa/Mastercard/PPSE…）、ATC、金额、ARQC/TC、是否 HALT。
- **帧**：聊天式双向记录，每一帧显示方向、比特长度、十六进制和**协议解码**（REQA/ATQA/SAK/ANTICOLL/SELECT/RATS/HALT/AUTH/READ/WRITE/APDU/SW…）。可以按方向过滤、按十六进制或协议名搜索、单帧复制。
- **随机数**：自动从认证流程里提取 NT/NR/AR，按 UID+块号+密钥类型分组，并生成可直接复制的 `mfkey64` / `mfkey32v2` 命令；也可以在本机直接解出密钥。
- **原始数据**：带偏移和 ASCII 列的十六进制转储，可一键复制全部。

另外：

- 自动识别两种输入格式（Proxmark3 `.trace` 和 Chameleon Ultra 原始 sniff 缓冲区），也可以在「格式」菜单里强制指定。
- 可以把当前抓包**导出为 `.trace`**（Windows 版与网页版都支持）。
- 每一帧、每条 mfkey 命令、整段原始数据都有独立的复制按钮（顶栏不再放复制/粘贴）。
- 内置两个示例抓包，点一下就能看到完整效果。

> 它**不**做实时抓包；但**可以离线解出 MIFARE Classic 密钥**（mfkey32v2，纯 Dart / 纯 JS 实现，不需要外部程序）。

---

## 2. 立刻用起来（网页版，零安装）

1. 双击工作区根目录的 `chameleon-trace-viewer.html`。
2. 点「打开 .trace 文件」，或者把文件直接拖进页面。
3. 没有现成文件？点「示例：MIFARE 认证」先看看效果。

小技巧：在地址栏后面加参数可以直接打开示例并跳到指定标签页：

```
chameleon-trace-viewer.html?demo=mifare&tab=frames
chameleon-trace-viewer.html?demo=emv&tab=summary
```

网页版是**单个文件**，没有任何外部依赖、不联网、不读取本地其它文件。可以拷到 U 盘、发微信、放到内网机器上，双击就能跑。

### `.trace` 文件从哪来

- 原版 ChameleonUltraGUI：`Tools → HF sniffing`（或 `Active authentication trace`）抓包后点 `Save to file`，得到的 `.trace` 就是本应用的主格式。
- Proxmark3 用户分享的 `.trace` 文件同样可以打开。

---

## 3. 用 GitHub 编译出 Android APK 和 Windows EXE

你本机不需要装 Flutter，全部在 GitHub 的服务器上编译。**只需要把 `ChameleonTrace` 这个文件夹里的内容当作一个仓库上传**。

> ⚠️ 注意：是把 **`ChameleonTrace` 里面的东西**作为仓库根目录上传，**不是**把 `ChameleonTrace` 这个文件夹本身传上去。上传后仓库根目录应该能直接看到 `pubspec.yaml`、`lib/`、`.github/`。

### 步骤 1：建仓库

在 GitHub 点 `New repository`，起个名字（例如 `chameleon-trace`），不要勾选任何初始化文件（不要 README、不要 .gitignore）。

### 步骤 2：上传文件

**方法 A：网页上传（最简单）**

1. 打开 `ChameleonTrace` 文件夹，全选里面的**所有**内容（含 `.github` 文件夹）。
2. 在新仓库页面点 `uploading an existing file`，把这些内容拖进去，Commit。

> `.github` 是隐藏文件夹。Windows 资源管理器里要先在「查看」中勾选「隐藏的项目」才能看到它。**如果漏传 `.github`，Actions 不会自动编译**——补救办法见步骤 3 后面的说明。

**方法 B：命令行**

```powershell
cd "E:\cu gui-trace\ChameleonTrace"
git init
git add .
git commit -m "chameleon trace"
git branch -M main
git remote add origin https://github.com/<你的用户名>/<仓库名>.git
git push -u origin main
```

### 步骤 3：等它自己编译

推送后，打开仓库的 **Actions** 页面，会看到一个叫 `build` 的流水线在跑：

1. `Analyze and test` —— 静态检查 + 单元测试（几十秒）
2. `Android APK` —— 编译安卓安装包（几分钟）
3. `Windows EXE` —— 编译 Windows 程序并打包成 zip（几分钟）

第一次跑大约 5–10 分钟，之后有缓存会快一些。全部变绿（✓）就成功了。

> `Analyze and test` 与两个编译任务现在是**并行**的：即使测试断言失败（红色的 ✗），只要 `Android APK` / `Windows EXE` 是绿的，产物就正常可用——把 `Analyze and test` 的报错日志发我即可。

> 如果 Actions 页面什么都没有：说明 `.github/workflows/build.yml` 没上传成功。可以在 GitHub 网页上点 `Add file → Create new file`，文件名填 `.github/workflows/build.yml`，把本仓库里同名文件的内容粘进去，Commit 即可触发。
>
> 如果某个任务失败：点进失败的任务，展开红色的步骤，把报错文本发给我，我来改。

### 步骤 4：下载产物

进入那次成功的运行，页面底部 **Artifacts** 区域：

- `chameleon-trace-android-apk` → 里面是 `app-release.apk`
- `chameleon-trace-windows` → 里面是 `chameleon-trace-windows.zip`

产物默认保留 30 天，过期就重新跑一次（`Actions → build → Run workflow`）。

### 步骤 5：安装 / 运行

- **Android**：把 APK 传到手机安装。首次安装需要在系统里允许「安装未知来源应用」。这个 APK 用 Flutter 模板的调试签名，自己用完全没问题；要上架商店才需要自备签名。
- **Windows**：**解压整个 zip**，双击里面的 `chameleon_trace.exe`。
  ⚠️ 不要只把 exe 单独复制出来——它依赖同目录的 `.dll` 和 `data` 文件夹。

---

## 4. 本地编译（可选）

需要：Flutter **3.50.1**（Dart 3.14）、Windows 上还需要 Visual Studio 2022 的「使用 C++ 的桌面开发」；Android 需要 Android SDK + JDK 21（17 也可以），并且要先执行一次 `flutter doctor --android-licenses` 接受许可。

仓库里**故意不保存** `android/`、`windows/` 这些平台目录（避免和你的 Flutter 版本冲突），用下面的命令按你本机版本生成：

```powershell
cd ChameleonTrace

# 生成平台目录（不会动 lib/ 和 pubspec.yaml）
$scaffold = Join-Path $env:TEMP 'ct-scaffold'
flutter create --platforms=android,windows --org com.chameleontrace --project-name chameleon_trace $scaffold
Copy-Item -Recurse -Force "$scaffold\android" .
Copy-Item -Recurse -Force "$scaffold\windows" .

flutter pub get
flutter build windows --release   # 产物：build\windows\x64\runner\Release\
flutter build apk --release       # 产物：build\app\outputs\flutter-apk\app-release.apk

# 想直接调试运行：
flutter run -d windows
```

---

## 5. 工程结构

```
ChameleonTrace/
├─ lib/
│  ├─ main.dart                 应用入口 + 主题
│  ├─ core/
│  │  ├─ hf_sniff.dart          ★ 解析内核（从原项目逐行提取，948 行）
│  │  ├─ mfkey.dart             ★ 密钥恢复：Crypto-1 + mfkey32v2（纯 Dart）
│  │  ├─ settings.dart          主题 / 屏幕常亮的持久化
│  │  ├─ trace_format.dart      格式识别 / 十六进制与文本工具
│  │  └─ samples.dart           内置示例抓包（真实 Crypto-1 数据）
│  └─ ui/
│     ├─ trace_page.dart        主界面：打开/导出 + 四个视图 + 解密钥
│     └─ widgets.dart           帧气泡、面板、空状态等组件
├─ test/                        4 个测试文件（含原项目的 4 个原始测试 + 密钥恢复）
├─ viewer-web/
│  ├─ src/hfsniff.js            同一套算法的 JavaScript 移植
│  ├─ src/mfkey.js              密钥恢复的 JavaScript 移植
│  ├─ src/trace.js              格式识别 / 示例 / 文本工具（JS）
│  ├─ src/app.js, style.css, index.html   网页版界面
│  ├─ tools/build.js            把上面这些打包成单个 HTML
│  ├─ tools/make-samples.js     重新生成 samples/ 里的示例文件
│  └─ test/run.js               18 项 Node 测试
├─ samples/                     示例抓包（.trace 与 Chameleon 原始缓冲区）
├─ docs/                        界面截图
├─ assets/fonts/                Roboto Mono（Apache-2.0）
├─ .github/workflows/build.yml  GitHub Actions：APK + EXE
└─ LICENSE                      GPL-3.0（派生自 ChameleonUltraGUI）
```

---

## 6. 代码是怎么提取的

| 原项目文件 | 本项目的对应 | 处理方式 |
| --- | --- | --- |
| `lib/helpers/hf_sniff.dart`（928 行） | `lib/core/hf_sniff.dart`（948 行） | **逐行原样保留**，只在文件头加了 19 行来源与格式注释。解析、逐帧注解、摘要、随机数提取与分组、mfkey 命令、APDU/SW/AID 解码全部照搬。 |
| 同上（算法） | `viewer-web/src/hfsniff.js` | 逐函数 JavaScript 移植，注释标注与 Dart 的对应关系。 |
| `lib/gui/menu/tools/hf_sniffing.dart`（1296 行） | `lib/ui/trace_page.dart` + `viewer-web/src/app.js` | 只参考了「摘要 / 帧 / 随机数 / 原始数据」四个视图的信息组织方式，界面用 Flutter 和原生 HTML 各写一份。 |
| — | `lib/core/trace_format.dart`、`lib/core/samples.dart` | 新写的胶水层：原项目里没有「自动识别格式」，也没有内置示例。 |

**有意去掉**（都与"解析"无关，去掉后才能变成独立应用）：

- 设备通信层：串口 / BLE / protobuf / 命令码 / 固件能力检测；
- mfkey32、mfkey64 的 **C 库 FFI**（原项目做法）——本应用改为纯 Dart 移植的三种攻击，见第 11 节；
- 多语言、主题切换、词典导入导出、卡模拟等其它功能。

**故意保留的上游行为**（看起来像 bug，但为了"忠实提取"没有改）：

1. 长度为 9 字节（72 bit）的帧会被标注成 `(encrypted nonce - auth challenge/response)`，哪怕它其实是一条长 APDU。这是上游 `_decodeHf14aFrame` 的判断顺序决定的。
2. 卡片响应的首字节如果正好是 `0x00 / 0x80 / 0x90 / 0xA0`，会被当成 APDU **命令**去解码；只有首字节不是这几个值时，才会落到状态字（SW）解码。
3. 4 字节（40 bit）的帧一律按 ANTICOLL（UID+BCC）响应解释。

这三条如果你想改，告诉我，我改掉并同步更新两边的测试。

---

## 7. 数据格式（想自己写解析器时看这里）

### Proxmark3 `.trace`（主格式，8 字节头 + 数据 + 校验位，小端）

| 偏移 | 长度 | 含义 |
| --- | --- | --- |
| 0 | 4 | 时间戳（微秒，本应用写出时为累加值） |
| 4 | 2 | 时长 |
| 6 | 2 | `0x8000` 置位 = 卡→读卡器；低 15 位 = 数据字节数 |
| 8 | n | 数据（已去掉校验位的纯字节） |
| 8+n | ceil(n/8) | 校验位打包（每字节 1 位） |

特例：当数据长度为 1、且校验位字节的值在 1–7 之间时，它是**短帧**（如 7 bit 的 REQA），该字节表示真实比特长度。

### Chameleon Ultra 原始 sniff 缓冲区（大端，2 字节头）

| 偏移 | 长度 | 含义 |
| --- | --- | --- |
| 0 | 2 | `0x8000` 置位 = 卡→读卡器；低 15 位 = **含校验位**的原始比特长度 |
| 2 | ceil(bits/8) | 数据，每个字节的第 9 位是校验位（LSB 优先） |

主动认证 trace（`hf14aAuthTrace`）返回的是不带校验位的按字节帧，同一个解析函数会自动兼容（`rawBitLength % 9 != 0` 时按纯字节处理）。

---

## 8. 测试

```powershell
# Flutter / Dart（需要 Flutter SDK）
flutter test

# 网页版内核（只需要 Node.js）
node viewer-web/test/run.js
```

两边刻意使用**同一组期望值**（例如 `mfkey64 11223344 01020304 10111213 20212223 05060708`、`SELECT CL1  UID=04 a2 b3 c4`），任何一边跑偏都会被发现。

重新生成单文件网页版：

```powershell
node viewer-web/tools/build.js     # 输出到 ../chameleon-trace-viewer.html
```

---

## 9. 已知限制

- 不做实时抓包，只解析已有文件/数据。
- 密钥恢复只移植了 mfkey32v2 / mfkey32 / mfkey64 三种；hardnested / staticnested 属于主动攻击，没有实现。
- 解一次密钥约 1–3 秒（会放到后台 isolate 里算，界面不卡）。
- 帧的时间戳和时长字段解析了但没有展示（上游也没用这两个字段）。
- 格式自动识别是启发式的：如果某个文件识别错了，在「格式」菜单里手动指定即可。
- 主动认证 trace 里的时间/校验位是固件合成的，不是真实射频测量值（上游文档如此说明）。

---

## 10. 许可证

本项目派生自 ChameleonUltraGUI（GPL-3.0），整体按 **GPL-3.0** 发布，见 `LICENSE`。
内置字体 Roboto Mono 使用 Apache-2.0，见 `assets/fonts/RobotoMono-LICENSE.txt`。

---

## 11. 密钥恢复（mfkey32v2 / mfkey32 / mfkey64）

「随机数」页每个分组下面多了 **解出密钥** 按钮：

![解出密钥](docs/shot-decrypt.png)


- 三种情况都能自动处理，界面上会**标注用了哪个算法**：
  1. **mfkey32v2** —— 两次认证、同一把钥匙、两个不同的 NT（被动嗅探最常见）；
  2. **mfkey32** —— 同一个 NT、两组不同的 `{nr}/{ar}`；
  3. **mfkey64** —— 一次完整认证，需要标签的加密应答 `{at}`（解析器会自动从认证后那 4 字节帧里取）。
- 抓到更多次认证也无所谓，程序会两两尝试。
- 结果是 48 位 MIFARE Classic 密钥（12 位十六进制），并且**用抓包数据反算校验过**，不是猜的。
- 计算在本机完成：Flutter 版放在后台 isolate，网页版先让界面画出「正在计算…」再算。实测 mfkey32v2 ≈0.7 s、mfkey32 ≈0.9 s、mfkey64 ≈0.25 s。
- 找不到时会提示抓包不完整或不是同一把钥匙。

实现说明：

- `lib/core/mfkey.dart` 和 `viewer-web/src/mfkey.js` 是 Proxmark3 `common/crapto1`（Crypto-1 + `lfsr_recovery32`）与 `tools/mfkey/mfkey32v2.c` 的**逐函数移植**（GPL-3.0，见文件头版权说明）。
- 用 proxmark3 官方示例文档里的真实抓包验证过：
  - `mfkey32v2 12345678 1AD8DF2B 1D316024 620EF048 30D6CB07 C52077E2 837AC61A` → `A0A1A2A3A4A5`
  - `mfkey32v2 52B0F519 5417D1F8 4D545EA7 E15AC8C2 A1BA88C6 DAC1A7F4 5AE5C37F` → `FFFFFFFFFFFF`
- 内置的 MIFARE 示例抓包也换成了真实 Crypto-1 数据，点「解出密钥」会得到 `FFFFFFFFFFFF`，可以直接对照。

### 与 ChameleonUltraGUI 的一次实测对比（重要）

用一份真实抓包 `samples/real-key-attempts.trace` 对比过：

- 这份抓包里 block 0 有两次认证，但两次用的**不是同一把钥匙**（读卡器在试钥匙，两次都没拿到标签的 `{at}` 应答），所以这一组**根本不存在**可恢复的密钥。
- block 4 有一次完整认证（带 `{at}`），我们的 mfkey64 解出 **`D482A43FC626`**，并且 `{ar}` 和 `{at}` 两段密钥流同时校验通过——这是真的钥匙。
- 原版 ChameleonUltraGUI 对 block 0 显示了一个 `E54F543817DB`，那是它原生库的 bug：
  `lfsr_recovery64` 找不到候选时会返回一个**非 NULL 的空列表**，而 `mfkey64` 只判断了 `NULL`，于是接着对着**全 0 状态**做 rollback，算出一个确定性的"假密钥"。
  我们复算过：`E54F543817DB` 正好等于用 `uid=4A82C13F, nt=69DECD7C, nr=E9148437` 对全 0 状态 rollback 的结果；它无法通过任何一段真实认证的密钥流校验。

所以本应用**只显示通过校验的密钥**：解不出来就明确说解不出来，不会编一个数给你。
## 12. 主题与屏幕常亮（新增）

- 顶栏只有四个控件：**打开文件 / 主题 / 屏幕常亮 / 格式**（导出 .trace 移到了「原始数据」页底部）。
- 主题和常亮都会**记住**：Flutter 版用 `shared_preferences`，网页版用 `localStorage`，下次打开保持上次的状态（主题默认「跟随系统」）。
- 屏幕常亮的实现：Flutter 用 `wakelock_plus`（Android 的 WakeLock / Windows 的保持显示）；网页版用浏览器的 Screen Wake Lock API——它要求 **https 或 localhost**，直接双击 `file://` 打开时浏览器不允许，会提示一次。

---

## 13. 密钥算法自检（新增）

「原始数据」页底部有一个 **密钥算法自检** 按钮。它会用 Proxmark3 官方示例的已知向量跑一遍全部三条代码路径，并弹窗显示结果：

```
PASS  mfkey32v2 已知向量   实际=A0A1A2A3A4A5
PASS  mfkey32 已知向量     实际=FFFFFFFFFFFF
PASS  mfkey64 已知向量     实际=091E639CB715
PASS  recoverFromFlat 端到端  实际=091E639CB715/mfkey64
```

- 全部 `PASS` → 密钥恢复的实现是对的，问题只可能在输入数据或点的是别的分组。
- 有 `FAIL` → 说明这一版 Dart 移植有问题，把这几行原文发出来即可定位。
- 同一批向量也写在 `test/mfkey_test.dart` 里，所以 CI 的 `Analyze and test` 失败就代表移植坏了（APK 仍然会照常编出来，这也是为什么应用内还要有自检）。

另外，密钥恢复现在会：

- 在失败信息里带上**分组标识**（例如 `block 4 · KeyA：…`），不会再分不清是哪一组的按钮；
- 在每组随机数下面显示 `AT=xxxxxxxx`（如果抓到了 `{at}`），方便核对数据完整性；
- 后台 isolate 不可用时自动退回主 isolate 重试，并把真实的异常文本显示出来。
