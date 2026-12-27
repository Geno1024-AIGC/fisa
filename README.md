# fisa — File Instruction Set Architecture

把文件格式当作一套**非图灵完备的指令集架构**来反汇编的网页工具。

`fisa` 像反汇编器拆解机器码那样拆解文件格式：容器层是头部、记录与偏移，压缩层是位域、Huffman 建表、字面量和 LZ77 回溯引用。它不执行指令、不是虚拟机，只做可读、可校验的语法解码。

当前版本支持 **ZIP 容器 + DEFLATE 位流**，并在 `alt.html` 中支持 **JPEG 标记流 + 基线熵码位流**；架构按格式分层，后续可继续接入 PNG、字体等文件格式。

- 在线版：<https://geno1024-aigc.github.io/fisa/>
- 另一版界面（fisa lab）：<https://geno1024-aigc.github.io/fisa/alt.html>
- 仓库：<https://github.com/Geno1024-AIGC/fisa>

## 功能

- **ZIP 容器记录流**：从 EOCD 反向定位中央目录，按文件偏移列出 `LFH`、`EXTRA`、`DATA`、`DD`、`CDFH`、`ZIP64.EOCD`、`ZIP64.LOC`、`EOCD` 以及未解析间隙 `PAD`。
- **ZIP64 与异常结构**：解析 ZIP64 扩展大小/偏移、数据描述符（有无可选签名）、前置数据导致的偏移修正，并报告截断、重叠、不一致等警告。
- **Extra fields 解码**：`0x0001` ZIP64、`0x000a` NTFS、`0x5455` 扩展时间戳、`0x6375`/`0x7075` Unicode 注释与文件名、`0x7875` Unix UID/GID、`0x9901` AES、`0xd935` Android alignment 等。
- **DEFLATE 位流反汇编**：`STORED` / `FIXED` / `DYNAMIC` 块；动态 Huffman 码表建表指令、`LIT`、`MATCH`、`ENDBLOCK` 与错误指令。每条指令标出比特偏移、比特长度、字节范围和字段说明。
- **JPEG 标记流与基线熵码反汇编**（`alt.html`）：按 ITU-T T.81 解析 `SOI` / `APPn` / `COM` / `DQT` / `DHT` / `SOF` / `DRI` / `SOS` / `RSTn` / `EOI` 与原始扫描段，解码 JFIF、Exif、Adobe、量化表与 Huffman 码表；基线扫描反汇编为 `DC`、`AC`、`EOB`、`ZRL`、`RST` 指令，处理 `0xFF00` 字节填充与重启间隔，并报告渐进 / 扩展编码等未解码扫描。
- **输出校验，不执行**：重建解压字节流，与目录中的 CRC-32、未压缩大小比对；`STORED` 条目按原始载荷校验；JPEG 校验标记流与 MCU / 块覆盖。校验通过/失败/未完整解码都有独立状态。
- **两套独立界面**：原版三栏暗/亮色反汇编器（`index.html`）完整保留；新增 `alt.html`（fisa lab）采用浅色纸墨风格、文件字节图谱（Byte Map）、摘要条与编号工作区，自动识别 ZIP / JPEG 并复用同一套解析内核与校验逻辑。
- **纯静态、零运行时依赖**：原生 HTML/CSS/ES Modules，文件只在浏览器内存中解析，不上传服务器。

## 快速开始

要求 Python 3.12+（仅构建/生成样本需要）；直接开发预览不需要 Node，但运行 JS 测试需要 Node 22+。

```bash
# 方式一：开发预览（未注入版本号时界面显示 fisa dev）
python3 -m http.server 8000
# 打开 http://localhost:8000/

# 方式二：构建静态站点到 _site/（离线预览，不上报 build-count）
python3 scripts/build.py --no-bump
python3 -m http.server 8000 --directory _site
```

打开页面后会自动载入内置示例 `demo.zip`，也可以点击「打开 ZIP」或把 `.zip` 文件拖进窗口。示例归档同时包含 `DEFLATE` 条目、`STORED` 条目、UTF-8 文件名、扩展时间戳和归档注释。新版界面位于同站点的 `alt.html`（本地预览为 `http://localhost:8000/alt.html`），通过右上角的「示例」下拉框载入 `demo.zip` / `demo.jpg`，并可按 `FF D8` 魔数自动识别拖入 / 打开的 `.jpg` 文件；两者互不覆盖。

### 快捷键

| 按键 | 作用 |
|---|---|
| `/` | 聚焦左侧条目筛选框 |
| `↑` / `↓` | 在反汇编指令或容器记录中上下移动 |
| `PageUp` / `PageDown` | 每次移动 25 行 |
| `Home` / `End` | 跳到首行 / 末行 |
| `Esc` | 清除所选指令或退出筛选框 |

## 当前支持范围

| 范围 | 支持情况 |
|---|---|
| ZIP 容器 | 普通 ZIP、ZIP64、多条目、归档注释、文件注释、数据描述符、前置数据（偏移基址修正） |
| DEFLATE | `STORED (0)` 与 `DEFLATE (8)` 反汇编；其他方法保留原始载荷并明确标记「暂不支持」 |
| ZIP 加密 / 分卷 | 不加密流；检测到加密标志位时显示原始密文字节与警告；仅支持当前磁盘内可解析的结构 |
| JPEG 标记 | `SOI`、`APP0..15`（JFIF / Exif / Adobe）、`COM`、`DQT`、`DHT`、`SOF0/1/2/…`、`DRI`、`SOS`、`RST0..7`、`EOI` 与未知标记段 |
| JPEG 熵码 | 基线顺序扫描反汇编为 `DC`、`AC`、`EOB`、`ZRL`、`RST`，支持 `0xFF00` 去填充与重启间隔；渐进 / 扩展扫描保留原始熵码字节并给出警告 |
| 资源限制 | 解压输出默认上限 64 MiB；反汇编初始最多 40,000 条指令，界面可继续解码；扫描熵码默认上限 4 MiB；超大归档的条目/记录列表分批渲染 |

每条 DEFLATE / JPEG 指令会展示其占用的比特：DEFLATE 的位读取顺序是 LSB-first，JPEG 的熵码与 Huffman 码均为 MSB-first；两者共用 `src/core/huffman.js` 的规范 Huffman 码构造。Inspector 的 bit grid 按字节内 bit 7 → bit 0 展示，并高亮该指令实际占用的位。

## 项目结构

```text
index.html                  原版页面外壳
styles.css                  原版主题与三栏布局样式
alt.html                    新版 fisa lab 页面外壳
alt.css                     新版纸墨风格与字节图谱样式
favicon.svg                 站点图标
src/
  app.js                    原版界面状态、渲染、交互与校验流程
  alt.js                    新版界面状态、字节图谱、交互与校验流程
  demo-data.js              内置示例 ZIP（由脚本生成）
  demo-jpeg.js              内置示例 JPEG（由脚本生成）
  core/
    bytes.js                字节读取、十六进制/ASCII 预览、编码与时间格式
    bitreader.js            LSB-first 位读取器
    crc32.js                CRC-32
    huffman.js              规范 Huffman 树与固定码表
  formats/
    deflate/disasm.js       DEFLATE 反汇编与输出重建
    jpeg/parser.js          JPEG 标记流与基线熵码反汇编（alt.html）
    zip/parser.js           ZIP 容器解析与记录流
    zip/extras.js           Extra field 解析与解码
scripts/
  gen_samples.py            重新生成 samples/demo.zip、src/demo-data.js、tests/fixtures.js
  stamp.py                  五段版本号与 build-count 上报
  build.py                  构建 _site/ 并注入 src/version.js
tests/
  test-suite.js             JS 核心测试（浏览器/Node 共用）
  node.mjs                  Node 测试入口
  browser.html              浏览器测试页面
  fixtures.js               生成的测试夹具
  test_stamp.py             版本/上报逻辑测试（本地假服务）
.github/workflows/pages.yml GitHub Pages 构建与部署
samples/demo.zip            可直接打开的示例归档
```

### 扩展新格式

核心层（`src/core/`）不依赖 ZIP 或 DEFLATE。新格式的推荐接入方式：

1. 在 `src/formats/<format>/` 下实现解析器/反汇编器，输出与 ZIP 记录或 DEFLATE 指令兼容的扁平记录流（偏移、大小、助记符、操作数、字段列表）。
2. 若格式内嵌压缩位流（例如 PNG 的 IDAT + zlib/DEFLATE），复用 `src/formats/deflate/disasm.js`，不要复制位读取或 Huffman 实现。
3. 在 `src/core/bytes.js` 补充必要的整数/字符串辅助，在 `src/app.js` 接入格式选择与渲染入口。
4. 在 `scripts/gen_samples.py` 和 `tests/test-suite.js` 中加入确定性样本与回归测试。

## 测试

```bash
# Python：版本号与 build-count 上报逻辑（使用本地假服务，不访问外网）
python3 -m unittest discover -s tests -t . -v

# Node：核心与格式测试（DEFLATE 往返、ZIP64、数据描述符、前置数据等）
node tests/node.mjs

# 浏览器测试：启动静态服务器后打开
python3 -m http.server 8000
# http://localhost:8000/tests/browser.html
```

重新生成示例与测试夹具（需要 Python 标准库，输出是确定性的）：

```bash
python3 scripts/gen_samples.py
```

## 构建与版本号

遵循组织规范 `RULES/VERSION.md`：

```text
<major>.<minor>.<env>.<pack>.<sha8>
```

- `major.minor`：功能版本 base，当前为 `0.1`，只在能力面变化时提升。
- `env`：`git rev-list --count HEAD`；仅在取不到 Git 历史时退回 `GITHUB_RUN_NUMBER`，再退回 `0`。
- `sha8`：`git rev-parse --short=8 HEAD`。
- `pack`：来自组织 build-count 服务，模块为 `fisa/web`。

正常打包构建（`python3 scripts/build.py`）会先向 `BUILD_COUNT_URL` 执行一次 `POST /projects/fisa/modules/web/builds`，响应体就是本次 `pack`；**先 POST 再写版本号**。构建成功后版本写入 `_site/src/version.js`，页面底部状态栏显示完整五段版本号。

本地预览或离线排障可显式跳过上报：

```bash
python3 scripts/build.py --no-bump            # pack = 0
python3 scripts/build.py --no-bump --pack 17  # 显式离线值
```

`BUILD_COUNT_URL` 与 `BUILD_COUNT_TOKEN` 优先从环境变量读取，其次读取仓库根目录 `local.properties`（已 gitignore，不得提交）。只有网络层连不上且请求尚未发出时，本地才会把这次记入 `.gradle/build-count/fisa/web.state`，`pack` 取「已知总数 + 待补报数」并在下次联网打包时逐条补报；HTTP 4xx/5xx、缺少凭据、请求发出后响应丢失都会直接失败。`GITHUB_ACTIONS=true` 的 CI 不做本地兜底。

GitHub Actions 的 `Deploy Pages` 工作流检出完整历史（`fetch-depth: 0`），运行 Python 与 Node 测试后，用组织 secrets `BUILD_COUNT_TOKEN` / `BUILD_COUNT_URL` 构建 `_site/` 并部署到 GitHub Pages。

若 build-count 服务临时不可达，可在 Actions 页手动触发 `Deploy Pages` 并显式勾选 `skip_build_count`（等价于 `-Ppack.bump=false`，`pack` 默认 `0`，仅用于离线/排障部署）；`push` 触发的正常部署仍必须成功上报 build-count。服务响应丢失时先用只读 `GET` 核对计数，不要盲目重试。
