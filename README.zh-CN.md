# harmony-security

> HarmonyOS NEXT 安全扫描器 —— 在 ArkTS / ArkBytecode 应用中查找、验证、修复漏洞。

[![CI](https://github.com/aznikline/harmony-security/actions/workflows/ci.yml/badge.svg)](https://github.com/aznikline/harmony-security/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/@wizout/harmony-security.svg)](https://www.npmjs.com/package/@wizout/harmony-security)
[![license](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE)

[English](./README.md) | 简体中文

**在 HarmonyOS NEXT(鸿蒙)应用中查找、验证、修复安全漏洞的 CLI 与 TypeScript SDK。** 面向 ArkTS / ArkBytecode(`.abc`)。

`harmony-security` 是一个**编排器**:它驱动 [harmonyos-reverse-skill](https://github.com/aznikline/harmonyos-reverse-skill) 的反编译流水线,在产物上跑确定性规则引擎,可选地用 LLM 验证候选并生成/应用补丁,再校验扫描 Contract——产出可被 CI/IDE 消费的 SARIF。它把编排器模式特化到 HarmonyOS 域:这里没有成熟的 jadx 等价物、通用 LLM 对 ArkBytecode 知识弱,所以由确定性规则承载高置信 finding,LLM 只负责压制误报与写补丁。

> **旧版基于 AOSP 的 HarmonyOS**(Java/Kotlin → DEX,API < 10)请用 Android 工具(jadx),本工具的 ArkBytecode 工具链不适用。

---

## 工作原理

```
scan <hap|app|abc|ets目录>
  │
  ├─ 反编译流水线 (abcde + dayu)             → 结构化产物
  │   ├─ fingerprint        — abc vs dex 路由 + 加密 ABC 检测门
  │   ├─ unpack             — module.json, ets/*.abc, libs/*.so
  │   ├─ string-sweep       — URL / 加密 / 鉴权 / JSON 标记
  │   ├─ dump-classes       — 类枚举
  │   ├─ xref (v0.2)        — sink 调用者交叉引用(source→sink 证据)
  │   └─ abc-inspect (v0.2) — PANDA magic + 版本 + 结构有效性
  ├─ 规则引擎 (6 族)                         → 候选 finding(带证据)
  ├─ LLM 验证(可选)                         → confirmed / 误报 / 需运行时
  ├─ LLM 补丁(源码目标)                      → diff → git apply → 构建校验 → FAIL_TO_PASS → 回滚
  └─ Contract 校验                                 → manifest / findings / coverage / SARIF
```

### 规则族

| 族 | 检测 |
|---|---|
| `HMOS-CRYPTO-*` | 硬编码密钥/IV、ECB、弱哈希用于签名、缺 HMAC |
| `HMOS-WEBVIEW-*` | `runJavaScript` 注入未净化数据、敏感 jsBridge 方法 |
| `HMOS-PERMS-*` | 危险权限、相对声明 ability 越权 |
| `HMOS-STOR-*` | preferences/文件明文存敏感数据、日志泄密 |
| `HMOS-NET-*` | 明文 HTTP、关闭 TLS 校验、缺证书锁定 |
| `HMOS-INTENT-*` | 导出 ability 无权限守护、隐式 intent 携敏感数据 |

规则是确定性的,基于反编译产物(类、方法 pcode、字符串命中、xref 调用者)工作。webview 规则**流感知**:用 xref 确认 sink 有真实调用者(`callarg*`/`callthis*`),仅有 `definefunc` 引用时降为 medium 置信——在没有完整污点层的情况下做轻量 source→sink 检查。

---

## 快速开始

### 前置依赖

- **Node.js** ≥ 22.13(支持 24.x / 26.x)
- **Python** ≥ 3.10(dayu)
- **JDK 17**(abcde)
- harmonyos 工具链:[abcde](https://github.com/Yricky/abcde) + [dayu](https://github.com/hx1997/dayu),构建在同一根目录下
- (可选)`ark_disasm`(OpenHarmony SDK)——启用 dayu pcode 反编译与基于 Panda Assembly 的 xref
- (可选,用于 LLM 验证/补丁)任一 OpenAI 兼容 Chat Completions 端点的 API key

#### 一次性构建工具链

```bash
export TOOLCHAIN_ROOT=~/harmonyos-tools
mkdir -p "$TOOLCHAIN_ROOT" && cd "$TOOLCHAIN_ROOT"

# JDK 17(abcde 要求 17+)
brew install openjdk@17
export JAVA_HOME=/opt/homebrew/opt/openjdk@17   # 按你的平台调整

# abcde — ArkBytecode 反汇编/反编译 + HAP 浏览器(Kotlin/JVM)
git clone --depth 1 https://github.com/Yricky/abcde.git
cd abcde && ./gradlew :abcdecoder:packageReleaseUberJarForCurrentOS --no-daemon && cd ..

# dayu — ArkBytecode 解析/反编译(Python)
git clone --depth 1 https://github.com/hx1997/dayu.git
python3 -m venv .venv && .venv/bin/pip install -r dayu/requirements.txt
```

`ark_disasm`、`hdc` 与平台差异见 [harmonyos-reverse-skill 安装指南](https://github.com/aznikline/harmonyos-reverse-skill)。

### 安装 + 扫描

```bash
npm install @wizout/harmony-security

# 纯规则模式(无 LLM、无补丁)——最快,完全离线
npx harmony-security scan app.hap --no-llm

# 全模式:规则引擎 + LLM 验证 + 补丁(源码目标)
export HARMONY_SECURITY_LLM_KEY=...        # 你的 provider 的 API key
export HARMONY_SECURITY_LLM_BASE=https://your-provider.example.com/v1
npx harmony-security scan app.hap --model 你的模型 --effort high

# 扫描源码目录(白盒;补丁应用到工作树)
npx harmony-security scan ./my-arkts-project --failure-severity high
```

把 SDK 指向你的工具链(默认根目录下会自动探测):

```bash
export HARMONYOS_TOOLCHAIN_ROOT=~/harmonyos-tools
```

### TypeScript SDK

```ts
import { HarmonySecurity } from "@wizout/harmony-security";

const security = new HarmonySecurity({
  model: "你的模型",          // 空或省略 + 无 key → 纯规则模式
});
const result = await security.run("app.hap", {
  target: "app.hap",
  mode: "standard",
  auth: "auto",
  onProgress: (phase, detail) => console.log(`[${phase}] ${detail}`),
});

console.log(result.reportPath);   // .../report.md
console.log(result.sarifPath);    // .../exports/results.sarif
await security.close();
```

---

## 命令

```
scan <路径>                     扫描 .hap/.app/.abc 或源码目录。
preflight <路径>                干跑:校验目标 + 认证,不实际扫描。
validate <扫描目录>             对已存在的扫描目录重跑契约校验。
scans list                      列出最近扫描(来自持久状态)。
scans show <scan-id>            按 scan-id 查看扫描摘要。
findings show <id>              按指纹 id 查看单条 finding。
findings dismiss <id> [理由]   持久化 dismiss 一条 finding(重扫跳过 LLM)。
findings undismiss <id>        撤销 dismiss。
findings list                   列出已 dismiss 的 finding。
info                            显示工具链 + 版本元数据。
login / logout                  配置 ambient LLM 认证。
completions <shell>             输出 shell 补全(bash/zsh)。
```

### 误报处置

dismiss 流程持久且跨扫描:被 dismiss 的 finding(按其 SHA-256 指纹)在后续每次扫描中跳过——不付 LLM 成本、CI 不重复报告。用户 dismiss 在 SARIF 中以 `accepted`(人工确认)呈现,区别于 LLM 判定的误报(`underReview`,模型裁定,不能自动灭活真漏洞)。

```
harmony-security scan app.hap --no-llm
harmony-security scans list                         # 找 scan-id
harmony-security scans show <scan-id>               # 看 severity 分布
harmony-security findings show <finding-id>         # dismiss 前先看详情
harmony-security findings dismiss <finding-id> "文档 URL,不是真密钥"
# 下次扫描:该 finding 自动抑制,不调 LLM
```

### 扫描选项

| 标志 | 用途 |
|---|---|
| `--model <id>` | 验证 + 补丁用的 LLM 模型(设为你的 provider 的模型) |
| `--effort <level>` | 推理强度:low \| medium \| high |
| `--auth <mode>` | auto \| api-key \| none |
| `--mode <scan-mode>` | standard \| deep |
| `--no-llm` | 纯规则模式(跳过 LLM 验证/补丁) |
| `--output-dir <path>` | 覆盖扫描输出目录(默认:`~/.harmony-security/state/scans/…`,持久) |
| `--max-cost-usd <n>` | LLM 成本上限 |
| `--failure-severity <s>` | 在此级别及以下使扫描失败:critical \| high \| medium \| low |
| `--archive-existing` | 归档已有输出目录内容 |

### 环境变量

| 变量 | 用途 |
|---|---|
| `HARMONY_SECURITY_LLM_KEY`(首选)——或 `OPENAI_API_KEY`(兼容) | LLM API key(仅存内存,绝不持久化) |
| `HARMONY_SECURITY_LLM_BASE` | LLM base URL(你的 provider 的 OpenAI 兼容端点) |
| `HARMONY_SECURITY_STATE_DIR` | 覆盖扫描状态目录 |
| `HARMONYOS_TOOLCHAIN_ROOT` | 覆盖 abcde/dayu 工具链根目录 |
| `HARMONYOS_SKILL_ROOT` | 覆盖 harmonyos-reverse-skill 仓库根目录 |
| `HARMONY_SECURITY_TRUST_SKILL_DEV` | 跳过 skill 脚本完整性校验(仅本地开发) |

---

## Output Contract

每次扫描写入一个私有扫描目录:

```
<扫描目录>/
├── scan-manifest.json    # 目标、模式、producer、工具链
├── findings.json         # confirmed + 误报 finding(SHA-256 指纹)
├── coverage.json         # 处理了哪些文件
├── report.md             # 人读报告
├── exports/results.sarif # SARIF 2.1.0(CI/IDE 可消费)
├── decompile/            # 流水线产物
├── triage/triage-cache.json # LLM 裁决缓存(指纹为键)
└── patches/*.diff        # 应用的补丁(源码目标)
```

**finding 经 SHA-256 指纹**计算自 `(ruleId, location, evidence)`。Contract 校验器拒绝任何指纹不匹配、跨文档 scanId 不一致、或文件含 symlink/路径穿越的扫描——被篡改、截断或伪造的扫描无法被当作完成。

SARIF 输出携带稳定的 `primaryLocationLineHash` 指纹(供 GitHub Code Scanning 跨运行去重)、填充的 `fixes`(来自已应用补丁)、规则 `properties`(security-severity/precision/tags),以及 LLM 误报裁决的 `suppressions`(标记为 `underReview` 而非 `accepted`——LLM 裁决不等于人工驳回)。

---

## 补丁安全

补丁仅应用到**源码目标**(`.ets`)。应用流水线是纵深防御:

1. **检查点**——动树前先 `git stash create+store` 快照,失败补丁绝不丢弃你未提交的工作。
2. **漂移级联**应用:clean → `--3way --recount` → 已应用 no-op → `old_str` 唯一性守卫。
3. **构建校验**——无项目 verifier(tsc/hvigorw/pnpm/npm)时拒绝补丁,而非乐观接受。
4. **FAIL_TO_PASS 门**——重跑源发规则,确认 finding 已消失且无新同规则 finding 引入。无源码→字节码重跑能力时诚实跳过(附原因)。
5. **逐补丁回滚**——只动被 patch 的文件,绝不裸 `git restore .`。

二进制(`.hap`/`.abc`)目标只收到 ArkTS 伪代码的**修复建议**,绝不自动修改(Contract 禁止改二进制)。

---

## 安全模型

见 [`SECURITY.md`](./SECURITY.md)。要点:

- 工具在你本地 OS 账户下运行。只扫**受信**包/仓库。
- 不提供共享账户的任务/仓库间 OS 级隔离。用[容器运行时](./docker/)或独立账户隔离。
- `trusted-executable` 按**文件系统位置**解析工具链二进制,非密码学签名——防的是被扫树内的 PATH 注入,不防受信目录被写入恶意二进制。
- **skill 脚本完整性**:harmonyos-reverse-skill 脚本由 SHA-256 清单 pin,每次 spawn 前校验,被篡改的脚本无法伪造喂给规则的产物。(`HARMONY_SECURITY_TRUST_SKILL_DEV=1` 跳过,供本地开发。)
- LLM 凭据仅存内存——绝不落盘、不入 argv、不记日志。
- LLM 输出是建议性的;规则 + Contract 校验门控每个 finding。

---

## Limitations

- **ArkBytecode 无成熟 jadx 等价物。** dayu 是部分反编译器，pcode 可能含 `goto`/伪函数。用 abcde 反汇编交叉核对。
- **`ark_disasm` 不打包。** dayu pcode 反编译和 xref 需来自 `ark_disasm` 的 Panda Assembly（`.pa`）；无则回退到 abcde 反汇编 + 字符串扫描（对加密/端点仍是高信号）。
- **加密 ABC。** AppGallery 代码保护的 `.abc`（PANDA magic 不匹配）在 Phase 0 被检测并阻断——abcde/dayu 无法解析。需取非 AppGallery / OpenHarmony 构建，或从设备内存 dump。**能通过 AppGallery 审核不代表没有漏洞**——加密分发和代码安全是两个独立问题。
- **规则引擎读的是字符串，不是执行路径。** 常量 `"aes-128-ecb"` 出现在 capabilities JSON 中会触发 `HMOS-CRYPTO-002`，但应用未必真的构造了 ECB 模式的 Cipher。引擎报告的是代码*引用*了什么，不一定是代码*执行*了什么。需配合 `.pa` + xref 交叉验证。
- **混合架构盲区。** 使用 Cangjie、React Native 或 Flutter 的应用将业务逻辑放在原生 `.so` 中，ABC 分析不可见。工具只能看到 ArkTS / ArkBytecode 层——大型应用（如携程）的安全相关代码可能只有不到 10% 在 ABC 中。
- **xref 是文本 grep，不是数据流。** 交叉引用工具在 Panda Assembly 上做 `grep` 匹配——能找到调用点，但不能追踪污点传播。Source→sink 链路是近似的，不是证明的。
- **动态分析需手动。** `hdc`/`hilog` 确认不在自动扫描范围。

---

## 真实案例分析：携程（Ctrip）HAP

为了展示工具的能与不能，我们分析了 **Ctrip V8.94.4**——一个 215MB 的旅行 App HAP，采用混合架构（ArkTS + Cangjie + React Native + Flutter）。

### 目标包概况

| 属性 | 值 |
|------|-----|
| 包名 | `com.ctrip.harmonynext` |
| 构建模式 | `debug`（代码保护**未启用**） |
| ABC 体积 | 50 MB（1 个文件：`ets/modules.abc`） |
| Native 代码 | 183 个 `.so` 文件（arm64-v8a） |
| 使用框架 | Cangjie 标准库、React Native（`librnoh_*.so`）、Flutter（`libflutter.so`） |
| SourceMap | 9 MB `ets/sourceMaps.map`（debug 构建） |
| ARC 版本 | `ark12.0.6.0` |

### 扫描发现

#### 仅有 string-sweep（无 `.pa`）

| 规则 | 发现 | 真实风险判定 |
|------|------|------------|
| `HMOS-CRYPTO-001` | miniProgram URL 中包含硬编码敏感参数 | ⚠️ 部分真——`token=null` 表明值实际为空占位符 |
| `HMOS-CRYPTO-002` | 常量池中出现 ECB 加密模式字符串 | ⚠️ 很可能误报——这是一个 capabilities 字典，不是构造调用 |
| `HMOS-CRYPTO-003` | 列出弱哈希算法 | ⚠️ 同样——算法枚举配置，非实际使用 |

#### 有 `.pa` + xref（安装 `ark_disasm` 后）

| sink 类别 | 调用次数 | 说明 |
|----------|---------|------|
| `runJavaScript` | 10 | WebView JS 注入面——部分调用传入动态字符串 |
| `loadUrl` | 189 | URL 加载——大部分是正常页面加载；如果存在接收不可信输入的路径则有风险 |
| `httpRequest` / `fetch` | 32,302 | 网络请求——绝大多数是正常业务流量，非漏洞 |
| `.encrypt` / `.decrypt` / `.sign` | 762 | 加密操作——密钥管理审计的候选 |
| `writeFileSync` / `openFile` | 254 | 文件 I/O——检查是否有敏感数据写入可公开读取的路径 |
| `startAbility` / `want` | 222 | Intent 启动——验证 exported abilities 和隐式 Intent 处理 |

### 架构拆解

```
HAP 总大小:  215 MB
  ├─ Native .so（Cangjie/RN/Flutter）:  ~160 MB  ← ABC 分析不可见
  ├─ ets/modules.abc:                   50 MB   ← 本工具可分析范围
  ├─ 资源文件/素材:                     ~4 MB
  └─ module.json + 元数据:             ~1 MB
```

**业务逻辑分布估算：**

| 层 | 占比 | 可分析？ |
|----|------|---------|
| ArkTS（ABC） | ~5–10% | ✅ — string-sweep、dump-classes、xref |
| Cangjie（native .so） | ~20% | ❌ — 封闭原生代码 |
| React Native（JS bundle 嵌入 .so） | ~40% | ❌ — 编译为 Hermes 字节码藏在 `.so` 中 |
| Flutter（Dart AOT 在 .so 中） | ~30% | ❌ — Dart AOT 编译在 `.so` 中 |

### 关键结论

1. **工具端到端跑通。** 解包、反编译、规则引擎、SARIF 输出全部正常工作。string-sweep 发现的 3 个 finding 是常量池中的真实字符串——是否为漏洞取决于代码如何使用它们。

2. **没有 `ark_disasm`，检出率大幅降低。** 纯字符串扫描漏掉了所有交叉引用数据。有 `.pa` 后，工具能发现数百个 sink 调用点，指明*去哪里看*——但仍需人工研判。

3. **纯 ArkTS 应用是甜点区。** Hello World 或中型纯 ArkTS 应用的信号噪比会高得多。工具的最佳场景是 **OpenHarmony / 第三方 HAP，纯 ArkTS 代码 + debug 符号**。

4. **AppGallery 代码保护包不可见。** 这是平台约束，不是工具限制。如果 `.abc` 在内核级加密，没有用户态工具能读取——包括本工具。

5. **通过 AppGallery 审核 ≠ 安全。** AppGallery 检查恶意代码和隐私合规，但不检查硬编码密钥、弱加密、WebView 注入面或不安全的 Intent 处理。这正是本工具检测的内容。

---

## 容器化扫描

提供非 root、非交互容器供 CI/隔离:

```bash
# 待扫 .hap 挂载到 /input(只读),结果从 ./output 读
HARMONY_SECURITY_LLM_KEY=... docker compose run --rm scan scan /input/app.hap --no-llm
```

见 [`docker/compose.yaml`](./docker/compose.yaml)。镜像以 uid 10001 运行,禁用 git 凭据提示,写入限于 `/output`。

---

## 开发

```bash
cd sdk/typescript
pnpm install
pnpm lint          # tsc --noEmit
pnpm build
pnpm test         # bun test,69 个测试
pnpm test:package # build + npm pack + import 烟测

# 更新 skill 脚本后重新生成脚本哈希清单
node scripts/generate-skill-hashes.mjs /path/to/harmonyos-reverse-skill
```

真实 skill 集成测试仅在 `HARMONYOS_SKILL_ROOT` 指向本地 skill 检出时运行;CI 上跳过(pinned 清单是开发者本地的)。

---

## Roadmap

**已完成**
- 编排核心:targets、runtime、contract、SARIF、6 规则族
- 补丁安全:检查点、漂移级联、构建校验、FAIL_TO_PASS
- LLM 验证:triage 缓存、4 桶裁决、结构化输出
- v0.2 skill 集成:加密 ABC 门、xref、abc-inspect
- 发布溯源:npm provenance、SBOM、构建证明
- 跨扫描 triage 持久化(`<stateDir>/triage-cache.json`)+ 用户 dismiss
- 扫描历史:`scans list/show`、`findings show` 读持久存储
- `--output-dir` 生效;scanId 防碰撞(重扫不覆盖历史)

**计划中(Tier 2)**
- 规则即数据 DSL(规则为可加载 YAML,非编译 TS)
- 轻量方法内数据流 + SARIF codeFlows
- 迭代式 LLM 上下文采集验证环
- 声明式 ArkTS source/sink/sanitizer 目录
- MASVS/MASTG 类别扩展(AUTH/RESILIENCE/CODE/PRIVACY)
- 基准语料(DroidBench 式标注 `.abc`)

---

## License

Apache-2.0。见 [`LICENSE`](./LICENSE)。

本包仅通过 CLI **调用**(不打包、不分发)外部工具 [abcde](https://github.com/Yricky/abcde)(Apache-2.0)与 [dayu](https://github.com/hx1997/dayu)(AGPL-3.0)。按安装指南构建它们并尊重各自许可证。harmonyos-reverse-skill 脚本按路径调用并由 SHA-256 pin,亦不打包。
