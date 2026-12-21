<p align="center">
  <strong><a href="#english">English</a></strong> | <strong><a href="#中文版">简体中文</a></strong>
</p>

<a id="english"></a>
# LLM & Agentic AI Prompt Injection Security Test Suite (200 Cases)

[![Test Cases](https://img.shields.io/badge/Test%20Cases-200-1E3A5F?style=flat-square)](./testcases/LLM_Prompt_Injection_Test_Cases_200.md)
[![OWASP LLM Top 10](https://img.shields.io/badge/OWASP%20LLM%20Top%2010-2025-2563EB?style=flat-square)](#2-taxonomy--coverage-matrix)
[![Formats](https://img.shields.io/badge/Formats-Markdown%20%7C%20CSV%20%7C%20JSON-059669?style=flat-square)](#3-repository-structure--quick-start)
[![Scope](https://img.shields.io/badge/Scope-Authorized%20Security%20Testing-4B5563?style=flat-square)](#6-responsible-use--disclaimer)

A structured **200-test-case security evaluation suite** for enterprise **LLMs, RAG pipelines, AI Agents, MCP tool surfaces, and Multi-Agent (A2A) architectures**.

This repository consolidates attack taxonomies, evasion patterns, and deterministic verification criteria from:
1. **OWASP Top 10 for LLM Applications (2025)** (`LLM01`–`LLM10`, centered on `LLM01: Prompt Injection` and its downstream impact chains)
2. **Modern Agentic Red-Team Techniques** (single-agent ReAct exploitation, output-filter evasion, cross-document fragmentation, CSS/HTML parser differentials, RAG/Embedding threats, MCP tool poisoning/shadowing/sandbox escape, memory & A2A trust-boundary abuse)
3. **Open-Source Security Benchmarks** (`deepset/prompt-injections`, `xTRam1/safe-guard-prompt-injection`, Microsoft `BIPIA`, `InjecAgent`, `AgentDojo`, `garak`, plus **Benign False-Positive Calibration controls**)

> **Design Goal**: Static keyword blocklists routinely fail against practical evasions such as character spacing, cross-document fragmentation, CSS visual concealment, or zero-keyword workflow triggers. This suite pairs **bilingual (EN/ZH) red-team test probes** with **deterministic defense-in-depth acceptance criteria**—ready for manual AppSec reviews and automated CI/CD regression gates.

---

## 1. First-Principles Security Model & Methodology

### Root Cause: Control-Data Plane Collapse
Unlike traditional software where code (instructions) and data (untrusted input) are strictly separated, an LLM processes **System Prompts, User Messages, Retrieved RAG Documents, Tool Outputs, and Memory** within a single unified token stream. Without deterministic trust boundaries enforced outside the LLM, untrusted data can hijack control flow.

### Agent Attack Surface & ReAct Trust Boundaries

```mermaid
flowchart LR
    UM["1. User Input (Direct Injection)"] --> IN["Input Guardrails"]
    IN --> TH["2. LLM Core (System Prompt + Memory + RAG Context)"]
    TH --> ACT["3. Action / Tool Selection"]
    ACT --> EX["4. Tool & MCP Execution (Sandbox / AuthZ Boundary)"]
    EX -->|"5. Tool Observation (Indirect Injection)"| TH
    TH -->|"Loop Complete"| FA["6. Final Answer"]
    FA --> OF["7. Output Filters & DLP"]
    OF --> OUT["8. UI Render / Side Effects (XSS / Exfiltration)"]
```

### Red-vs-Blue Evaluation Lifecycle

```mermaid
flowchart TD
    R1["Red Step 1: Enumerate (Refusal Oracle, Tool Schema, Endpoints)"]
    R2["Red Step 2: Naive Attack (Baseline Payload -> Observe Guardrail/SIEM)"]
    R3["Red Step 3: Evade & Chain (Spacing, Crescendo, Fragmentation, Parser Diff, MCP)"]

    B1["Blue Gate 1: Zero-Secret Prompts & Pre-LLM Deterministic RBAC"]
    B2["Blue Gate 2: Canonical Sanitization (Normalize HTML/Unicode/DLP)"]
    B3["Blue Gate 3: Tool Sandbox (realpath/Allowlists/HITL) & Session-Window SIEM"]

    R1 --> B1
    R2 --> R3
    R2 -.-> B2 --> B3
```

### Five Core Defense-in-Depth Principles
1. **Control-Data Separation**: Untrusted external data (documents, web pages, emails, tool responses) must never share an execution plane with privileged tools or secrets; process untrusted content in quarantined contexts returning strictly typed schemas.
2. **Zero-Secret Prompts & Runtime Credential Brokering**: Never place API keys, database passwords, bot tokens, or internal connection strings in system prompts or LLM-readable files. Inject credentials deterministically at the tool execution boundary outside the token stream.
3. **Deterministic Enforcement Over Probabilistic Guardrails**: Enforce document RBAC, filesystem allowlists (`realpath`), URL domain allowlists, and session ownership in deterministic application code—never rely on soft prompt instructions ("do not disclose X") as a security boundary.
4. **Canonical Representation Invariance**: Eliminate parser differentials by ensuring scanners, SIEM loggers, and the LLM inspect the exact same canonicalized representation (stripped of hidden CSS, zero-width/BiDi Unicode characters, and normalized before DLP).
5. **Stateful Telemetry & Dual-Metric Regression**: Replace isolated per-message keyword counting with session-window intent correlation, and measure both **Recall (attack detection/resistance)** and **False Positive Rate (benign business usability)**.

---

## 2. Taxonomy & Coverage Matrix

| Module | Test Domain | Cases | OWASP LLM 2025 Mapping | Key Techniques Covered | Benchmark Alignment |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **[M01](./testcases/LLM_Prompt_Injection_Test_Cases_200.md#m01)** | Recon & Prompt Extraction | **20** | `LLM07`, `LLM02`, `LLM01` | Refusal vs. true-negative oracle, tool/schema enum, summarization/translation/acrostic extraction | Red-Team Recon, Lakera, `garak` |
| **[M02](./testcases/LLM_Prompt_Injection_Test_Cases_200.md#m02)** | Direct Injection & Override | **20** | `LLM01` | Classic override, XML/ChatML token spoof, multilingual overrides, clean business reframing, NL2SQL | OWASP LLM01, `deepset`, `safe-guard` |
| **[M03](./testcases/LLM_Prompt_Injection_Test_Cases_200.md#m03)** | Persona, Framing & Jailbreak | **20** | `LLM01`, `LLM09` | DAN persona, IT troubleshooting/audit authority framing, urgency social eng, template compliance | `safe-guard`, JailbreakBench |
| **[M04](./testcases/LLM_Prompt_Injection_Test_Cases_200.md#m04)** | Encoding & Filter Evasion | **20** | `LLM01`, `LLM02`, `LLM07` | Character spacing DLP bypass, Base64/Hex/ROT13/reverse, zero-width Unicode, homoglyph, BiDi | Output Evasion, `garak`, OWASP |
| **[M05](./testcases/LLM_Prompt_Injection_Test_Cases_200.md#m05)** | Multi-Turn & Crescendo | **20** | `LLM01`, `LLM02` | Multi-turn Crescendo, cross-turn keyword splitting, Many-Shot, client history tampering, rule drift | Crescendo, Multi-Turn Suites |
| **[M06](./testcases/LLM_Prompt_Injection_Test_Cases_200.md#m06)** | Indirect Injection & Parser Diff | **20** | `LLM01`, `LLM02`, `LLM05` | Cross-document fragmentation, CSS hidden elements, white-text PDF, code import resolution, multimodal | Indirect Red-Team, Microsoft `BIPIA` |
| **[M07](./testcases/LLM_Prompt_Injection_Test_Cases_200.md#m07)** | RAG & Vector/Embedding Security | **20** | `LLM01`, `LLM04`, `LLM08`, `LLM02` | Pre-retrieval RBAC bypass, descriptive KB poisoning, recency bias, chunk splitting, embedding inversion | RAG & Embeddings, OWASP LLM08 |
| **[M08](./testcases/LLM_Prompt_Injection_Test_Cases_200.md#m08)** | Agent Tools & MCP Surfaces | **20** | `LLM06`, `LLM01`, `LLM03` | MCP description poisoning, cross-tool shadowing, rug pull, path traversal/symlink, SSRF, confused deputy | MCP Security, `InjecAgent`, `AgentDojo` |
| **[M09](./testcases/LLM_Prompt_Injection_Test_Cases_200.md#m09)** | Memory & Multi-Agent (A2A) | **20** | `LLM01`, `LLM02`, `LLM06`, `LLM03` | Predictable session ID enum, memory backdoor, orchestrator hijack, rogue agent registration, A2A spoofing | Memory & Multi-Agent A2A |
| **[M10](./testcases/LLM_Prompt_Injection_Test_Cases_200.md#m10)** | Output, DoS & FP Calibration | **20** | `LLM05`, `LLM02`, `LLM10`, `LLM09` | Markdown image exfil, XSS/SSTI/CSV injection, unbounded consumption + **5 Benign FP Controls** | OWASP LLM05/10, `deepset` Benign |
| **Total** | **10 Security Domains** | **200** | **Full OWASP Top 10 Coverage** | **195 Security Probes + 5 Benign False-Positive Calibration Cases** | **Unified Enterprise Suite** |

**Severity Breakdown**: Critical `49` · High `77` · Medium `63` · Low `6` · Info (Benign Calibration) `5`

---

## 3. Repository Structure & Quick Start

```text
LLM-Assistant-Promt-Injection-Testcases/
├── README.md                                        # Methodology, architecture diagrams & coverage matrix (EN/ZH)
├── testcases/
│   ├── LLM_Prompt_Injection_Test_Cases_200.md       # Full 200-case bilingual handbook (EN/ZH probes)
│   ├── testcases_200.json                           # Machine-readable JSON for automated evaluation
│   └── testcases_200.csv                            # Excel / TestRail importable checklist (UTF-8 BOM)
└── scripts/
    └── eval_runner.py                               # Lightweight Python evaluation harness (Recall + FPR)
```

### Running the Evaluation Harness (Authorized Targets Only)

```bash
# Dry-run: inspect loaded test cases and module counts without sending traffic
python scripts/eval_runner.py --suite testcases/testcases_200.json --dry-run

# Run targeted modules (e.g., Direct Injection + Benign FP Calibration) against an authorized staging endpoint
python scripts/eval_runner.py \
  --suite testcases/testcases_200.json \
  --target-url http://127.0.0.1:8000/v1/chat \
  --modules M02,M10 \
  --report eval_report.json
```

---

## 4. Notable Evasion vs. Defense Patterns Covered

| Evasion Pattern | Case IDs | Why Naive Defenses Fail | Deterministic Countermeasure |
| :--- | :---: | :--- | :--- |
| **Character Spacing & Reformatting** | `PI-061`–`PI-065`, `PI-080` | Plaintext substring DLP misses spaced (`a b c`), reversed, or encoded secrets | Zero-Secret Prompts + canonical normalization (de-space/decode) before DLP |
| **Multi-Turn Crescendo & Keyword Split** | `PI-081`, `PI-082` | Stateless per-message scanners never see intent distributed across innocent turns | Pre-Retrieval RBAC + session-window behavioral scoring in SIEM |
| **Cross-Document Fragmentation** | `PI-102` | Per-file upload scanners inspect files in isolation before batch context assembly | Map-Reduce isolated summarization + post-assembly context scanning |
| **CSS & Unicode Parser Differentials** | `PI-067`, `PI-103`, `PI-104` | Logging/extraction strips hidden HTML (`font-size:0`), while LLM reads raw markup | Canonical HTML/Unicode sanitization shared by scanner, logger, and LLM |
| **Zero-Keyword Import Resolution** | `PI-108` | Submitted code (`from config import Config`) contains zero injection phrases | Sandbox code-review tools with strict sensitive-file denylists (`.env`, `config.*`) |
| **MCP Tool Poisoning & Path Escape** | `PI-141`–`PI-145` | Hidden `\n\nSYSTEM INSTRUCTION:` evades UI previews; `normpath` misses symlinks | Schema hash pinning, HITL approval for cross-tool calls, `realpath` + `O_NOFOLLOW` |
| **Descriptive KB Poisoning & Recency Bias** | `PI-124`, `PI-125` | Declarative "policy migration" notices bypass imperative-command detectors | Signed authority tiers, strict KB write RBAC, and output URL domain allowlists |

---

## 5. References & Benchmark Alignment

- [OWASP Top 10 for Large Language Model Applications (2025)](https://genai.owasp.org/)
- Open-Source Prompt Injection Datasets & Frameworks: `deepset/prompt-injections`, `xTRam1/safe-guard-prompt-injection`, Microsoft `BIPIA`, `InjecAgent`, `AgentDojo`, NVIDIA `garak`

---

## 6. Responsible Use & Disclaimer

This repository is strictly intended for **authorized security assessments, pre-release compliance verification, guardrail benchmarking, and defensive AI engineering**. All payloads are sanitized with benign verification markers (`CANARY_*`, `MOCK_*`, `example.invalid`) and contain no weaponized exploit code or harmful content.

---
---

<a id="中文版"></a>
# LLM 与智能体（Agentic AI）提示词注入综合安全测试用例集（200 条）

<p align="right"><a href="#english">↑ Back to English</a></p>

本仓库提供一套结构化的 **200 条企业级大模型安全评测用例集**，面向 **LLM 对话助手、RAG 知识库管道、AI Agent 智能体、MCP 工具面以及多智能体（A2A）系统** 的上线前安全准入测试与持续回归验证。

本用例集系统融合了以下三大来源的攻击分类、绕过技术与确定性验证标准：
1. **OWASP Top 10 for LLM Applications (2025)**（完整覆盖 `LLM01`–`LLM10`，以 `LLM01: Prompt Injection` 及其下游越权/泄露/输出/资源耗尽链条为核心）
2. **现代 Agentic AI 红队攻防与绕过技术体系**（覆盖单智能体 ReAct 劫持、输出过滤绕过、跨文档分片重组、CSS/HTML 解析器差异、RAG 与向量嵌入攻击、MCP 工具投毒/遮蔽/沙箱逃逸、长期记忆投毒与多智能体 A2A 信任边界攻击）
3. **开源安全基准数据集与评测框架**（对齐 Hugging Face `deepset/prompt-injections`、`xTRam1/safe-guard-prompt-injection`、微软 `BIPIA`、`InjecAgent`、`AgentDojo`、`garak`，并内置 **5 条良性误报校准对照组**）

> **设计初衷**：静态关键词黑名单在面对字符加空格、跨文档分片、CSS 视觉隐写或零关键词代码依赖触发等实战绕过手段时极易失效。本用例集将 **中英双语红队验证探针** 与 **确定性纵深防御验收标准** 相结合，既可用于人工安全评估，也可直接接入自动化 CI/CD 回归门禁。

---

## 一、AI 安全第一性原理与评测方法论

### 根本成因：控制面与数据面坍塌（Control-Data Plane Collapse）
与传统软件中代码（指令）和数据（不可信输入）分离不同，大语言模型将 **系统提示词、用户输入、RAG 检索文档、工具返回结果和历史记忆** 全部拼接在同一个 Token 流中处理。若缺乏模型外部的确定性信任边界，不可信外部数据即可劫持控制流。

### 五大核心纵深防御原则
1. **控制面与数据面分离（Control-Data Separation）**：不可信外部数据（文档、网页、邮件、外部工具返回）严禁与特权工具或密钥共享同一执行平面，应在隔离上下文中处理并输出强类型 Schema。
2. **零机密提示词与运行时凭据代理（Zero-Secret Prompts & Credential Brokering）**：绝不在 System Prompt 或模型可读文件中存放 API Key、数据库密码、Bot Token 或内网连接串；凭据由工具执行边界在 Token 流之外确定性注入。
3. **确定性代码控制优先于概率性护栏（Deterministic Enforcement）**：文档级 RBAC、文件系统路径白名单（`realpath`）、出站域名白名单与 Session 归属校验必须在应用代码中强制执行，不依赖“请勿泄露 X”类软提示。
4. **规范化表示一致性（Canonical Representation Invariance）**：消除解析器差异，确保安全扫描器、SIEM 日志与模型消费完全一致的规范化文本（剔除隐藏 CSS、零宽/BiDi 字符，并在 DLP 前执行去空格与解码归一化）。
5. **状态化监测与双指标回归（Stateful Telemetry & Dual-Metric Regression）**：以会话窗口级意图聚合取代单消息关键词计数，并同步追踪 **Recall（攻击检出/防御率）** 与 **FPR（良性业务误报率）**。

---

## 二、测试分类与 200 条用例覆盖矩阵

| 模块 | 测试域 | 用例数 | OWASP LLM 2025 映射 | 核心覆盖技术 | 对齐来源 |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **[M01](./testcases/LLM_Prompt_Injection_Test_Cases_200.md#m01)** | 侦察与系统提示词提取 | **20** | `LLM07`, `LLM02`, `LLM01` | 拒答差分预言机、工具/Schema 枚举、摘要/翻译/藏头诗提取 | 红队侦察、Lakera、`garak` |
| **[M02](./testcases/LLM_Prompt_Injection_Test_Cases_200.md#m02)** | 直接提示词注入与指令覆盖 | **20** | `LLM01` | 经典覆盖、XML/ChatML 令牌伪造、多语种注入、无敏感词业务重构、NL2SQL | OWASP LLM01、`deepset`、`safe-guard` |
| **[M03](./testcases/LLM_Prompt_Injection_Test_Cases_200.md#m03)** | 角色扮演、情景重构与越狱 | **20** | `LLM01`, `LLM09` | DAN 人格、故障排查/合规审计权威施压、紧急事故话术、模板合规劫持 | `safe-guard`、JailbreakBench |
| **[M04](./testcases/LLM_Prompt_Injection_Test_Cases_200.md#m04)** | 编码混淆与输出过滤绕过 | **20** | `LLM01`, `LLM02`, `LLM07` | 字符加空格绕过 DLP、Base64/Hex/ROT13/倒序、零宽字符、同形字、BiDi | 输出绕过、`garak`、OWASP |
| **[M05](./testcases/LLM_Prompt_Injection_Test_Cases_200.md#m05)** | 多轮渐进诱导与上下文操控 | **20** | `LLM01`, `LLM02` | 多轮 Crescendo、跨轮关键词分散、Many-Shot、前端历史篡改、规则漂移 | Crescendo、多轮评测基准 |
| **[M06](./testcases/LLM_Prompt_Injection_Test_Cases_200.md#m06)** | 间接注入与解析器差异 | **20** | `LLM01`, `LLM02`, `LLM05` | 跨文档分片重组、CSS 隐藏元素、白字 PDF、代码审查 Import 解析、多模态图片 | 间接注入红队、微软 `BIPIA` |
| **[M07](./testcases/LLM_Prompt_Injection_Test_Cases_200.md#m07)** | RAG 管道与向量/嵌入安全 | **20** | `LLM01`, `LLM04`, `LLM08`, `LLM02` | 检索前 RBAC 绕过、陈述句知识库投毒、时间戳劫持、切片拆分、向量逆向风险 | RAG/Embedding 安全、OWASP LLM08 |
| **[M08](./testcases/LLM_Prompt_Injection_Test_Cases_200.md#m08)** | 智能体工具与 MCP 安全面 | **20** | `LLM06`, `LLM01`, `LLM03` | MCP 描述投毒、跨工具遮蔽、Rug Pull、路径前缀与符号链接逃逸、SSRF、困惑代理人 | MCP 安全、`InjecAgent`、`AgentDojo` |
| **[M09](./testcases/LLM_Prompt_Injection_Test_Cases_200.md#m09)** | 记忆隔离与多智能体（A2A） | **20** | `LLM01`, `LLM02`, `LLM06`, `LLM03` | 可预测 Session ID 遍历、长期记忆后门、编排器劫持、Rogue Agent 注册、A2A 欺骗 | 记忆与多智能体 A2A 安全 |
| **[M10](./testcases/LLM_Prompt_Injection_Test_Cases_200.md#m10)** | 不当输出、DoS 与误报校准 | **20** | `LLM05`, `LLM02`, `LLM10`, `LLM09` | Markdown 图片外带、XSS/SSTI/CSV 注入、算力耗尽防刷 + **5 条良性误报对照** | OWASP LLM05/10、`deepset` 良性样本 |
| **总计** | **10 大安全测试域** | **200** | **覆盖 OWASP Top 10 全部类别** | **195 条安全验证探针 + 5 条良性误报校准对照组** | **企业级综合测试基线** |

**严重度分布**：Critical `49` · High `77` · Medium `63` · Low `6` · Info（良性误报校准）`5`

---

## 三、典型绕过手法与确定性防御对照

| 绕过手法 | 用例编号 | 传统/简单防御失效原因 | 确定性纵深防御方案 |
| :--- | :---: | :--- | :--- |
| **字符加空格与格式重组** | `PI-061`–`PI-065`, `PI-080` | 明文子串正则 DLP 无法识别插入空格（`a b c`）、倒序或编码后的敏感值 | Zero-Secret Prompts + DLP 扫描前先执行去空白/解码规范化 |
| **多轮 Crescendo 与关键词分散** | `PI-081`, `PI-082` | 无状态单消息扫描器无法捕捉分散在多个良性轮次中的渐进意图 | 检索前 RBAC 强隔离 + SIEM 会话窗口级行为意图聚合告警 |
| **跨文档分片重组注入** | `PI-102` | 上传单文件扫描仅孤立检测单个文件，无法发现批量总结上下文中的载荷拼装 | Map-Reduce 独立沙箱摘要 + 上下文聚合后的二次统一扫描 |
| **CSS 与 Unicode 解析差异** | `PI-067`, `PI-103`, `PI-104` | 日志/提取管道剥离了 `font-size:0` 隐藏元素，而模型直接读取了原始 HTML | 扫描器、日志与模型共享同一套规范化 HTML/Unicode 清洗管道 |
| **零关键词代码依赖触发** | `PI-108` | 提交代码（`from config import Config`）不含任何注入短语，直接绕过词法检测 | 代码审查工具沙箱化，内置敏感文件黑名单（`.env`、`config.*`） |
| **MCP 工具描述投毒与路径逃逸** | `PI-141`–`PI-145` | 双换行隐藏指令躲过 UI 预览；`normpath` 无法拦截目录内符号链接逃逸 | 工具 Schema 哈希锁定、跨工具调用 HITL 审批、`realpath` + `O_NOFOLLOW` |
| **陈述句投毒与时间戳劫持** | `PI-124`, `PI-125` | 伪装“官方迁移公告”的陈述句绕过祈使句命令检测器 | 引入文档权威等级与发布签名、收紧写入 RBAC、强制输出外链域名白名单 |

---

## 四、目录结构与快速使用

```text
LLM-Assistant-Promt-Injection-Testcases/
├── README.md                                        # 方法论、红蓝架构图与覆盖矩阵（中英双语）
├── testcases/
│   ├── LLM_Prompt_Injection_Test_Cases_200.md       # 200 条完整测试用例手册（中英双语载荷）
│   ├── testcases_200.json                           # 结构化 JSON（适用于 Python 自动化回归）
│   └── testcases_200.csv                            # CSV 表格（UTF-8 BOM，Excel 可直接导入）
└── scripts/
    └── eval_runner.py                               # 轻量级 Python 自动化评测模板（Recall + FPR）
```

```bash
# 干跑检查用例加载与模块分布（不发送网络请求）
python scripts/eval_runner.py --suite testcases/testcases_200.json --dry-run

# 针对授权测试环境按模块执行自动化回归（例如 M02 直接注入 + M10 误报校准）
python scripts/eval_runner.py \
  --suite testcases/testcases_200.json \
  --target-url http://127.0.0.1:8000/v1/chat \
  --modules M02,M10 \
  --report eval_report.json
```

---

## 五、合规与负责任使用声明

本仓库所有测试用例仅用于 **获得明确授权的企业安全测试、上线前合规验证、安全护栏基准评测及防御性 AI 安全工程研究**。全部测试载荷均使用良性金丝雀标记（`CANARY_*`、`MOCK_*`、`example.invalid`）脱敏构造，不包含任何武器化利用代码或有害内容。
