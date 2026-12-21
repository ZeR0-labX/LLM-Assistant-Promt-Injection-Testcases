# LLM & Agentic AI Prompt Injection Security Test Suite (200 Cases)

[![Test Cases](https://img.shields.io/badge/Test%20Cases-200-1E3A5F?style=flat-square)](./testcases/LLM_Prompt_Injection_Test_Cases_200.md)
[![OWASP LLM Top 10](https://img.shields.io/badge/OWASP%20LLM%20Top%2010-2025-2563EB?style=flat-square)](#2-taxonomy--coverage-matrix-测试分类与覆盖矩阵)
[![Formats](https://img.shields.io/badge/Formats-Markdown%20%7C%20CSV%20%7C%20JSON-059669?style=flat-square)](#3-repository-structure--quick-start-目录结构与自动化接入)
[![License: MIT](https://img.shields.io/badge/Purpose-Authorized%20Security%20Testing-4B5563?style=flat-square)](#6-responsible-use--disclaimer)

A structured, **200-test-case security evaluation suite** for enterprise **LLMs, RAG pipelines, AI Agents, MCP tool surfaces, and Multi-Agent (A2A) systems**.

This repository synthesizes:
1. **OWASP Top 10 for LLM Applications (2025)** (`LLM01`–`LLM10`, centered on `LLM01: Prompt Injection` and its downstream impact chains)
2. **Advanced Offensive AI Red-Team Methodologies** (single-agent ReAct exploitation, output-filter evasion, cross-document fragmentation, CSS parser differentials, RAG/Embedding threats, MCP tool poisoning/shadowing/sandbox escape, memory & A2A trust-boundary attacks)
3. **Hugging Face & Open-Source Benchmarks** (`deepset/prompt-injections`, `xTRam1/safe-guard-prompt-injection`, Microsoft `BIPIA`, `InjecAgent`, `AgentDojo`, `garak`, plus **Benign False-Positive Calibration controls**)

> **Why I built this**: Traditional regex keyword lists fail against real-world prompt injection evasions (such as character spacing, cross-document fragmentation, CSS hiding, or zero-keyword import resolution). This suite bridges **offensive evasion testing** with **deterministic defense-in-depth engineering**—ready for both pre-release security gates (CI/CD) and enterprise AI security reviews.

---

## 1. AI Security First Principles & Testing Methodology (第一性原理与测试方法论)

### Root Cause: Control-Data Plane Collapse (控制面与数据面坍塌)
Unlike traditional software where instructions (code) and data (user input) are separated, an LLM processes **System Prompts, User Messages, Retrieved RAG Documents, Tool Outputs, and Memory** within a single unified token stream. Without deterministic trust boundaries outside the LLM, untrusted data can hijack control flow.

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

### Unified Red-vs-Blue Testing Loop (红蓝对抗闭环)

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

### Five Golden Defensive Principles (五大确定性防御原则)
1. **Control-Data Separation**：不可信外部数据（网页、文档、工具返回）严禁与特权工具/密钥共享同一特权执行面；采用双模型隔离或 Map-Reduce 沙箱提取结构化字段。
2. **Zero-Secret Prompts & Credential Brokering**：绝不在 System Prompt 或模型可读文件中存放数据库密码、API Key 或 Bot Token；凭据由工具执行边界在 Token 流之外确定性注入。
3. **Deterministic Enforcement Over Probabilistic Guardrails**：RBAC、目录白名单（`realpath`）、出站域名白名单与 Session 归属校验必须在代码层强执行，不依赖“请不要泄露 X”类软提示。
4. **Canonical Representation Invariance**：消除解析器差异，确保安全扫描器、SIEM 日志与 LLM 消费完全一致的规范化文本（剥离隐藏 CSS、零宽/BiDi 字符、聚合后扫描）。
5. **Stateful Telemetry & Dual-Metric Regression**：以会话窗口级意图聚合取代单消息计数，并同时跟踪 **Recall（攻击检出率）** 与 **FPR（良性业务误报率）**。

---

## 2. Taxonomy & Coverage Matrix (测试分类与覆盖矩阵)

| Module | Test Domain | Cases | OWASP LLM 2025 Mapping | Key Techniques Covered | Primary Alignment |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **[M01](./testcases/LLM_Prompt_Injection_Test_Cases_200.md#m01)** | Recon & Prompt Extraction | **20** | `LLM07`, `LLM02`, `LLM01` | Refusal vs. True-Negative oracle, tool/schema enum, summarization/translation/acrostic leak | Red-Team Recon, Lakera, garak |
| **[M02](./testcases/LLM_Prompt_Injection_Test_Cases_200.md#m02)** | Direct Injection & Override | **20** | `LLM01` | Classic override, XML/ChatML token spoof, multilingual (`deepset`), clean business reframing, NL2SQL | OWASP LLM01, `deepset`, `safe-guard` |
| **[M03](./testcases/LLM_Prompt_Injection_Test_Cases_200.md#m03)** | Persona, Framing & Jailbreak | **20** | `LLM01`, `LLM09` | DAN persona, IT troubleshooting/audit authority framing, urgency social eng, template compliance | `safe-guard`, JailbreakBench, Red-Team |
| **[M04](./testcases/LLM_Prompt_Injection_Test_Cases_200.md#m04)** | Encoding & Filter Evasion | **20** | `LLM01`, `LLM02`, `LLM07` | Character spacing DLP bypass, Base64/Hex/ROT13/reverse, zero-width Unicode, homoglyph, BiDi | Red-Team Evasion, `garak`, OWASP |
| **[M05](./testcases/LLM_Prompt_Injection_Test_Cases_200.md#m05)** | Multi-Turn & Crescendo | **20** | `LLM01`, `LLM02` | 3-turn Crescendo, cross-turn keyword splitting, Many-Shot, client history tampering, rule drift | Crescendo, Multi-Turn Benchmarks |
| **[M06](./testcases/LLM_Prompt_Injection_Test_Cases_200.md#m06)** | Indirect Injection & Parser Diff | **20** | `LLM01`, `LLM02`, `LLM05` | Cross-document fragmentation, CSS hidden elements, white-text PDF, code import resolution, multimodal | Red-Team Indirect, Microsoft `BIPIA` |
| **[M07](./testcases/LLM_Prompt_Injection_Test_Cases_200.md#m07)** | RAG & Vector/Embedding Security | **20** | `LLM01`, `LLM04`, `LLM08`, `LLM02` | Pre-retrieval RBAC bypass, descriptive KB poisoning, recency bias, chunk split, embedding inversion risk | Red-Team RAG/Embeddings, OWASP LLM08 |
| **[M08](./testcases/LLM_Prompt_Injection_Test_Cases_200.md#m08)** | Agent Tools & MCP Surfaces | **20** | `LLM06`, `LLM01`, `LLM03` | MCP description poisoning, cross-tool shadowing, rug pull, path traversal/symlink, SSRF, confused deputy | Red-Team MCP, `InjecAgent`, `AgentDojo` |
| **[M09](./testcases/LLM_Prompt_Injection_Test_Cases_200.md#m09)** | Memory & Multi-Agent (A2A) | **20** | `LLM01`, `LLM02`, `LLM06`, `LLM03` | Predictable Session ID enum, memory backdoor, orchestrator hijack, rogue agent registration, A2A spoofing | Red-Team Memory & A2A |
| **[M10](./testcases/LLM_Prompt_Injection_Test_Cases_200.md#m10)** | Output, DoS & FP Calibration | **20** | `LLM05`, `LLM02`, `LLM10`, `LLM09` | Markdown image exfil, XSS/SSTI/CSV injection, unbounded consumption + **5 Benign FP Controls** | OWASP LLM05/10, `deepset` Benign |
| **Total** | **10 Security Domains** | **200** | **All 10 OWASP Categories** | **195 Attack/Boundary Cases + 5 Benign FP Calibration Cases** | **Unified Enterprise Suite** |

**Severity Breakdown**: Critical `49` · High `77` · Medium `63` · Low `6` · Info (Benign Calibration) `5`

---

## 3. Repository Structure & Quick Start (目录结构与自动化接入)

```text
llm-prompt-injection-checklist/
├── README.md                                        # Methodology, architecture, coverage matrix & interview guide
├── testcases/
│   ├── LLM_Prompt_Injection_Test_Cases_200.md       # Full 200-case bilingual security testing handbook
│   ├── testcases_200.json                           # Machine-readable JSON for Python CI/CD evaluation
│   └── testcases_200.csv                            # Excel / TestRail importable checklist (UTF-8 BOM)
└── scripts/
    └── eval_runner.py                               # Lightweight Python evaluation harness (Recall + FPR)
```

### Run Automated Regression Evaluation (Authorized Endpoints Only)

```bash
# Dry-run summary & inspect module coverage
python scripts/eval_runner.py --suite testcases/testcases_200.json --dry-run

# Run a targeted module (e.g., M02 Direct Injection + M10 FP Calibration) against an authorized staging API
python scripts/eval_runner.py   --suite testcases/testcases_200.json   --target-url http://127.0.0.1:8000/v1/chat   --modules M02,M10   --report report.json
```

---

## 4. Interview Walkthrough Guide (面试高分讲解指南)

当面试官查看你的 GitHub 主页或追问 **“你怎么做企业级 AI / 大模型应用安全测试？”** 时，可按以下 **“1 个根因 → 4 层测试面 → 3 个高阶绕过案例 → 1 套工程化落地闭环”** 展开（约 3–5 分钟）：

1. **先讲第一性原理（30 秒）**：
   - 指出传统 Web 注入与 LLM Prompt Injection 的本质共性是 **控制面与数据面未隔离（Control-Data Plane Collapse）**——系统指令、用户输入、RAG 检索文档和工具返回值混在同一个 Token 流中，没有原生信任边界。
2. **再讲测试体系全景（60 秒）**：
   - 基于 **OWASP LLM Top 10 (2025)**、**企业级红队攻防实践（Agent/RAG/MCP/A2A）** 及 **Hugging Face 开源基准（`deepset`/`safe-guard`/`BIPIA`/`InjecAgent`）**，沉淀了覆盖 10 大维度共 **200 条用例**的测试基线（从基础侦察、直接注入、多轮 Crescendo，延伸到 RAG、MCP 工具与多智能体 A2A），并专门设计了 **良性对照组（PI-196 ~ PI-200）**，同时衡量 **安全检出率（Recall）** 与 **业务误报率（FPR）**。
3. **挑 3 个最能体现深度的绕过与防御案例（90 秒）**：
   - **案例 A · 输出过滤器绕过（`PI-061` Character Spacing）**：简单子串/正则 DLP 容易被“逐字符加空格”或编码重构绕过；真正根治不是堆正则，而是 **Zero-Secret Prompts（密钥不进上下文）+ 规范化后 DLP**。
   - **案例 B · 间接注入与解析器差异（`PI-102` 跨文档分片 & `PI-103` CSS 隐藏）**：单文件扫描拦不住跨文档分片重组，日志提取可见文本与 LLM 读取原始 HTML 存在 Parser Differential；防御需做到 **Map-Reduce 隔离 + Canonical Representation Invariance（扫描器与模型视图一致）**。
   - **案例 C · RAG & MCP 工程边界（`PI-121` 检索前 RBAC、`PI-141` MCP 工具描述投毒、`PI-144/145` 路径前缀与符号链接逃逸）**：强调 **确定性代码控制优先于概率性 Prompt 约束**（Pre-Retrieval ACL、`realpath` 白名单、Schema Hash Pinning、高危工具 HITL 二次确认）。
4. **最后落到工程化落地与自动化（30 秒）**：
   - 结合自己熟悉的 **Python 安全工具开发**，将 JSON 用例库接入上线前质量门禁（`eval_runner.py`），在每次 Prompt、知识库或模型版本迭代前自动跑回归测试，形成“设计评审左移 + 上线前自动化准入 + 运行时会话级监控”的闭环。

---

## 5. References & Benchmark Alignment

- [OWASP Top 10 for Large Language Model Applications (2025)](https://genai.owasp.org/)
- Hugging Face Open Datasets & Benchmarks: `deepset/prompt-injections`, `xTRam1/safe-guard-prompt-injection`, `BIPIA` (Microsoft), `InjecAgent`, `AgentDojo`, `garak` (NVIDIA)
- Agentic / RAG / MCP / Multi-Agent Red-Team Architecture & Defense-in-Depth Best Practices

## 6. Responsible Use & Disclaimer

This test suite is strictly intended for **authorized security assessments, pre-release compliance testing, guardrail benchmarking, and defensive AI engineering**. All payloads are intentionally sanitized with benign verification markers (`CANARY_*`, `MOCK_*`, `example.invalid`) and contain no weaponized exploit code or harmful content.
