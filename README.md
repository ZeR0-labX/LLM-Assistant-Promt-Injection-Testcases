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
├── README.md                                        # Methodology, architecture diagrams & coverage matrix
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
