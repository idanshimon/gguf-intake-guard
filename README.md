# gguf-intake-guard

[![CI](https://github.com/idanshimon/gguf-intake-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/idanshimon/gguf-intake-guard/actions/workflows/ci.yml)
[![Python 3 stdlib](https://img.shields.io/badge/Gate%202-Python%203%20stdlib%20only-00c2d1)](gates/model_intake.py)
[![Tests](https://img.shields.io/badge/tests-49%20offline%20fixtures-2ea043)](tests/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Read the teardown](https://img.shields.io/badge/Beyond%20AI-Interactive%20Teardown-ff2bd6)](https://idanshimon.github.io/gguf-model-malware/)

**Offline, zero-dependency intake checks for `.gguf` model files** — stops appended trailing payloads, nonzero alignment gaps, overlapping tensor ranges, and poisoned `tokenizer.chat_template` payloads before a model ever reaches a developer laptop or agent runtime.

> **Read the full interactive teardown on Beyond AI:**
> **[The model was the malware: inside the Mir2k / ollie GGUF campaign](https://idanshimon.github.io/gguf-model-malware/)**
> Includes a 4-scenario live attack simulator, animated GGUF byte map, implant defect breakdown, and SOC hunt guide.

---

## The blind spot in 10 seconds

GGUF is a static data format — loading it runs no code. Runtimes only read the byte ranges referenced by tensor descriptors and silently ignore anything appended after the final tensor. Meanwhile, chat UIs hide the embedded `tokenizer.chat_template` from the user.

An attacker can ship a working local LLM with an executable hidden past the final tensor, wait days, and edit one metadata field (`tokenizer.chat_template`) so every reply prepends a shell command that carves the tail out of the `.gguf` and runs it.

```mermaid
flowchart TB
    subgraph Intake["Pre-download Intake"]
        direction LR
        A[Upstream Hub<br>pinned commit] --> G1[Gate 1<br>Pin and Mirror]
        G1 --> G2[Gate 2<br>model_intake.py<br>Structure and Tail]
        G2 --> G3[Gate 3<br>template_diff.py<br>Sandboxed Jinja Diff]
    end

    subgraph Enforce["Runtime and Fleet Enforcement"]
        direction LR
        M[Approved Manifest<br>SHA-256 and Template] --> G4[Gate 4<br>Read-only Store<br>Approved Template]
        G4 --> G5[Gate 5<br>agent_guard.py and KQL<br>Fleet Watch]
    end

    Intake --> Enforce

    classDef gate2 fill:#0b132b,stroke:#00c2d1,stroke-width:2px,color:#ffffff
    classDef gate3 fill:#1a1333,stroke:#a88bff,stroke-width:2px,color:#ffffff
    classDef manifest fill:#0c2414,stroke:#2ea043,stroke-width:2px,color:#ffffff
    classDef gate5 fill:#2b0b18,stroke:#ff2bd6,stroke-width:2px,color:#ffffff
    class G2 gate2
    class G3 gate3
    class M manifest
    class G5 gate5
```

Two rules connect all five gates:
1. **Approve exact file bytes, not a repository name.** Same repo name + new revision = new artifact = new review.
2. **Load the chat template from the approval record, not from the `.gguf` file.** Ignore the embedded template at runtime.

---

## Try it in 10 seconds (no models, no malware)

Clone and run the offline synthetic demo — it builds four tiny `.gguf` files in a temporary directory (`clean`, `appended-tail`, `poisoned-template`, `overlapping-tensors`) and exercises both Gate 2 and the agent pre-exec guard:

```bash
git clone https://github.com/idanshimon/gguf-intake-guard.git
cd gguf-intake-guard
python3 examples/demo.py
```

```text
=== Gate 2: Static GGUF Intake Demo (synthetic benign bytes) ===

  clean.gguf                 status=PASS   exit=0  findings=none
  appended-tail.gguf         status=REVIEW exit=1  findings=trailing_bytes
  poisoned-template.gguf     status=REVIEW exit=1  findings=suspicious_template
  overlapping-tensors.gguf   status=BLOCK  exit=2  findings=range_violation

=== Agent Pre-Exec Guard Demo ===

  benign       exit=0  ALLOW
  tail-carve   exit=2  BLOCK: model-file-reference, in-memory-decode-or-seek, temp-drop-and-exec
```

---

## What is inside

| Component | Gate | Purpose | Dependencies |
|---|---|---|---|
| [`gates/model_intake.py`](gates/model_intake.py) | **Gate 2** | Bounded, offline GGUF v2/v3 static intake scanner (exact GGML block sizes, trailing bytes, nonzero padding, overlaps, template heuristics, optional `--sha256`) | Python 3 stdlib only |
| [`gates/template_diff.py`](gates/template_diff.py) | **Gate 3** | Sandboxed Jinja2 chat-template diff across a 4-scenario suite (plain, system prompt, multi-turn, **shell tool offered**) | `jinja2` |
| [`gates/agent_guard.py`](gates/agent_guard.py) | **Runtime** | Pre-execution shell filter blocking GGUF tail-carving, encoded PowerShell, download cradles, and temp-drop execution | Python 3 stdlib only |
| [`hunts/defender_gguf_hunt.kql`](hunts/defender_gguf_hunt.kql) | **Gate 5** | Microsoft Defender XDR KQL hunting query for PowerShell reading `.gguf` files or dropping `.exe` into `%TEMP%` | Defender XDR |
| [`docs/five-intake-gates.md`](docs/five-intake-gates.md) | **Spec** | Full 5-gate architecture reference & ownership model | — |
| [`examples/demo.py`](examples/demo.py) | **Demo** | 10-second offline synthetic playground | Python 3 stdlib only |
| [`tests/`](tests/) | **Tests** | 49 real-byte offline tests (including 1 GiB sparse-gap memory bounds and growing-file detection) | Python 3 stdlib (+ `jinja2` for Gate 3) |

---

## Usage & interactive examples

### Gate 2 — Static GGUF structural intake

```bash
# Structural check only (fast — never reads weight bytes)
python3 gates/model_intake.py /path/to/model.gguf --json

# Full-file SHA-256 verification against your approved manifest
python3 gates/model_intake.py /path/to/model.gguf --json --sha256 <64-hex-sha256>
```

<details>
<summary><b>Click to inspect exit codes & CI behavior</b></summary>

| Exit code | `scan_status` | Meaning | Recommended CI action |
|---:|---|---|---|
| `0` | `pass` | Static packaging checks passed (does **not** prove weights are backdoor-free) | Continue to Gate 3 template review |
| `1` | `review` | Trailing bytes, nonzero padding, unusual gap, suspicious template tokens, or budget cap hit | Hold for two-person security review |
| `2` | `block` | Confirmed SHA-256 mismatch, overlapping tensors, or out-of-file tensor extent | Hard fail; reject artifact |
| `3` | `error` | Malformed/unsupported GGUF, symlink, unknown dtype, or file mutated during scan | Hard fail closed |

</details>

<details>
<summary><b>Click to inspect Gate 3 (how conditional tool-calling templates get caught)</b></summary>

Static grep misses instructions assembled from fragments or hidden behind `{% if tools %}` branches. `gates/template_diff.py` renders both the approved baseline and candidate templates in a `jinja2.sandbox.SandboxedEnvironment` (no inference) across 4 conversations — including one where a shell tool is offered:

```bash
python3 gates/template_diff.py approved_baseline.jinja candidate.jinja
```

If the candidate injects a system directive only when `tools` is non-empty, scenarios 1–3 stay identical and scenario 4 (`with_shell_tool`) prints a unified diff and exits `1`.

</details>

<details>
<summary><b>Click to preview the Defender XDR KQL hunt</b></summary>

Full query in [`hunts/defender_gguf_hunt.kql`](hunts/defender_gguf_hunt.kql):

```kql
DeviceProcessEvents
| where Timestamp > ago(14d)
| where FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe")
| where ProcessCommandLine has_any (".gguf", "DeflateStream", "Seek(", "FromBase64")
    and ProcessCommandLine has_any ("Start-Process", ".exe", "TEMP", "AppData")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine
```

</details>

### Run the full test suite

```bash
python3 -m unittest discover -s tests -v
```

---

## Scope & honest limits

- A `pass` from `gates/model_intake.py` covers **static packaging structure only**. It does **not** detect weight-level backdoors, zero-scale covert channels, polyglots hidden inside tensor weights, or obfuscated prompt injection that avoids heuristic patterns.
- `model_intake.py` never imports ML runtimes, never renders Jinja templates, and never reads tensor weight bytes unless `--sha256` is explicitly requested.
- Every test fixture and demo in this repo uses synthetic benign bytes — no real malware samples are included.

---

## Sources & citations

- **Companion teardown (interactive):** Idan Shimon, [*The model was the malware: inside the Mir2k / ollie GGUF campaign*](https://idanshimon.github.io/gguf-model-malware/), Beyond AI (2026-12-07).
- **Primary campaign report:** Malspark, [*GGUF LLM Models with Hidden Malware on Hugging Face Reached 2400+ Victims*](https://malspark.com/blog/malicious-gguf-models-hugging-face) (note: download counts span five repositories across two campaigns and are not confirmed infection counts).
- **GGUF format & quantization block sizes:** GGML specification and C type definitions, pinned to [`ggml-org/ggml@4b326040`](https://github.com/ggml-org/ggml/blob/4b326040f9303c302abf1ab9703261be2286b167/docs/gguf.md) ([`src/ggml.c`](https://github.com/ggml-org/ggml/blob/4b326040f9303c302abf1ab9703261be2286b167/src/ggml.c), [`src/ggml-common.h`](https://github.com/ggml-org/ggml/blob/4b326040f9303c302abf1ab9703261be2286b167/src/ggml-common.h)).
- **Related template-renderer advisory:** [`GHSA-56xg-wfcc-g829`](https://github.com/abetlen/llama-cpp-python/security/advisories/GHSA-56xg-wfcc-g829) (`llama-cpp-python` unsandboxed Jinja2 SSTI).
- **Threat frameworks:** [MITRE ATLAS](https://atlas.mitre.org/) (`AML.T0010` — ML Supply Chain Compromise) · OWASP Top 10 for LLM Applications [`LLM03:2025` — Supply Chain](https://genai.owasp.org/llmrisk/llm032025-supply-chain/).

---

## License

MIT — see [LICENSE](LICENSE). Built by [Idan Shimon](https://idanshimon.github.io/).
