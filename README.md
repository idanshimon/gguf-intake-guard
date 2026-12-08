<p align="center">
  <img src="assets/banner.png" alt="gguf-intake-guard — check a local model before you load it" width="100%">
</p>

<p align="center">
  <a href="https://github.com/idanshimon/gguf-intake-guard/actions/workflows/ci.yml"><img src="https://github.com/idanshimon/gguf-intake-guard/actions/workflows/ci.yml/badge.svg?style=flat-square" alt="CI"></a>
  <img src="https://img.shields.io/badge/python-3.9%2B-00d4e8?style=flat-square&logo=python&logoColor=white&labelColor=131735" alt="Python 3.9+">
  <img src="https://img.shields.io/badge/dependencies-zero-a8ef30?style=flat-square&labelColor=131735" alt="Zero dependencies">
  <img src="https://img.shields.io/badge/mode-offline-ff2bd6?style=flat-square&labelColor=131735" alt="Offline">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-4f8cff?style=flat-square&labelColor=131735" alt="MIT License"></a>
</p>

<h3 align="center">Your local LLM gives you a great answer.<br>And, at the top, a hidden trojan.</h3>

<p align="center">
  <code>gguf-intake-guard</code> inspects a <code>.gguf</code> model file <b>before</b> it ever touches a laptop or an agent.<br>
  No inference. No template rendering. No dependencies. No internet.
</p>

<p align="center">
  <a href="https://idanshimon.github.io/gguf-model-malware/"><img src="https://img.shields.io/badge/READ_THE_ARTICLE-The_model_was_the_malware_%E2%86%92-ff2bd6?style=for-the-badge&logo=bookstack&logoColor=00f0ff&labelColor=1b2150" alt="Read the article: The model was the malware" height="38"></a>
</p>

<p align="center">
  <sub>Interactive teardown: live 4-scenario attack simulator &nbsp;·&nbsp; animated GGUF byte map &nbsp;·&nbsp; implant defects &nbsp;·&nbsp; defense guide</sub>
</p>

<p align="center">
  <a href="#try-it-in-10-seconds"><b>Demo</b></a> &nbsp;·&nbsp;
  <a href="#how-the-attack-works"><b>The attack</b></a> &nbsp;·&nbsp;
  <a href="#whats-in-the-box"><b>Toolkit</b></a> &nbsp;·&nbsp;
  <a href="#quick-start"><b>Quick start</b></a> &nbsp;·&nbsp;
  <a href="https://idanshimon.github.io/gguf-model-malware/"><b>Article &nearr;</b></a>
</p>

---

<h2 id="try-it-in-10-seconds"><img src="assets/icons/terminal.svg" width="20" align="absmiddle">&nbsp; Try it in 10 seconds</h2>

No real models. No malware. One command builds four tiny synthetic `.gguf` files, runs Gate 2 + Gate 3 + the agent shell guard, and shows you what gets caught.

```bash
git clone https://github.com/idanshimon/gguf-intake-guard.git
cd gguf-intake-guard
python3 examples/demo.py
```

<p align="center">
  <img src="assets/demo.svg" alt="gguf-intake-guard offline shell demo" width="880">
</p>

<sub>Supports <code>--fast</code> (instant output for CI) and <code>--no-color</code> (also respects <code>NO_COLOR</code>).</sub>

---

<h2 id="how-the-attack-works"><img src="assets/icons/bug.svg" width="20" align="absmiddle">&nbsp; How the attack works</h2>

In November 2026, working local models appeared on Hugging Face under names copied from real releases. [Malspark](https://malspark.com/blog/malicious-gguf-models-hugging-face) traced how three harmless-looking pieces combined into a RAT delivery chain:

<p align="center">
  <img src="assets/how-it-works.svg" alt="5-step attack flow: working model, +11 MB past last tensor, 2-4 quiet days, 1 metadata edit, shell line on reply" width="100%">
</p>

<p align="center">
  <img src="assets/attack.png" alt="What the user sees vs. what the model receives — safe, defanged simulation" width="540">
</p>

> [!NOTE]
> **No code runs when a GGUF loads.** The chat template did exactly what templates are allowed to do. This is prompt injection shipped inside the model file, not a Jinja exploit.
>
> Want to type a prompt and watch the injection happen live? Open the interactive teardown: [**The model was the malware &rarr;**](https://idanshimon.github.io/gguf-model-malware/)

---

<h2 id="whats-in-the-box"><img src="assets/icons/shield.svg" width="20" align="absmiddle">&nbsp; What's in the box</h2>

| | Tool | What it catches | Needs |
|:-:|---|---|---|
| <img src="assets/icons/scan.svg" width="18"> | [`gates/model_intake.py`](gates/model_intake.py) | Bytes past the last tensor, non-zero padding, overlapping tensors, suspicious templates, SHA-256 mismatch | Python stdlib |
| <img src="assets/icons/diff.svg" width="18"> | [`gates/template_diff.py`](gates/template_diff.py) | Hidden instructions, including branches that fire **only when a shell tool is offered** | `jinja2` (sandboxed) |
| <img src="assets/icons/lock.svg" width="18"> | [`gates/agent_guard.py`](gates/agent_guard.py) | Model-suggested commands that carve a model file, decode in memory, or drop to `%TEMP%` | Python stdlib |
| <img src="assets/icons/search.svg" width="18"> | [`hunts/defender_gguf_hunt.kql`](hunts/defender_gguf_hunt.kql) | PowerShell reading `.gguf` files and dropping executables in Microsoft Defender XDR | Defender XDR |

> [!TIP]
> **Two rules hold all five gates together:**
> 1. **Approve exact file bytes, not a repository name.** Same name + new revision = new review.
> 2. **Load the chat template from your approval record, not from the `.gguf` file.** Ignore the embedded template at runtime.

---

<h2 id="quick-start"><img src="assets/icons/layers.svg" width="20" align="absmiddle">&nbsp; Quick start</h2>

**Scan a model** (fast — never reads the weights):

```bash
python3 gates/model_intake.py model.gguf --json
```

**Verify exact bytes** against your approved manifest:

```bash
python3 gates/model_intake.py model.gguf --json --sha256 <expected-sha256>
```

**Diff a chat template** against the upstream original:

```bash
python3 gates/template_diff.py approved.jinja candidate.jinja
```

| Exit code | Verdict | CI action |
|:-:|---|---|
| `0` | `PASS` | Continue to Gate 3 template review |
| `1` | `REVIEW` | Hold for two-person security review |
| `2` | `BLOCK` | Reject the artifact |
| `3` | `ERROR` | Fail closed |

<details>
<summary><b>Defender XDR hunting query (KQL)</b></summary>

```kql
DeviceProcessEvents
| where Timestamp > ago(14d)
| where FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe")
| where ProcessCommandLine has_any (".gguf", "DeflateStream", "Seek(", "FromBase64")
    and ProcessCommandLine has_any ("Start-Process", ".exe", "TEMP", "AppData")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine
```

Full query: [`hunts/defender_gguf_hunt.kql`](hunts/defender_gguf_hunt.kql)
</details>

<details>
<summary><b>The five intake gates</b></summary>

| Gate | When | Stops |
|:-:|---|---|
| `1` &nbsp; Pin + mirror | Pre-download | A new revision sneaking in under an old repo name |
| `2` &nbsp; Structure | Intake | A payload hidden in bytes the runtime never reads |
| `3` &nbsp; Template diff | Intake | Hidden or conditional system instructions |
| `4` &nbsp; Load check | Runtime | Any unapproved file or embedded template |
| `5` &nbsp; Fleet watch | Continuous | Stale approvals and unvetted copies on endpoints |

Full architecture & ownership model: [`docs/five-intake-gates.md`](docs/five-intake-gates.md)
</details>

<details>
<summary><b>Run the test suite</b></summary>

```bash
python3 -m unittest discover -s tests -v
```
</details>

---

<h2><img src="assets/icons/alert.svg" width="20" align="absmiddle">&nbsp; Honest limits</h2>

- A `PASS` verifies **static packaging structure only**. It does not prove weights are free of backdoors.
- Nothing here runs a model, renders templates outside a sandbox, or reads tensor weights unless you pass `--sha256`.
- Every test fixture and demo uses **synthetic, harmless bytes**. No real malware is included.

<h2><img src="assets/icons/book.svg" width="20" align="absmiddle">&nbsp; Sources</h2>

- **Interactive teardown** — [The model was the malware](https://idanshimon.github.io/gguf-model-malware/)
- **Primary report** — Malspark, [GGUF LLM Models with Hidden Malware on Hugging Face](https://malspark.com/blog/malicious-gguf-models-hugging-face) (2,428 downloads across five repos; downloads, not confirmed infections)
- **Format spec** — [GGUF specification](https://github.com/ggml-org/ggml/blob/4b326040f9303c302abf1ab9703261be2286b167/docs/gguf.md) (pinned commit)
- **Related advisory** — [GHSA-56xg-wfcc-g829](https://github.com/abetlen/llama-cpp-python/security/advisories/GHSA-56xg-wfcc-g829) (`llama-cpp-python` unsandboxed Jinja2 SSTI)
- **Frameworks** — [MITRE ATLAS](https://atlas.mitre.org/) `AML.T0010` &nbsp;·&nbsp; OWASP [`LLM03:2025`](https://genai.owasp.org/llmrisk/llm032025-supply-chain/)

---

<p align="center">
  MIT License &nbsp;·&nbsp; Built by <a href="https://idanshimon.github.io/">Idan Shimon</a> &nbsp;·&nbsp; If this kept a bad model off your laptop, leave a star.
</p>
