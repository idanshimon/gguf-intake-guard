<p align="center">
  <img src="assets/banner.png" alt="gguf-intake-guard — check a local model before you load it" width="100%">
</p>

<p align="center">
  <a href="https://github.com/idanshimon/gguf-intake-guard/actions/workflows/ci.yml"><img src="https://github.com/idanshimon/gguf-intake-guard/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/python-3-00f0ff?logo=python&logoColor=white" alt="Python 3">
  <img src="https://img.shields.io/badge/dependencies-zero-b6ff3b" alt="zero dependencies">
  <img src="https://img.shields.io/badge/runs-offline-ff2bd6" alt="offline">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT"></a>
</p>

<h3 align="center">Your local LLM answers the question.<br>And, at the top, runs a hidden trojan. 🧨</h3>

<p align="center">
  <b>gguf-intake-guard</b> checks a <code>.gguf</code> model file <i>before</i> it reaches a laptop or an agent.<br>
  No inference. No template rendering. No dependencies. No internet.
</p>

<p align="center">
  <a href="https://idanshimon.github.io/gguf-model-malware/"><img src="https://img.shields.io/badge/📖_READ_THE_ARTICLE-The_model_was_the_malware_→-ff2bd6?style=for-the-badge&labelColor=1b2150" alt="Read the article: The model was the malware" height="40"></a>
</p>

<p align="center">
  <sub>Interactive teardown: live attack simulator · animated GGUF byte map · the implant · how to defend</sub>
</p>

<p align="center">
  <a href="#-try-it-in-10-seconds">Try it</a> ·
  <a href="#-the-attack-in-30-seconds">The attack</a> ·
  <a href="#%EF%B8%8F-whats-in-the-box">What's inside</a> ·
  <a href="#-use-it">Use it</a> ·
  <a href="https://idanshimon.github.io/gguf-model-malware/">Interactive teardown ↗</a>
</p>

---

## ⚡ Try it in 10 seconds

No models, no malware. The demo builds four tiny synthetic `.gguf` files and scans them.

```bash
git clone https://github.com/idanshimon/gguf-intake-guard.git
cd gguf-intake-guard
python3 examples/demo.py
```

<p align="center"><img src="assets/demo.svg" alt="Demo output: clean PASS, appended-tail REVIEW, poisoned-template REVIEW, overlapping-tensors BLOCK; agent guard ALLOW benign, BLOCK tail-carve" width="820"></p>

---

## 🧨 The attack in 30 seconds

In November 2026, working local models appeared on Hugging Face under names copied from real releases. [Malspark](https://malspark.com/blog/malicious-gguf-models-hugging-face) found what was inside:

| | Step | Why nobody noticed |
|:-:|---|---|
| 🧠 | A real model that answers well | It *is* a real model |
| 🧱 | An 11 MB Windows RAT appended **after the last tensor** | Runtimes never read those bytes |
| ⏳ | Two to four days of waiting | Early checks of the template were clean |
| 📜 | One metadata field changed: `tokenizer.chat_template` | The user never sees the template |
| 💥 | Every reply now starts with a PowerShell line that carves the tail out of the `.gguf` and runs it | It looks like part of a helpful answer |

<p align="center"><img src="assets/attack.png" alt="What the user sees vs. what the model receives — a safe, defanged simulation" width="560"></p>

No code runs when a GGUF loads. The template did exactly what templates are allowed to do. **This is prompt injection shipped inside the model file.**

> 📖 **Want the full story?** Read [**The model was the malware**](https://idanshimon.github.io/gguf-model-malware/) — type a prompt into the live simulator and watch what the model really receives.

---

## 🛡️ What's in the box

| | Tool | Catches | Needs |
|:-:|---|---|---|
| 🔬 | [`gates/model_intake.py`](gates/model_intake.py) | Bytes after the last tensor, non-zero padding, overlapping tensors, suspicious templates, SHA-256 mismatch | stdlib only |
| 🧪 | [`gates/template_diff.py`](gates/template_diff.py) | Hidden instructions — including ones that appear **only when a shell tool is offered** | `jinja2` (sandboxed) |
| 🚧 | [`gates/agent_guard.py`](gates/agent_guard.py) | An agent about to run a model-suggested command that carves a model file, decodes a payload, or drops to `%TEMP%` | stdlib only |
| 🔎 | [`hunts/defender_gguf_hunt.kql`](hunts/defender_gguf_hunt.kql) | PowerShell touching `.gguf` files and dropping executables, in Defender XDR | Defender XDR |

Two rules hold it all together:

> **1. Approve exact file bytes, not a repository name.**<br>
> **2. Load the chat template from your approval record, not from the file.**

---

## 🚀 Use it

**Scan a model** (fast — never reads the weights):

```bash
python3 gates/model_intake.py model.gguf --json
```

**Pin it** to the exact bytes you approved:

```bash
python3 gates/model_intake.py model.gguf --json --sha256 <expected-sha256>
```

**Diff a chat template** against the publisher's original:

```bash
python3 gates/template_diff.py approved.jinja candidate.jinja
```

| Exit | Verdict | What to do |
|:-:|---|---|
| `0` | 🟢 `pass` | Continue to template review |
| `1` | 🟡 `review` | Hold for two-person review |
| `2` | 🔴 `block` | Reject the file |
| `3` | ⚫ `error` | Fail closed |

Drop it into CI and let the exit code do the gating.

<details>
<summary><b>🔎 Peek at the Defender XDR hunt</b></summary>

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
<summary><b>🧱 The five intake gates</b></summary>

| Gate | When | Stops |
|:-:|---|---|
| 1 · Pin + mirror | Before download | A new revision sneaking in under the same name |
| 2 · Structure | Intake | A payload hidden in bytes the runtime never reads |
| 3 · Template | Intake | Hidden instructions |
| 4 · Load check | Runtime | Anything that skipped gates 1–3 |
| 5 · Fleet watch | Always | Stale approvals and unvetted copies |

Full design: [`docs/five-intake-gates.md`](docs/five-intake-gates.md)
</details>

<details>
<summary><b>🧪 Run the tests</b></summary>

```bash
python3 -m unittest discover -s tests -v
```
</details>

---

## ⚠️ Honest limits

- A `pass` means the **file structure** checks out. It does not prove the weights are free of backdoors.
- Nothing here runs a model, renders a template outside a sandbox, or reads weights unless you pass `--sha256`.
- Every fixture and demo uses **synthetic, harmless bytes**. No real malware is included.

## 📚 Sources

- Malspark — [GGUF LLM Models with Hidden Malware on Hugging Face](https://malspark.com/blog/malicious-gguf-models-hugging-face) (2,428 downloads across five repos — downloads, not confirmed infections)
- [GGUF specification](https://github.com/ggml-org/ggml/blob/4b326040f9303c302abf1ab9703261be2286b167/docs/gguf.md) (pinned commit)
- [GHSA-56xg-wfcc-g829](https://github.com/abetlen/llama-cpp-python/security/advisories/GHSA-56xg-wfcc-g829) — a separate, related template-renderer bug
- [MITRE ATLAS](https://atlas.mitre.org/) `AML.T0010` · OWASP [`LLM03:2025`](https://genai.owasp.org/llmrisk/llm032025-supply-chain/)
- Interactive teardown — [The model was the malware](https://idanshimon.github.io/gguf-model-malware/)

---

<p align="center">MIT · built by <a href="https://idanshimon.github.io/">Idan Shimon</a> · if this kept a bad model off your laptop, leave a ⭐</p>
