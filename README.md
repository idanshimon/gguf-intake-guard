# gguf-intake-guard

Offline, zero-dependency defensive intake checks for `.gguf` model files — companion toolkit to **[The model was the malware: inside the Mir2k / ollie GGUF campaign](https://idanshimon.github.io/gguf-model-malware/)** on [Beyond AI](https://idanshimon.github.io/).

## Why this exists

GGUF runtimes read only the byte ranges referenced by tensor descriptors and silently ignore bytes appended past the final tensor. Combined with an embedded `tokenizer.chat_template` that chat UIs hide from the user, a working local model can carry an appended payload and trigger it days later with a one-field template edit.

This repository provides the concrete intake gates and hunting rules described in the teardown:

| File | Gate / Role | Dependencies |
|---|---|---|
| [`gates/model_intake.py`](gates/model_intake.py) | **Gate 2:** Bounded, offline GGUF v2/v3 structural scanner (trailing bytes, nonzero padding, tensor overlaps, exact GGML block sizing, template heuristics, optional SHA-256 check) | Python 3 stdlib only |
| [`gates/template_diff.py`](gates/template_diff.py) | **Gate 3:** Sandboxed Jinja2 chat-template diff across a 4-scenario suite (including a shell-tool scenario) | `jinja2` |
| [`gates/agent_guard.py`](gates/agent_guard.py) | **Agent Guard:** Pre-execution shell filter blocking GGUF tail-carving, encoded PowerShell, and temp-drop execution | Python 3 stdlib only |
| [`hunts/defender_gguf_hunt.kql`](hunts/defender_gguf_hunt.kql) | **Gate 5 / SOC:** Microsoft Defender XDR KQL hunting query | Defender XDR |
| [`docs/five-intake-gates.md`](docs/five-intake-gates.md) | Architecture reference for all 5 intake gates | — |

## Quickstart

### 1. Run Gate 2 static intake on a `.gguf` file

```bash
python3 gates/model_intake.py /path/to/model.gguf --json
```

With full-file SHA-256 verification against your manifest:

```bash
python3 gates/model_intake.py /path/to/model.gguf --json --sha256 <64-hex-sha256>
```

**Exit codes:**
- `0` (`pass`) — static packaging checks passed (does **not** prove weights are backdoor-free)
- `1` (`review`) — trailing bytes, nonzero padding, suspicious template tokens, or budget cap reached
- `2` (`block`) — confirmed SHA-256 mismatch, overlapping tensors, or out-of-file tensor range
- `3` (`error`) — malformed/unsupported GGUF, symlink, or file changed during scan

### 2. Run Gate 3 sandboxed template diff

```bash
python3 gates/template_diff.py approved_baseline.jinja candidate.jinja
```

### 3. Run the offline synthetic test suite

No real models or malware samples are included. The test suite builds real-byte synthetic `.gguf` fixtures in a temporary directory and verifies trailing payloads, nonzero padding, overlapping tensors, sparse 1 GiB gap bounds, poisoned templates, and agent-guard blocks:

```bash
python3 -m unittest discover -s tests -v
```

## Scope & limits

- A `pass` from `model_intake.py` covers static packaging structure only. It does **not** detect weight-level backdoors, zero-scale covert channels, or obfuscated prompt injection that avoids heuristic patterns.
- Templates are never rendered or executed by `model_intake.py`.
- All examples and tests use synthetic benign bytes.

## License

MIT — see [LICENSE](LICENSE).
