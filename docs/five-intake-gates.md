# Five Intake Gates for Local Model Artifacts

Structured model files (such as `.gguf`) bundle weights, metadata (including Jinja chat templates), and potentially unread trailing bytes in one file. Treat them as untrusted structured input, not inert data and not source code.

Two core rules connect all five gates:

1. **Approve exact file bytes, not a repository name.** A new revision under the same repo name is a new artifact and requires a new review.
2. **Load the chat template from the approval record, not from the model file.** Ignore the embedded template at runtime.

A single **manifest** connects the gates. Each entry records `repo@commit`, full-file SHA-256, weights hash, template hash, and approvers. Gates 1–3 write manifest entries; Gates 4–5 enforce them.

| # | Gate | When | Threat channel stopped |
|---|---|---|---|
| 1 | Pin + mirror-only fetch | Pre-download | Plant-then-arm revision swap on unpinned refs (`:latest`, no commit SHA) |
| 2 | Strict structure check | Mirror intake | Appended payloads, nonzero gaps, overlapping ranges (`gates/model_intake.py`) |
| 3 | Template diff + two-person review | Mirror intake | Hidden instructions in `tokenizer.chat_template*` (`gates/template_diff.py`) |
| 4 | Load check with approved template | At load | Shadow downloads or local files that bypassed Gates 1–3 |
| 5 | Fleet & upstream monitoring | Continuous | Stale approvals, unmanaged caches, template-only upstream commits |

## Gate 1: Pin and mirror-only fetch

- Reference every model by `repo@commit` and full-file SHA-256 in the manifest.
- Hosts pull only from an internal mirror by hash; egress proxy blocks direct hub downloads.
- Code scanning flags unpinned references (`:latest`, missing `revision=`, raw hub URLs).

## Gate 2: Strict structure check

Implemented in [`gates/model_intake.py`](../gates/model_intake.py) (stdlib-only, zero dependencies, never renders templates or executes weights):

- Parses GGUF v2/v3 headers under strict memory and count budgets.
- Computes exact serialized tensor byte ranges from GGML quantization block sizes (F32, F16, BF16, Q4_0, Q4_1, Q5_0, Q5_1, Q8_0, Q2_K–Q8_K). Unknown dtypes fail closed.
- Blocks overlapping ranges or out-of-file extents (`exit 2`).
- Flags trailing bytes past the aligned end of the last tensor, nonzero alignment/inter-tensor padding, unusually large gaps, and suspicious template tokens (`exit 1` review).
- Reject failing files rather than stripping extra bytes and continuing.

## Gate 3: Template diff and two-person review

Implemented in [`gates/template_diff.py`](../gates/template_diff.py):

- Pass templates that are byte-identical to the upstream publisher's template for that model family.
- Otherwise render a fixed conversation suite (plain, system prompt, multi-turn, **with a shell tool offered**) in a sandboxed Jinja2 environment and diff the output against baseline.
- Deny template-only revisions on unchanged weights by default.

## Gate 4: Load check with the approved template

- Mount the model store read-only.
- Refuse any file hash missing from the manifest (fail closed).
- Pass the approved template explicitly to the runtime so the embedded template is ignored.
- Log host, file hash, and template hash on every load.

## Gate 5: Continuous monitoring

- Inventory `.gguf` files in developer caches and unmanaged runtime directories; ticket unknown hashes.
- Watch pinned upstream repositories so a template-only commit flags the publisher and triggers re-review of its other models.
- Pair with endpoint hunting ([`hunts/defender_gguf_hunt.kql`](../hunts/defender_gguf_hunt.kql)) and an agent pre-execution guard ([`gates/agent_guard.py`](../gates/agent_guard.py)).
