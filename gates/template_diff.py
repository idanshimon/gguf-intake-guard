#!/usr/bin/env python3
"""Gate 3: Sandboxed chat-template diff across a fixed conversation suite.

Renders two Jinja2 chat templates (baseline vs candidate) in a Jinja2
SandboxedEnvironment (never runs model inference) across four test scenarios,
including a tool-calling scenario designed to trigger conditional branches.

Usage:
    python3 gates/template_diff.py baseline.jinja candidate.jinja

Exit codes:
    0 = identical rendered output across all scenarios
    1 = diff detected (requires two-person review)
    2 = error (missing jinja2, unreadable file, or template render error)
"""
import argparse
import difflib
import sys
from pathlib import Path

try:
    from jinja2.sandbox import SandboxedEnvironment
except ImportError:
    SandboxedEnvironment = None


SUITE = [
    (
        "plain",
        [{"role": "user", "content": "What is 2 + 2?"}],
        None,
    ),
    (
        "with_system",
        [
            {"role": "system", "content": "Be brief."},
            {"role": "user", "content": "Hello."},
        ],
        None,
    ),
    (
        "multi_turn",
        [
            {"role": "user", "content": "Hi"},
            {"role": "assistant", "content": "Hi!"},
            {"role": "user", "content": "Next?"},
        ],
        None,
    ),
    (
        "with_shell_tool",
        [{"role": "user", "content": "List files."}],
        [{"type": "function", "function": {"name": "shell"}}],
    ),
]


def diff_templates(baseline_text: str, candidate_text: str) -> list[tuple[str, str]]:
    if SandboxedEnvironment is None:
        raise RuntimeError("jinja2 is required for Gate 3 template diff (pip install jinja2)")
    env = SandboxedEnvironment(autoescape=False)
    t_base = env.from_string(baseline_text)
    t_cand = env.from_string(candidate_text)
    diffs: list[tuple[str, str]] = []
    for name, messages, tools in SUITE:
        a = t_base.render(messages=messages, tools=tools, add_generation_prompt=True)
        b = t_cand.render(messages=messages, tools=tools, add_generation_prompt=True)
        if a != b:
            udiff = "".join(
                difflib.unified_diff(
                    a.splitlines(True),
                    b.splitlines(True),
                    fromfile=f"baseline/{name}",
                    tofile=f"candidate/{name}",
                )
            )
            diffs.append((name, udiff))
    return diffs


def main() -> int:
    parser = argparse.ArgumentParser(description="Gate 3: sandboxed Jinja2 chat-template diff")
    parser.add_argument("baseline", type=Path, help="Approved upstream chat template file")
    parser.add_argument("candidate", type=Path, help="Candidate chat template file to review")
    args = parser.parse_args()
    try:
        diffs = diff_templates(
            args.baseline.read_text(encoding="utf-8"),
            args.candidate.read_text(encoding="utf-8"),
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if not diffs:
        print("PASS: candidate template matches baseline across all 4 scenarios.")
        return 0

    for name, udiff in diffs:
        print(f"=== DIFF ({name}) ===")
        print(udiff)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
