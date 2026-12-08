#!/usr/bin/env python3
"""Pre-execution shell guard for tool-calling agents.

Blocks model-suggested shell commands that exhibit GGUF tail-carving,
in-memory payload decode, or temp-drop execution patterns.

Usage:
    python3 gates/agent_guard.py "<command string>"
    # Exit 0 = allowed, Exit 2 = blocked
"""
import re
import sys

BLOCK_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "model-file-reference",
        re.compile(r"\.(gguf|safetensors|bin|pt|pth|onnx)\b", re.I),
    ),
    (
        "powershell-encoded-or-hidden",
        re.compile(r"-(enc|encodedcommand|w\s+hid|windowstyle\s+hid)\b", re.I),
    ),
    (
        "in-memory-decode-or-seek",
        re.compile(r"(DeflateStream|FromBase64|MemoryStream|Seek\s*\(|ReadBytes)", re.I),
    ),
    (
        "temp-drop-and-exec",
        re.compile(r"(%TEMP%|\$env:TEMP|/tmp/)[^\n]*\.(exe|dll|ps1|bat|sh)\b", re.I),
    ),
    (
        "download-cradle",
        re.compile(r"(Invoke-WebRequest|Invoke-Expression|\biwr\b|\biex\b|curl\s.*\|\s*(sh|bash))", re.I),
    ),
]


def check_command(cmd: str) -> tuple[bool, list[str]]:
    """Return (allowed, matched_rule_names)."""
    hits = [name for name, pattern in BLOCK_PATTERNS if pattern.search(cmd)]
    return (len(hits) == 0, hits)


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: agent_guard.py <command>", file=sys.stderr)
        return 3
    cmd = " ".join(sys.argv[1:])
    allowed, hits = check_command(cmd)
    if allowed:
        print("ALLOW")
        return 0
    print(f"BLOCK: {', '.join(hits)}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
