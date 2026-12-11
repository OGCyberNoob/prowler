#!/usr/bin/env python3
"""Structural lint for azcli-checks PowerShell checks (works without pwsh installed).

Usage: python3 dev/lint_ps1.py azurecli-checks/checks/*/*/*.ps1

Checks: here-string open/close, bracket balance outside strings/comments,
trailing whitespace after line-continuation backticks, bash leftovers,
un-wrapped Az-Json/Arm-Rows assignments, backtick literals inside "..." strings,
the common.ps1 dot-source line, and unknown helper names."""
import re
import sys

HELPERS = {"az-json", "az-jsonsoft", "az-try", "rest-rows", "rest-json", "graph-rows", "arm-rows",
           "emit", "emit-rows", "cfg", "cfg-list", "cfg-contains", "days-since", "days-until",
           "version-ge", "is-true", "rg-fromid", "rg-selected", "get-selectedrgs", "sub-args"}
BASH_LEFTOVERS = [r"^\s*fi\s*$", r"^\s*done\b", r"\bthen\s*$", r"\[\[ ", r"\$\{[A-Za-z_]+,,\}",
                  r"\bemit_rows\b", r"\baz_tsv\b", r"\brest_tsv\b", r"\barm_rows\b", r"\bgraph_rows\b",
                  r"\brg_selected\b", r"\btsv_safe\b", r"<<<", r"\bIFS=", r"\\`", r"^\s*local\s",
                  r"\$\(\(", r"source \""]


def lint(path):
    errs = []
    text = open(path, encoding="utf-8").read()
    if "\r" in text:
        errs.append("CRLF line endings")
    if any(ord(ch) > 127 for ch in text):
        errs.append("non-ASCII characters")
    if ". (Join-Path $env:AZCC_LIB 'common.ps1')" not in text:
        errs.append("missing common.ps1 dot-source line")
    lines = text.split("\n")
    stack = []
    in_here = None  # "'" or '"'
    in_block_comment = False
    for n, line in enumerate(lines, 1):
        if in_here:
            if line.startswith(in_here + "@"):
                in_here = None
                rest = line[2:]
            elif line.lstrip().startswith(in_here + "@"):
                errs.append(f"{n}: here-string terminator must start at column 0")
                in_here = None
                rest = line.lstrip()[2:]
            else:
                continue
        else:
            rest = line
        if in_block_comment:
            if "#>" in rest:
                in_block_comment = False
                rest = rest.split("#>", 1)[1]
            else:
                continue
        code_line = rest
        if re.search(r"`[ \t]+$", code_line):
            errs.append(f"{n}: whitespace after line-continuation backtick")
        for pat in BASH_LEFTOVERS:
            if re.search(pat, code_line) and not code_line.lstrip().startswith("#"):
                errs.append(f"{n}: bash leftover /{pat}/: {code_line.strip()[:80]}")
        if re.search(r"^\s*\$\w+\s*=\s*(Az-Json|Az-JsonSoft|Arm-Rows|Graph-Rows|Rest-Rows)\b", code_line, re.I):
            errs.append(f"{n}: wrap the result in @(...): {code_line.strip()[:80]}")
        # scan characters
        i = 0
        L = len(rest)
        while i < L:
            ch = rest[i]
            if ch == "#" :
                if rest[i:i+2] == "<#" or (i > 0 and rest[i-1] == "<"):
                    pass
                break
            if rest.startswith("<#", i):
                end = rest.find("#>", i + 2)
                if end < 0:
                    in_block_comment = True
                    break
                i = end + 2
                continue
            if rest.startswith("@'", i) or rest.startswith('@"', i):
                if rest[i+2:].strip() == "":
                    in_here = rest[i+1]
                    break
                errs.append(f"{n}: here-string opener must end the line")
            if ch == "'":
                end = rest.find("'", i + 1)
                while end >= 0 and end + 1 < L and rest[end + 1] == "'":
                    end = rest.find("'", end + 2)
                if end < 0:
                    errs.append(f"{n}: unterminated single-quoted string (multi-line strings are not allowed)")
                    break
                i = end + 1
                continue
            if ch == '"':
                j = i + 1
                depth = 0
                while j < L:
                    c = rest[j]
                    if c == "`":
                        if j + 1 < L and rest[j+1] == "`" and depth == 0:
                            errs.append(f"{n}: backtick literal inside a double-quoted string (use a single-quoted here-string)")
                        j += 2
                        continue
                    if rest.startswith("$(", j):
                        depth += 1
                        j += 2
                        continue
                    if c == ")" and depth:
                        depth -= 1
                    if c == '"' and depth == 0:
                        break
                    j += 1
                if j >= L:
                    errs.append(f"{n}: unterminated double-quoted string")
                    break
                seg = rest[i:j+1]
                if re.search(r"`(true|false|null|\[|\{)", seg):
                    errs.append(f"{n}: JMESPath backtick literal inside \"...\": {seg[:60]}")
                i = j + 1
                continue
            if ch == "`":
                i += 2
                continue
            if ch in "({[":
                stack.append((ch, n))
            elif ch in ")}]":
                want = {")": "(", "}": "{", "]": "["}[ch]
                if not stack or stack[-1][0] != want:
                    errs.append(f"{n}: unbalanced '{ch}'")
                else:
                    stack.pop()
            i += 1
    if in_here:
        errs.append("unterminated here-string")
    for ch, n in stack:
        errs.append(f"{n}: unclosed '{ch}'")
    for m in re.finditer(r"(?m)^\s*(?:\$\w+\s*=\s*)?@?\(?\s*([A-Z][a-z]+-[A-Za-z]+)\b", text):
        name = m.group(1).lower()
        if (name.startswith(("az-", "rest-", "graph-", "arm-", "emit-", "cfg-", "days-", "rg-", "is-"))
                and name not in HELPERS):
            errs.append(f"unknown helper '{m.group(1)}'")
    return errs


def main():
    bad = 0
    for path in sys.argv[1:]:
        errs = lint(path)
        if errs:
            bad += 1
            print(path)
            for e in errs:
                print("   ", e)
    print(f"{len(sys.argv) - 1} files, {bad} with problems")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
