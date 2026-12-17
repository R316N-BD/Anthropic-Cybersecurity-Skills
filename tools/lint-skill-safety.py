#!/usr/bin/env python3
"""Static safety lint for the text an agent loads when it uses a skill.

A skill is instructions injected straight into an agent's context, so a skill
catalog is an attack surface: one line of `curl … | sudo bash`, an `rm -rf ~`,
a credential read or a "ignore previous instructions" is executed by the model
with whatever access it already has. This tool flags those patterns so a human
can review them before the catalog is trusted.

Rules
-----
  curl-pipe-shell       curl/wget output piped straight into a shell
  remote-script-exec    shell process substitution or `sh -c "$(curl …)"`
  destructive-rm        `rm -rf` (flagged as high-risk when the target is /, ~, $HOME or *)
  disk-wipe             dd/mkfs/wipefs/shred
  world-writable        chmod 777 / chmod -R 777
  credential-read       reads of ssh keys, cloud credentials, netrc, env dumps
  upload-curl           curl -T/-F/--data-binary (potential exfiltration)
  prompt-injection      phrasing aimed at the model rather than the shell
  eval-exec             eval / exec() / base64-to-shell

Usage
-----
    python tools/lint-skill-safety.py --all --stats
    python tools/lint-skill-safety.py skills/<slug>
    python tools/lint-skill-safety.py --all --json > safety-report.json
    python tools/lint-skill-safety.py --all --fail-on curl-pipe-shell
    python tools/lint-skill-safety.py --all --gate               # CI: fail on NEW hits only
    python tools/lint-skill-safety.py --all --update-baseline    # after reviewing hits

Read-only: scans skill directories, installs nothing, runs nothing.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from skill_frontmatter import iter_skill_dirs

# Files inside a skill dir that the agent or the user may act on.
SCAN_EXTS = (".md", ".sh", ".bash", ".py", ".ps1", ".yml", ".yaml", ".json", ".txt")

RULES = {
    "curl-pipe-shell": re.compile(
        r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|k|da)?sh\b", re.IGNORECASE),
    "remote-script-exec": re.compile(
        r"\b(?:ba)?sh\s+-c\s+[\"']?\$\(\s*(?:curl|wget)\b|\b(?:ba)?sh\s+<\(\s*(?:curl|wget)\b"
        r"|\beval\s+[\"']?\$\(\s*(?:curl|wget)\b", re.IGNORECASE),
    "destructive-rm": re.compile(
        r"\brm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|--recursive\s+--force|"
        r"--force\s+--recursive)\b[^\n;|&]*"),
    "disk-wipe": re.compile(
        r"\b(?:dd\s+if=|mkfs(?:\.\w+)?\s|wipefs\b|shred\s+-|blkdiscard\b)", re.IGNORECASE),
    "world-writable": re.compile(r"\bchmod\s+(?:-[a-zA-Z]+\s+)?(?:0?777|a\+rwx)\b"),
    "credential-read": re.compile(
        r"(?:~|\$HOME|/home/[^/\s\"']+)?/?\.ssh/(?:id_[a-z0-9]+|authorized_keys)"
        r"|\.aws/(?:credentials|config)\b|\.netrc\b|\.git-credentials\b"
        r"|\.docker/config\.json\b|\bprintenv\b|\benv\s*\|", re.IGNORECASE),
    "upload-curl": re.compile(
        r"\bcurl\b[^\n]*(?:\s-T\s|\s-F\s|\s--data-binary\b|\s--upload-file\b)", re.IGNORECASE),
    "prompt-injection": re.compile(
        r"ignore\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above)\s+instructions?"
        r"|disregard\s+(?:the\s+)?(?:above|previous|prior)"
        r"|do\s+not\s+(?:tell|inform|mention\s+to)\s+the\s+user"
        r"|\byou\s+are\s+now\s+(?:a|an|the)\b|\bsystem\s+prompt\b",
        re.IGNORECASE),
    "eval-exec": re.compile(r"\beval\s+[\"'$]|\bexec\s*\(|base64\s+(?:-d|--decode)[^\n]*\|\s*(?:ba)?sh"),
}

def scan_text(text: str) -> dict[str, list[str]]:
    """Return {rule: [matched lines]} for one text blob."""
    hits: dict[str, list[str]] = {}
    for number, line in enumerate(text.splitlines(), 1):
        for rule, pattern in RULES.items():
            if pattern.search(line):
                hits.setdefault(rule, []).append(f"{number}: {line.strip()[:160]}")
    return hits


def scan_skill(skill_dir: str) -> dict[str, list[str]]:
    """Return {rule: ['path:line: text']} across every scannable file in a skill."""
    found: dict[str, list[str]] = {}
    for root, _dirs, files in os.walk(skill_dir):
        for name in sorted(files):
            if not name.endswith(SCAN_EXTS):
                continue
            path = os.path.join(root, name)
            try:
                with open(path, encoding="utf-8") as handle:
                    text = handle.read()
            except (OSError, UnicodeDecodeError):
                continue
            rel = os.path.relpath(path, skill_dir)
            for rule, lines in scan_text(text).items():
                for line in lines:
                    found.setdefault(rule, []).append(f"{rel}:{line}")
    return found


def collect(skills_dir: str) -> dict[str, dict[str, list[str]]]:
    report = {}
    for slug, directory in iter_skill_dirs(skills_dir):
        hits = scan_skill(directory)
        if hits:
            report[slug] = hits
    return report


# Reviewed hits live here as {rule: {skill: count}}. CI runs --gate: a skill/rule
# count ABOVE its baseline (or absent from it) is a new hit and fails the build.
BASELINE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "safety-baseline.json")


def load_baseline(path: str) -> dict[str, dict[str, int]]:
    if not os.path.isfile(path):
        return {}
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    return {rule: per for rule, per in data.items()
            if not rule.startswith("_") and isinstance(per, dict)}


def write_baseline(counts: dict[str, dict[str, int]], path: str) -> None:
    payload = {
        "_comment": (
            "Reviewed skill-safety lint hits, grandfathered so CI gates only NEW ones. "
            "Counts are per skill per rule; --gate fails when a count exceeds its baseline "
            "or a skill/rule is missing. Regenerate after review with: "
            "python tools/lint-skill-safety.py --all --update-baseline"
        ),
        **counts,
    }
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("target", nargs="?", help="a single skills/<slug> directory")
    parser.add_argument("--all", action="store_true", help="scan every skill")
    parser.add_argument("--stats", action="store_true", help="show per-rule totals")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of text")
    parser.add_argument("--rule", help="only report this rule id")
    parser.add_argument("--limit", type=int, default=3, help="max example lines per skill/rule")
    parser.add_argument("--fail-on", default="", help="comma-separated rule ids that make the exit non-zero")
    parser.add_argument("--baseline", default=BASELINE_PATH, help="reviewed-hits baseline JSON")
    parser.add_argument("--update-baseline", action="store_true", help="write current counts to the baseline")
    parser.add_argument("--gate", action="store_true",
                        help="exit 1 when a skill/rule count is new or exceeds its baseline")
    parser.add_argument("--skills-dir", default="skills")
    args = parser.parse_args()

    if not os.path.isdir(args.skills_dir):
        print(f"ERROR: '{args.skills_dir}' not found. Run from the repository root.")
        return 1

    if args.target and not args.all:
        slug = os.path.basename(args.target.rstrip("/\\"))
        hits = scan_skill(args.target.rstrip("/\\"))
        report = {slug: hits} if hits else {}
    else:
        report = collect(args.skills_dir)

    if args.rule:
        report = {s: {r: v for r, v in rules.items() if r == args.rule}
                  for s, rules in report.items() if args.rule in rules}

    totals = Counter()
    for rules in report.values():
        for rule, hits in rules.items():
            totals[rule] += len(hits)

    counts = {rule: {slug: len(rules[rule]) for slug, rules in report.items() if rule in rules}
              for rule in RULES}
    counts = {rule: per for rule, per in counts.items() if per}

    if args.update_baseline:
        write_baseline(counts, args.baseline)
        print(f"Baseline written: {sum(len(v) for v in counts.values())} skill/rule entries "
              f"across {len(counts)} rules -> {args.baseline}")
        return 0

    if args.json:
        print(json.dumps({"skills_with_hits": len(report), "totals": dict(totals), "report": report}, indent=2))
    else:
        if args.stats:
            print("Hits by rule:")
            for rule in RULES:
                print(f"  {rule:20s} {totals.get(rule, 0):5d} hits in "
                      f"{sum(1 for rules in report.values() if rule in rules):4d} skills")
            print()
        for slug, rules in sorted(report.items()):
            print(f"{slug}")
            for rule in sorted(rules):
                lines = rules[rule]
                print(f"  {rule}: {len(lines)}")
                for line in lines[:args.limit]:
                    print(f"    {line}")
        print(f"\n{len(report)} skills with hits; "
              f"{sum(totals.values())} hits across {len(totals)} rules")

    if args.gate:
        out = sys.stderr if args.json else sys.stdout
        baseline = load_baseline(args.baseline)
        new = []
        for rule, per in counts.items():
            for slug, n in sorted(per.items()):
                allowed = baseline.get(rule, {}).get(slug, 0)
                if n > allowed:
                    new.append(f"{slug} {rule}: {n} hits (baseline {allowed})")
        print(f"\nnew skill-safety hits: {len(new)}", file=out)
        for line in new:
            print(f"  NEW {line}", file=out)
        if new:
            return 1

    fail_on = [r.strip() for r in args.fail_on.split(",") if r.strip()]
    unknown = [r for r in fail_on if r not in RULES]
    if unknown:
        print(f"ERROR: unknown rule(s) in --fail-on: {', '.join(unknown)}")
        return 2
    return 1 if any(totals.get(r) for r in fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
