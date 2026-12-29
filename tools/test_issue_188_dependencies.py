#!/usr/bin/env python3
"""Regression check for the literal incorrect pip install references in #188.

Run from any directory: python tools/test_issue_188_dependencies.py
Read-only; no package installation, imports of skill code, or network access.
This checks known bad names in literal single-line installer commands, not
package ownership, shell expansion, or requirements files generally.
Run the isolated fixtures: python tools/test_issue_188_dependencies.py --self-test
"""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAMES = (
    "aleapp", "cobalt-strike-parser", "frida-ios-dump", "graphql-cop",
    "ileapp", "jwt_tool", "kubiscan", "nosqli", "nosqlmap", "pypi-scan",
    "pyusn", "sstimap", "xlmdeobfuscator", "zsteg",
)
# Match the installer and its argument text up to a Markdown/shell delimiter.
# This is intentionally a conservative text check, not a shell interpreter.
COMMAND = re.compile(
    r"(?<![\w.-])(?:python(?:3(?:\.\d+)?)?\s+-m\s+pip|uv\s+pip|pipx|pip3?)"
    r"\s+install\b([^`;|&#\r\n]*)", re.IGNORECASE
)
PACKAGE_TOKEN = re.compile(
    r"(?:^|\s)[\"']?([A-Za-z0-9][A-Za-z0-9._-]*)"
    r"(?=$|[\s\"'\[<>=!~@])"
)


def normalize(name):
    # PyPI distribution names treat runs of these separators equivalently.
    return re.sub(r"[-_.]+", "-", name).lower()


BLOCKED = {normalize(name) for name in NAMES}


def install_references(line):
    for command in COMMAND.finditer(line):
        for token in PACKAGE_TOKEN.finditer(command.group(1)):
            name = token.group(1)
            if normalize(name) in BLOCKED:
                yield name


class RegressionFixtures(unittest.TestCase):
    def test_known_names(self):
        for name in NAMES:
            with self.subTest(name=name):
                self.assertEqual(list(install_references("pip install " + name)), [name])

    def test_variants(self):
        cases = (
            ("python3.12 -m pip install --upgrade benign jwt-tool==1", ["jwt-tool"]),
            ("pipx install 'ILEAPP'", ["ILEAPP"]),
            ("uv pip install benign \"jwt.tool[extra]>=1\"", ["jwt.tool"]),
            ("pip3 install --user ileapp jwt_tool", ["ileapp", "jwt_tool"]),
            ("use `pip install benign jwt_tool`", ["jwt_tool"]),
            ("pip install benign; pip install ileapp", ["ileapp"]),
        )
        for line, expected in cases:
            with self.subTest(line=line):
                self.assertEqual(list(install_references(line)), expected)

    def test_nonmatches(self):
        for line in (
            "pip install benign",
            "pip install ileapp-helper jwt_toolkit",
            "pip install --index-url https://example.invalid/jwt_tool benign",
            "pip install benign; echo jwt_tool",
            "pip install benign # jwt_tool",
            "jwt_tool is not a verified package",
        ):
            with self.subTest(line=line):
                self.assertEqual(list(install_references(line)), [])


def main():
    paths = sorted((ROOT / "skills").rglob("*.md"))
    if not paths:
        print("ERROR: no skill Markdown files found", file=sys.stderr)
        return 2
    failures = []
    for path in paths:
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for name in install_references(line):
                failures.append(f"{path.relative_to(ROOT)}:{number}: {name}")
    for failure in failures:
        print(f"FAIL {failure}")
    print(f"Issue #188 literal install references: {len(failures)}")
    return int(bool(failures))


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        unittest.main(argv=[sys.argv[0]])
    else:
        sys.exit(main())
