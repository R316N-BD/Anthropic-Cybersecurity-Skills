# Skill Validation Tools

## validate-skill.py

Validate SKILL.md metadata before submitting a PR.

### Usage

```bash
# Validate a single skill
python tools/validate-skill.py skills/my-new-skill/

# Validate all skills
python tools/validate-skill.py --all
```

### What it checks

- SKILL.md exists in the skill directory
- Valid YAML frontmatter (between `---` markers)
- Required fields present: `name`, `description`, `domain`, `subdomain`, `tags`, `version`, `author`, `license`
- Name is kebab-case, 1–64 characters
- Description is at least 50 characters (agentskills.io caps it at 1024; `tools/validate-agentskills.py` enforces that)
- Domain is `cybersecurity`
- Subdomain is from the allowed list
- Tags is a list with at least 2 items

### Requirements

Python 3.8+ and PyYAML (`pip install pyyaml`).

All frontmatter is parsed by `skill_frontmatter.py`, the single PyYAML-backed loader. It replaced three hand-rolled regex parsers that silently truncated multi-line descriptions to their first line — that bug shipped 604 of 817 descriptions broken in `index.json`. Do not reintroduce regex frontmatter parsing; CI fails the build if it detects any.

## lint-skill-safety.py

Static safety scan of the text an agent loads when it uses a skill. A skill is
instructions injected into an agent's context, so risky lines (piped installers,
recursive deletes, credential reads, prompt-injection phrasing) are worth seeing
before the catalog is trusted.

### Usage

```bash
python tools/lint-skill-safety.py --all --stats          # totals plus examples
python tools/lint-skill-safety.py skills/<slug>          # one skill
python tools/lint-skill-safety.py --all --json           # machine-readable
python tools/lint-skill-safety.py --all --rule curl-pipe-shell
python tools/lint-skill-safety.py --all --fail-on curl-pipe-shell   # exit 1 on any hit
python tools/lint-skill-safety.py --all --gate                      # CI: exit 1 on NEW hits only
python tools/lint-skill-safety.py --all --update-baseline           # re-record reviewed hits
```

### Rules

| Rule | Catches |
|---|---|
| `curl-pipe-shell` | `curl`/`wget` output piped into a shell |
| `remote-script-exec` | `sh -c "$(curl …)"`, `bash <(curl …)` |
| `destructive-rm` | `rm -rf` (check the target in the matched line) |
| `disk-wipe` | `dd if=`, `mkfs`, `wipefs`, `shred`, `blkdiscard` |
| `world-writable` | `chmod 777`, `chmod a+rwx` |
| `credential-read` | ssh keys, `.aws/credentials`, `.netrc`, `printenv` |
| `upload-curl` | `curl -T/-F/--data-binary` (possible exfiltration) |
| `prompt-injection` | "ignore previous instructions", "do not tell the user", "system prompt" |
| `eval-exec` | `eval`, `exec(`, base64 piped to a shell |

The scan is read-only and installs nothing. CI runs `--gate` against
`tools/safety-baseline.json`: hits reviewed so far are grandfathered as
per-skill/per-rule counts, and a PR that adds a hit — a new skill or rule entry,
or a count above its baseline — fails the build. After reviewing a new hit,
re-record the baseline with `--update-baseline`. Many security-skill hits are
legitimate (a forensics skill runs `dd`, a prompt-injection skill quotes attack
strings), which is why the baseline exists rather than a clean tree.

## test_issue_188_dependencies.py

Regression check for issue #188: fails if any skill instructs
`pip install <name>` (also `pipx`, `uv pip`, `python -m pip`, flags such as
`--upgrade`) for the known-wrong PyPI names. Runs in CI.
