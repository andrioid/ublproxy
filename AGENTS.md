# Agent Guidelines

## Important workflow

1. Understand the problem. Ask questions
2. Use red/green (tdd). Test must fail before changes are made
3. Keep documentation current where it belongs. A test or code comment can be the only documentation update a change needs.

## Requirements

`requirements.yaml` is the source of truth for what ublproxy must do and why. `web/requirements.yaml` adds the website's requirements. Read the ones that apply before making changes, and use the `requirements-yaml` skill to edit them.

```bash
node .agents/skills/requirements-yaml/scripts/check.mts check --strict
```

## Documentation

Capture expected behavior and edge cases in tests. Explain implementation decisions in comments near the relevant code. Update user guides when instructions for users change.

Reserve `CONTRIBUTING.md` for contributor guidance on setup, workflow, project structure and conventions. Avoid repeating requirements, test cases or implementation details there.

## Temporary files

Temporary files (screenshots, traces, recordings, etc.) must be stored in `tmp/`. This directory is gitignored. Never write temporary files to the project root or other directories.

```bash
curl -s --proxy https://127.0.0.1:8443 --proxy-insecure -k https://example.com > tmp/response.html
playwright-cli -s=proxy screenshot --filename=tmp/screenshot.png
```
