# Agent Guidelines

## Important workflow

1. Understand the problem. Ask questions
2. Use red/green (tdd). Test must fail before changes are made
3. Always update documentation after making changes

## Requirements

`requirements.yaml` is the source of truth for what ublproxy must do and why. `web/requirements.yaml` adds the website's requirements. Read the ones that apply before making changes, and use the `requirements-yaml` skill to edit them. Implementation details are not requirements: put them, and the reasoning behind them, in code comments or the docs listed there.

```bash
node .agents/skills/requirements-yaml/scripts/check.mts check --strict
```

## Temporary files

Temporary files (screenshots, traces, recordings, etc.) must be stored in `tmp/`. This directory is gitignored. Never write temporary files to the project root or other directories.

```bash
curl -s --proxy https://127.0.0.1:8443 --proxy-insecure -k https://example.com > tmp/response.html
playwright-cli -s=proxy screenshot --filename=tmp/screenshot.png
```
