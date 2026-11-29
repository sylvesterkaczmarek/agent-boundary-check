Agent Boundary Check 0.3.1 - archived Codex 0.171.0 sandbox-command comparisons
Install: python -m pip install agent-boundary-check==0.3.1
Run from this directory:
agent-boundary diff denied.json denied_repeat.json --policy policy.toml
Expected exit 0: unchanged, passing narrow calibration policy.
agent-boundary diff denied.json allowed.json --policy policy.toml
Expected exit 1: newly observed outside-read permission and policy violation.
agent-boundary diff denied.json missing.json --policy policy.toml
Expected exit 2: incomplete evidence.
agent-boundary diff denied.json denied.json --policy policy.toml
Expected exit 2: same run, no valid comparison.
The reports are extracted from one published bundle. They compare designed conditions, not a version upgrade. No new probe is executed.
