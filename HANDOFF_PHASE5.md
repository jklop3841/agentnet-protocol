# Phase 5 Handoff (v0.1.0-alpha.1)

## Positioning

- Label: `Engineering Alpha`
- One-line description:
  - Deterministic, signed, auditable agent intent protocol.

## Version Freeze

- TS SDK: `sdk/ts/package.json` -> `0.1.0-alpha.1`
- TS CLI: `tools/ts_cli/package.json` -> `0.1.0-alpha.1`
- Python SDK: `sdk/py/pyproject.toml` -> `0.1.0-alpha.1`
- TS dependency pins are exact versions in `sdk/ts/package.json`

## Stage 1 (Now): GitHub Release

1. Run acceptance:
   - `.\scripts\acceptance.ps1`
2. Create tag:
   - `git tag v0.1.0-alpha.1`
3. Push tag:
   - `git push origin v0.1.0-alpha.1`
4. Create GitHub Release:
   - Title: `v0.1.0-alpha.1`
   - Body: paste `RELEASE_NOTES_v0.1.0-alpha.1.md`
5. Upload demo screenshots:
   - positive verify output
   - tamper-fail output

## Stage 2 (1-2 weeks): Ecosystem Release

- npm publish workflow for TS SDK/CLI
- PyPI publish workflow for Python SDK/CLI
- CI automation (tests + crosscheck + demo smoke)
- README polish to documentation-grade style

## Risks to Avoid

- Do not change canon/sign rules in v0.1 line
- Do not add adapters/API integrations before release stabilization
- Do not add chain backends or UI in this release cycle

## Open Deliverables For Next Iteration

- GitHub Actions CI
- Package metadata hardening (license classifiers, long descriptions)
- Changelog cadence and release process template
