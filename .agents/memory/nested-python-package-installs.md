---
name: Nested Python package installs
description: How workspace package installation behaves when testing a Python package inside this monorepo.
---

Installing Python packages through the workspace integration ran `uv add` against the workspace root, changing the root `pyproject.toml` and `uv.lock` rather than the nested SDK project.

**Why:** The workspace package installer targets the root Python project, even when the package being tested has its own manifest.

**How to apply:** Before using that installer for a nested Python project, check whether the root dependency files should change. Prefer the nested project's own declared dependencies for validation, and verify root metadata and lock files remain unchanged afterward.
