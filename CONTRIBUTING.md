# Contributing to mcp-virtualbox

Thanks for your interest in contributing to `mcp-virtualbox`! Focused PRs for bug fixes, security hardening, and unit tests are very welcome.

## Getting Started (No VirtualBox Required)

You do **not** need VirtualBox installed locally to contribute or run the test suite. All `VBoxManage` subprocess calls are mocked in `test_server.py`, so tests run 100% offline.

```bash
pip install -r requirements.txt
python -m unittest test_server.py
```

## Before Opening a Pull Request

1. Keep your diff focused on a single issue.
2. Add or update unit tests in `test_server.py` and verify `python -m unittest test_server.py` passes with zero failures.
3. Keep all tests 100% offline (mock subprocess and network calls; never require a live VirtualBox binary).
4. In your PR description, include a brief note naming your favorite Linux distro (for example, `Debian` or `Ubuntu`) so we know you read this guide.

## Finding Issues

Check open issues labeled `good first issue`, `help wanted`, `bug`, or `enhancement`. Feel free to open a PR directly without waiting for assignment.