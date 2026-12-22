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

## AI-Assisted Contributions

AI assistance is welcome. The same quality standards apply regardless of how a patch was written:

- **You are responsible for the diff.** Only submit code you have read, understood, and can explain during review.
- **Test before opening.** Run the local test and build checks listed above and verify the actual behavior; generated code that merely compiles is not enough.
- **Disclosure is optional, and welcome.** You are not required to disclose AI assistance, though noting it in the PR description can be helpful context for reviewers.
- **No drive-by slop.** Bulk-generated, untested, or clearly unreviewed pull requests will be closed.

## Finding Issues

Check open issues labeled `good first issue`, `help wanted`, `bug`, or `enhancement`. Feel free to open a PR directly without waiting for assignment.