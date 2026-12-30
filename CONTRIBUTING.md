# Contributing to Veyltrace

Start with the [development guide](docs/Development.md). For a bug report, include the operating system, Python version, steps to reproduce and a small fictional example. Report security issues through the [security policy](SECURITY.md).

## Before submitting a change

1. Keep the change focused and include a regression test. Use invented records and documentation IP ranges.
2. Preserve case boundaries, original event citations and explicit coverage gaps. A review decision must never trigger an action on a machine or network.
3. Run the Python suite and the offline check. For dashboard changes, run both JavaScript checks described in the development guide.
4. Update the relevant documentation. Describe the behavior, test results and any untested platforms in the pull request.

Do not commit databases, exports, recovered production logs, credentials, local environments or dependency caches.
