# Contributing to Warden

Start from a clean clone with Python 3.12+, Git and Node.js 22 for optional signing tests. No model key, service account or monitored repository is needed.

```sh
python -B -X utf8 -m unittest discover -s tests
python -m warden start --once
```

Use a temporary directory outside the checkout. Test data must be synthetic. Add a regression case for changed behavior and include new public files in `scripts/build_release.py`. For changes to registration, event identity or approvals, cover restarts, unavailable observations and scope changes. See [release checks](docs/RELEASING.md).

Open a focused PR with rationale and test results. Keep unrelated changes separate. Only submit material you have the right to share under AGPL-3.0-or-later. Preserve third-party notices. A maintainer reviews and merges changes. Do not commit credentials, private issue text, live state, deployment logs or a local registry.

阅读[安全反馈流程](SECURITY.md)后再报告涉及凭据、权限或数据的问题。欢迎用中文或英文提交改进。
