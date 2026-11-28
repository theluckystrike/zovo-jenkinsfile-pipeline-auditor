# Changelog

## 0.1.0 - 2026-11-28

- Initial release of Jenkinsfile Pipeline Auditor for VS Code and Open VSX.
- Offline static parser for Declarative and Scripted `Jenkinsfile`, `Jenkinsfile.*` and `*.jenkinsfile` files.
- Flags Groovy `sh` string interpolation injection, hardcoded secrets, cleartext `http://` URLs, embedded URL credentials, unpinned Docker agent images, `--privileged` or `docker.sock` mounts, risky shell steps, echoed credentials and missing `timeout` or `disableConcurrentBuilds` options.
- Includes Zovo Pro Markdown audit, two-pipeline diff and Markdown/CSV inventory export with 1 free try per tool.
