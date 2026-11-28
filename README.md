# Jenkinsfile Pipeline Auditor for VS Code

Inspect `Jenkinsfile`, `Jenkinsfile.*` and `*.jenkinsfile` pipelines in VS Code with zero network calls. Enterprise CI pipelines often hide Groovy string interpolation injection in double-quoted `sh` commands, hardcoded API tokens or passwords, cleartext `http://` artifact URLs, unpinned `:latest` Docker agent images, `--privileged` container flags, `agent any` on untrusted builds, echoed secrets and missing `timeout` or `disableConcurrentBuilds` guards. This extension parses Declarative and Scripted Jenkinsfiles statically in plain JavaScript without running Groovy, Jenkins or cloud services.

![Jenkinsfile Pipeline Auditor showing stages, agents, environment variables and security findings](images/screenshot.png)

## What it opens

- Declarative and Scripted pipelines (`Jenkinsfile`).
- Multi-branch or environment pipelines (`Jenkinsfile.prod`, `Jenkinsfile.ci`, `deploy.jenkinsfile`).

## The free part

- Summary bar: shows pipeline style, stage count, agent count, shell step count and security findings.
- Pipeline table: lists every parsed agent, stage, environment binding, option and shell step with posture and risk status.
- Stages view: lists pipeline stages with agent overrides, step counts and risk status.
- Steps & Env view: lists `sh`, `bat`, `powershell`, `environment` and `credentials()` entries with line numbers.
- Hygiene & Findings view: flags Groovy `sh "...${...}..."` interpolation injection, hardcoded secrets, cleartext `http://` URLs, embedded URL credentials, unpinned Docker images, `--privileged` or `docker.sock` mounts, `curl | sh` or `chmod 777` shell steps, echoed credentials, missing timeouts and hardcoded user paths.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown security and CI hygiene audit for one Jenkinsfile or a folder, compare two Jenkinsfile pipelines in Markdown, or export Markdown and CSV stage and finding inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Multi-stage enterprise Jenkinsfiles pack Docker agent arguments, environment blocks, credential bindings and multi-line shell scripts into long Groovy files. A local auditor puts injection risks, container privileges, unpinned images and missing CI guards on one screen without connecting to a Jenkins controller.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-jenkinsfile-pipeline-auditor/](https://vscode.zovo.one/extensions/zovo-jenkinsfile-pipeline-auditor/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), check team licensing at [vscode.zovo.one/enterprise/](https://vscode.zovo.one/enterprise/), or view [Zovo Pro](https://vscode.zovo.one/pro/).

Related offline Zovo tools: [GitHub Actions Viewer](https://open-vsx.org/extension/zovo/zovo-github-actions-viewer), [GitLab CI & CircleCI Viewer](https://open-vsx.org/extension/zovo/zovo-gitlab-circleci-viewer), [Dockerfile Analyzer](https://open-vsx.org/extension/zovo/zovo-dockerfile-analyzer).
