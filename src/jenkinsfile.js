'use strict';
// Offline static parser and security/CI hygiene auditor for Jenkinsfile, Jenkinsfile.* and *.jenkinsfile pipelines.

const SECRET_KEY_RE = /(password|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|auth[_-]?token)/i;
const URL_CRED_RE = /https?:\/\/[^/\s:@'"]+:[^/\s@'"]+@/i;
const HTTP_URL_RE = /http:\/\/(?!localhost\b|127\.0\.0\.1\b|\[::1\])[^\s'"]+/i;
const ABS_USER_PATH_RE = /(\/Users\/|\/home\/|[A-Za-z]:\\Users\\)/;
const RISKY_SHELL_RE = /(curl\s+[^|\n]*\|\s*(ba)?sh|wget\s+[^|\n]*\|\s*(ba)?sh|chmod\s+777\b|\bsudo\b|curl\s+[^\n]*(?:\s-k\b|--insecure\b))/i;
const ECHO_SECRET_RE = /\b(echo|printf|println)\b[^\n]*(password|secret|token|api_key|apikey|creds?|aws_secret|private_key)/i;
const INTERP_SH_RE = /\b(?:sh|bat|powershell)\s*(?:\(\s*script\s*:\s*)?(?:"""|")([^"]*?\$\{[^}]+\}[^"]*?)(?:"""|")/;

function detectStyle(text) {
  if (/\bpipeline\s*\{/.test(text)) return 'Declarative Pipeline';
  if (/\bnode\s*(\([^)]*\))?\s*\{/.test(text)) return 'Scripted Pipeline';
  if (/\bstage\s*\(/.test(text)) return 'Jenkins Pipeline';
  return 'Jenkinsfile';
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function parseJenkinsfile(input, fileName = 'Jenkinsfile') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const style = detectStyle(text);
  const lines = text.split(/\r?\n/);

  const findings = [];
  const hygieneItems = [];
  const rows = [];
  const stages = [];
  const stepsAndEnv = [];
  let rowIdx = 0;

  let hasTimeout = false;
  let hasDisableConcurrent = false;
  let agentCount = 0;
  let stepCount = 0;
  let envCount = 0;
  let currentStage = '(pipeline)';
  let inEnvironment = false;
  let envBraceDepth = 0;
  let inOptions = false;
  let optBraceDepth = 0;
  let inAgent = false;
  let agentBraceDepth = 0;
  let braceDepth = 0;

  function addFinding(severity, category, rule, target, message, line) {
    const f = { severity, category, rule, target, message, line: line || 1 };
    findings.push(f);
    hygieneItems.push({ target, check: rule, status: severity, detail: message, line: line || 1 });
    return f;
  }

  function pushRow({ line, name, scope, kind, value, security, badge, raw, itemFindings, attrs }) {
    const errs = itemFindings.filter((f) => f.severity === 'error').length;
    const warns = itemFindings.filter((f) => f.severity === 'warning').length;
    const risk = errs > 0 ? `${errs} error${errs === 1 ? '' : 's'}${warns ? `, ${warns} warn` : ''}` : (warns > 0 ? `${warns} warning${warns === 1 ? '' : 's'}` : 'Clean');
    rows.push({
      index: rowIdx += 1,
      line,
      name,
      scope,
      kind,
      value: String(value || '').slice(0, 180),
      security,
      badge: badge || '',
      risk,
      errorCount: errs,
      warningCount: warns,
      raw,
      findings: itemFindings,
      attrs: attrs || [],
    });
  }

  let activeStageObj = null;

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const lineNo = i + 1;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*')) continue;

    const opens = (trimmed.match(/\{/g) || []).length;
    const closes = (trimmed.match(/\}/g) || []).length;

    // Detect stage('Name') {
    const stageMatch = trimmed.match(/^stage\s*\(\s*['"]([^'"]+)['"]\s*\)/);
    if (stageMatch) {
      currentStage = stageMatch[1];
      activeStageObj = {
        name: currentStage,
        agent: 'inherited',
        stepCount: 0,
        line: lineNo,
        status: 'clean',
      };
      stages.push(activeStageObj);
      pushRow({
        line: lineNo,
        name: `stage: ${currentStage}`,
        scope: currentStage,
        kind: 'stage',
        value: trimmed,
        security: 'Stage',
        badge: 'stage',
        raw,
        itemFindings: [],
        attrs: [
          { key: 'Stage', value: currentStage },
          { key: 'Line', value: String(lineNo) },
        ],
      });
    }

    // Track blocks
    if (/^environment\s*\{/.test(trimmed)) {
      inEnvironment = true;
      envBraceDepth = braceDepth + opens - closes;
    }
    if (/^options\s*\{/.test(trimmed)) {
      inOptions = true;
      optBraceDepth = braceDepth + opens - closes;
    }
    if (/^agent\b/.test(trimmed)) {
      agentCount += 1;
      const itemFindings = [];
      if (/^agent\s+any\b/.test(trimmed)) {
        if (currentStage === '(pipeline)') {
          itemFindings.push(addFinding(
            'warning',
            'Isolation',
            'jenkins-agent-any-root',
            'agent any',
            'Top-level `agent any` runs on any available executor; prefer `agent none` with per-stage labels or pinned containers.',
            lineNo,
          ));
        }
        if (activeStageObj) activeStageObj.agent = 'any';
        pushRow({
          line: lineNo,
          name: 'agent',
          scope: currentStage,
          kind: 'agent',
          value: 'any',
          security: itemFindings.length ? 'Broad executor' : 'Stage agent',
          badge: 'agent',
          raw,
          itemFindings,
          attrs: [
            { key: 'Scope', value: currentStage },
            { key: 'Agent', value: 'any' },
            { key: 'Line', value: String(lineNo) },
          ],
        });
      } else if (/^agent\s+none\b/.test(trimmed)) {
        pushRow({
          line: lineNo,
          name: 'agent',
          scope: currentStage,
          kind: 'agent',
          value: 'none',
          security: 'Isolated',
          badge: 'agent',
          raw,
          itemFindings: [],
          attrs: [
            { key: 'Scope', value: currentStage },
            { key: 'Agent', value: 'none' },
            { key: 'Line', value: String(lineNo) },
          ],
        });
      } else if (trimmed.includes('{')) {
        inAgent = true;
        agentBraceDepth = braceDepth + opens - closes;
      }
    }

    // Agent docker image / label / args
    if (inAgent) {
      const imgMatch = trimmed.match(/^image\s+['"]([^'"]+)['"]/);
      if (imgMatch) {
        const img = imgMatch[1];
        const itemFindings = [];
        if (/:latest$/i.test(img) || (!img.includes(':') && !img.includes('@sha256:'))) {
          itemFindings.push(addFinding(
            'warning',
            'Supply Chain',
            'jenkins-unpinned-docker-image',
            img,
            `Docker agent image "${img}" is unpinned; pin an explicit version tag or @sha256 digest.`,
            lineNo,
          ));
        }
        if (activeStageObj) activeStageObj.agent = `docker:${img}`;
        pushRow({
          line: lineNo,
          name: 'docker.image',
          scope: currentStage,
          kind: 'agent',
          value: img,
          security: itemFindings.length ? 'Unpinned image' : 'Pinned image',
          badge: 'docker',
          raw,
          itemFindings,
          attrs: [
            { key: 'Scope', value: currentStage },
            { key: 'Image', value: img },
            { key: 'Line', value: String(lineNo) },
          ],
        });
      }

      const argsMatch = trimmed.match(/^args\s+['"]([^'"]+)['"]/);
      if (argsMatch) {
        const argsVal = argsMatch[1];
        const itemFindings = [];
        if (/--privileged\b|docker\.sock\b|--cap-add\s*=?\s*SYS_ADMIN/i.test(argsVal)) {
          itemFindings.push(addFinding(
            'error',
            'Container Security',
            'jenkins-privileged-docker-args',
            'docker.args',
            `Docker agent args "${argsVal}" grant privileged host access or mount docker.sock.`,
            lineNo,
          ));
        }
        pushRow({
          line: lineNo,
          name: 'docker.args',
          scope: currentStage,
          kind: 'agent',
          value: argsVal,
          security: itemFindings.length ? 'Privileged' : 'Standard',
          badge: 'docker',
          raw,
          itemFindings,
          attrs: [
            { key: 'Scope', value: currentStage },
            { key: 'Args', value: argsVal },
            { key: 'Line', value: String(lineNo) },
          ],
        });
      }

      const labelMatch = trimmed.match(/^label\s+['"]([^'"]+)['"]/);
      if (labelMatch) {
        if (activeStageObj) activeStageObj.agent = `label:${labelMatch[1]}`;
        pushRow({
          line: lineNo,
          name: 'agent.label',
          scope: currentStage,
          kind: 'agent',
          value: labelMatch[1],
          security: 'Labeled',
          badge: 'agent',
          raw,
          itemFindings: [],
          attrs: [
            { key: 'Scope', value: currentStage },
            { key: 'Label', value: labelMatch[1] },
            { key: 'Line', value: String(lineNo) },
          ],
        });
      }
    }

    // Options checks
    if (inOptions || /\btimeout\s*\(/.test(trimmed) || /\bdisableConcurrentBuilds\s*\(/.test(trimmed)) {
      if (/\btimeout\s*\(/.test(trimmed)) {
        hasTimeout = true;
        pushRow({
          line: lineNo,
          name: 'timeout',
          scope: currentStage,
          kind: 'option',
          value: trimmed,
          security: 'Timeout guard',
          badge: 'option',
          raw,
          itemFindings: [],
          attrs: [
            { key: 'Option', value: 'timeout' },
            { key: 'Definition', value: trimmed },
            { key: 'Line', value: String(lineNo) },
          ],
        });
      }
      if (/\bdisableConcurrentBuilds\s*\(/.test(trimmed)) {
        hasDisableConcurrent = true;
        pushRow({
          line: lineNo,
          name: 'disableConcurrentBuilds',
          scope: currentStage,
          kind: 'option',
          value: trimmed,
          security: 'Concurrency guard',
          badge: 'option',
          raw,
          itemFindings: [],
          attrs: [
            { key: 'Option', value: 'disableConcurrentBuilds' },
            { key: 'Line', value: String(lineNo) },
          ],
        });
      }
    }

    // Environment bindings
    if (inEnvironment && !/^environment\s*\{/.test(trimmed) && trimmed !== '}') {
      const envMatch = trimmed.match(/^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$/);
      if (envMatch) {
        envCount += 1;
        const k = envMatch[1];
        const v = envMatch[2].trim();
        const itemFindings = [];
        const isCredHelper = /^credentials\s*\(/i.test(v);

        if (!isCredHelper && SECRET_KEY_RE.test(k) && /^['"][^'"$]{4,}['"]$/.test(v)) {
          itemFindings.push(addFinding(
            'error',
            'Secrets',
            'jenkins-hardcoded-secret',
            k,
            `Environment variable "${k}" appears to contain a hardcoded secret literal; use credentials('id') instead.`,
            lineNo,
          ));
        }
        if (URL_CRED_RE.test(v)) {
          itemFindings.push(addFinding(
            'error',
            'Secrets',
            'jenkins-embedded-url-secret',
            k,
            `Environment variable "${k}" embeds credentials directly inside a URL.`,
            lineNo,
          ));
        } else if (HTTP_URL_RE.test(v)) {
          itemFindings.push(addFinding(
            'error',
            'Transport Security',
            'jenkins-cleartext-http-url',
            k,
            `Environment variable "${k}" uses a cleartext http:// URL; switch to https://.`,
            lineNo,
          ));
        }
        if (ABS_USER_PATH_RE.test(v)) {
          itemFindings.push(addFinding(
            'warning',
            'Portability',
            'jenkins-hardcoded-user-path',
            k,
            `Environment variable "${k}" contains a workstation-specific user home path.`,
            lineNo,
          ));
        }

        stepsAndEnv.push({ key: k, kind: isCredHelper ? 'credential' : 'env', scope: currentStage, value: v, line: lineNo });
        pushRow({
          line: lineNo,
          name: k,
          scope: currentStage,
          kind: 'env',
          value: v,
          security: isCredHelper ? 'Credentials binding' : (itemFindings.length ? 'Risky env' : 'Env'),
          badge: isCredHelper ? 'cred' : 'env',
          raw,
          itemFindings,
          attrs: [
            { key: 'Variable', value: k },
            { key: 'Scope', value: currentStage },
            { key: 'Value', value: v },
            { key: 'Line', value: String(lineNo) },
          ],
        });
      }
    }

    // Shell / bat / powershell / echo steps
    if (/^(sh|bat|powershell|echo)\b/.test(trimmed)) {
      stepCount += 1;
      if (activeStageObj) activeStageObj.stepCount += 1;
      const stepKind = trimmed.match(/^(sh|bat|powershell|echo)\b/)[1];
      const itemFindings = [];

      if (stepKind !== 'echo' && INTERP_SH_RE.test(trimmed)) {
        itemFindings.push(addFinding(
          'error',
          'Injection',
          'jenkins-groovy-sh-interpolation',
          `${currentStage}:${stepKind}`,
          'Double-quoted Groovy string interpolation (${...}) inside sh/bat/powershell allows command injection; use single quotes and read from environment variables.',
          lineNo,
        ));
      }
      if (RISKY_SHELL_RE.test(trimmed)) {
        itemFindings.push(addFinding(
          'error',
          'Execution Security',
          'jenkins-risky-shell-command',
          `${currentStage}:${stepKind}`,
          'Shell step uses risky pattern (curl|sh, wget|bash, chmod 777, sudo or insecure TLS flags).',
          lineNo,
        ));
      }
      if (ECHO_SECRET_RE.test(trimmed)) {
        itemFindings.push(addFinding(
          'error',
          'Secrets',
          'jenkins-echo-credential',
          `${currentStage}:${stepKind}`,
          'Step prints or echoes a secret or credential variable into build logs.',
          lineNo,
        ));
      }
      if (URL_CRED_RE.test(trimmed)) {
        itemFindings.push(addFinding(
          'error',
          'Secrets',
          'jenkins-embedded-url-secret',
          `${currentStage}:${stepKind}`,
          'Step contains embedded user:pass credentials inside a URL.',
          lineNo,
        ));
      } else if (HTTP_URL_RE.test(trimmed)) {
        itemFindings.push(addFinding(
          'error',
          'Transport Security',
          'jenkins-cleartext-http-url',
          `${currentStage}:${stepKind}`,
          'Step contacts a cleartext http:// URL; use https://.',
          lineNo,
        ));
      }
      if (ABS_USER_PATH_RE.test(trimmed)) {
        itemFindings.push(addFinding(
          'warning',
          'Portability',
          'jenkins-hardcoded-user-path',
          `${currentStage}:${stepKind}`,
          'Step references a workstation-specific user home path.',
          lineNo,
        ));
      }

      if (activeStageObj && itemFindings.some((f) => f.severity === 'error')) {
        activeStageObj.status = 'error';
      } else if (activeStageObj && itemFindings.length && activeStageObj.status === 'clean') {
        activeStageObj.status = 'warning';
      }

      stepsAndEnv.push({ key: stepKind, kind: 'step', scope: currentStage, value: trimmed, line: lineNo });
      pushRow({
        line: lineNo,
        name: stepKind,
        scope: currentStage,
        kind: 'step',
        value: trimmed,
        security: itemFindings.length ? 'Risky step' : 'Step',
        badge: stepKind,
        raw,
        itemFindings,
        attrs: [
          { key: 'Step', value: stepKind },
          { key: 'Stage', value: currentStage },
          { key: 'Command', value: trimmed },
          { key: 'Line', value: String(lineNo) },
        ],
      });
    }

    braceDepth = Math.max(0, braceDepth + opens - closes);
    if (inEnvironment && braceDepth < envBraceDepth) inEnvironment = false;
    if (inOptions && braceDepth < optBraceDepth) inOptions = false;
    if (inAgent && braceDepth < agentBraceDepth) inAgent = false;
  }

  // Pipeline-level hygiene checks
  if (!hasTimeout && (stages.length > 0 || stepCount > 0)) {
    const f = addFinding(
      'warning',
      'CI Hygiene',
      'jenkins-missing-timeout',
      'options.timeout',
      'Pipeline has no `timeout(time: ..., unit: ...)` guard in options; hung builds can block executors.',
      1,
    );
    pushRow({
      line: 1,
      name: 'options.timeout',
      scope: '(pipeline)',
      kind: 'option',
      value: '(missing)',
      security: 'Missing timeout',
      badge: 'hygiene',
      raw: '// Add timeout(time: 30, unit: \'MINUTES\') in options {}',
      itemFindings: [f],
      attrs: [{ key: 'Rule', value: 'jenkins-missing-timeout' }, { key: 'Recommendation', value: 'Add timeout() inside options {}' }],
    });
  }
  if (!hasDisableConcurrent && (stages.length > 0 || stepCount > 0)) {
    const f = addFinding(
      'warning',
      'CI Hygiene',
      'jenkins-missing-disable-concurrent',
      'options.disableConcurrentBuilds',
      'Pipeline does not set `disableConcurrentBuilds()`; overlapping runs on the same branch may race on shared resources.',
      1,
    );
    pushRow({
      line: 1,
      name: 'options.disableConcurrentBuilds',
      scope: '(pipeline)',
      kind: 'option',
      value: '(missing)',
      security: 'Concurrent runs allowed',
      badge: 'hygiene',
      raw: '// Add disableConcurrentBuilds() in options {}',
      itemFindings: [f],
      attrs: [{ key: 'Rule', value: 'jenkins-missing-disable-concurrent' }, { key: 'Recommendation', value: 'Add disableConcurrentBuilds() inside options {}' }],
    });
  }

  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;
  const posture = findingErrors > 0 ? 'Hardening Needed' : (findingWarnings > 0 ? 'Review Warnings' : 'Clean');

  return {
    meta: { fileName, style, posture },
    totalLines: lines.length,
    stages,
    stepsAndEnv,
    hygieneItems,
    findings,
    rows,
    stats: {
      rowCount: rows.length,
      stageCount: stages.length,
      agentCount,
      stepCount,
      envCount,
      hygieneCount: hygieneItems.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function buildAuditMarkdown(entries) {
  const out = ['# Jenkinsfile Pipeline Security Audit', ''];
  let totalErrors = 0;
  let totalWarnings = 0;
  for (const e of entries) {
    totalErrors += e.parsed.stats.findingErrors;
    totalWarnings += e.parsed.stats.findingWarnings;
  }
  out.push(`- **Files audited:** ${entries.length}`);
  out.push(`- **Errors:** ${totalErrors}`);
  out.push(`- **Warnings:** ${totalWarnings}`, '');

  for (const e of entries) {
    const p = e.parsed;
    out.push(`## ${e.fileName}`, '');
    out.push(`- Style: \`${p.meta.style}\``);
    out.push(`- Posture: \`${p.meta.posture}\``);
    out.push(`- Stages: ${p.stats.stageCount} | Agents: ${p.stats.agentCount} | Steps: ${p.stats.stepCount} | Env: ${p.stats.envCount}`, '');
    if (!p.findings.length) {
      out.push('No security or CI hygiene findings.', '');
    } else {
      out.push('| Severity | Category | Rule | Target | Line | Finding |');
      out.push('| --- | --- | --- | --- | ---: | --- |');
      for (const f of p.findings) {
        out.push(`| ${f.severity.toUpperCase()} | ${f.category} | \`${f.rule}\` | \`${f.target}\` | ${f.line} | ${f.message.replace(/\|/g, '\\|')} |`);
      }
      out.push('');
    }
  }
  return out.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const out = [
    '# Jenkinsfile Pipeline Diff',
    '',
    `| Metric | ${leftName} | ${rightName} |`,
    '| --- | ---: | ---: |',
    `| Style | ${left.meta.style} | ${right.meta.style} |`,
    `| Stages | ${left.stats.stageCount} | ${right.stats.stageCount} |`,
    `| Agents | ${left.stats.agentCount} | ${right.stats.agentCount} |`,
    `| Steps | ${left.stats.stepCount} | ${right.stats.stepCount} |`,
    `| Errors | ${left.stats.findingErrors} | ${right.stats.findingErrors} |`,
    `| Warnings | ${left.stats.findingWarnings} | ${right.stats.findingWarnings} |`,
    '',
  ];
  const leftStages = new Set(left.stages.map((s) => s.name));
  const rightStages = new Set(right.stages.map((s) => s.name));
  const added = [...rightStages].filter((s) => !leftStages.has(s));
  const removed = [...leftStages].filter((s) => !rightStages.has(s));
  out.push('## Stage Changes', '');
  out.push(`- Added stages: ${added.length ? added.map((s) => `\`${s}\``).join(', ') : 'none'}`);
  out.push(`- Removed stages: ${removed.length ? removed.map((s) => `\`${s}\``).join(', ') : 'none'}`, '');

  const leftRules = new Set(left.findings.map((f) => `${f.rule}@${f.target}`));
  const rightRules = new Set(right.findings.map((f) => `${f.rule}@${f.target}`));
  const newF = [...rightRules].filter((r) => !leftRules.has(r));
  const fixedF = [...leftRules].filter((r) => !rightRules.has(r));
  out.push('## Finding Delta', '');
  out.push(`- New findings: ${newF.length ? newF.map((r) => `\`${r}\``).join(', ') : 'none'}`);
  out.push(`- Resolved findings: ${fixedF.length ? fixedF.map((r) => `\`${r}\``).join(', ') : 'none'}`, '');
  return out.join('\n');
}

function buildInventoryMarkdown(parsed, fileName) {
  const out = [
    `# Jenkinsfile Pipeline Inventory: ${fileName}`,
    '',
    `- Style: \`${parsed.meta.style}\``,
    `- Posture: \`${parsed.meta.posture}\``,
    `- Stages: ${parsed.stats.stageCount} | Agents: ${parsed.stats.agentCount} | Steps: ${parsed.stats.stepCount} | Findings: ${parsed.findings.length}`,
    '',
    '| Item | Scope | Kind | Value | Posture | Risk | Line |',
    '| --- | --- | --- | --- | --- | --- | ---: |',
  ];
  for (const r of parsed.rows) {
    out.push(`| \`${r.name}\` | \`${r.scope}\` | ${r.kind} | \`${r.value.replace(/\|/g, '\\|')}\` | ${r.security} | ${r.risk} | ${r.line} |`);
  }
  out.push('');
  return out.join('\n');
}

function buildInventoryCsv(parsed) {
  const lines = ['name,scope,kind,value,security,risk,line'];
  for (const r of parsed.rows) {
    lines.push([r.name, r.scope, r.kind, r.value, r.security, r.risk, r.line].map(csvCell).join(','));
  }
  return `${lines.join('\n')}\n`;
}

module.exports = {
  parseJenkinsfile,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
};
