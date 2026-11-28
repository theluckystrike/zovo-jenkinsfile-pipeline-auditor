'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseJenkinsfile,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
} = require('../src/jenkinsfile');
const { JenkinsfileViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const sampleDirty = fs.readFileSync(path.join(__dirname, '..', 'samples', 'Jenkinsfile'), 'utf8');
const sampleClean = fs.readFileSync(path.join(__dirname, '..', 'samples', 'Jenkinsfile.clean'), 'utf8');

describe('Jenkinsfile Pipeline Auditor parser and security checks', () => {
  it('parses sample Jenkinsfile with stages, agents, steps, env and findings', () => {
    const parsed = parseJenkinsfile(sampleDirty, 'Jenkinsfile');
    assert.equal(parsed.meta.style, 'Declarative Pipeline');
    assert.equal(parsed.stats.stageCount, 2);
    assert.ok(parsed.stats.agentCount >= 2);
    assert.ok(parsed.stats.stepCount >= 4);
    assert.ok(parsed.stats.findingErrors >= 6);
    assert.ok(parsed.stats.findingWarnings >= 4);
  });

  it('flags Groovy sh interpolation, hardcoded secret, cleartext http, unpinned image, privileged args, risky sh, echo secret and missing options', () => {
    const parsed = parseJenkinsfile(sampleDirty, 'Jenkinsfile');
    const rules = new Set(parsed.findings.map((f) => f.rule));
    assert.ok(rules.has('jenkins-agent-any-root'));
    assert.ok(rules.has('jenkins-hardcoded-secret'));
    assert.ok(rules.has('jenkins-cleartext-http-url'));
    assert.ok(rules.has('jenkins-hardcoded-user-path'));
    assert.ok(rules.has('jenkins-unpinned-docker-image'));
    assert.ok(rules.has('jenkins-privileged-docker-args'));
    assert.ok(rules.has('jenkins-groovy-sh-interpolation'));
    assert.ok(rules.has('jenkins-risky-shell-command'));
    assert.ok(rules.has('jenkins-echo-credential'));
    assert.ok(rules.has('jenkins-missing-timeout'));
    assert.ok(rules.has('jenkins-missing-disable-concurrent'));
  });

  it('reports zero findings on strict clean Jenkinsfile', () => {
    const parsed = parseJenkinsfile(sampleClean, 'Jenkinsfile.clean');
    assert.equal(parsed.stats.findingErrors, 0);
    assert.equal(parsed.stats.findingWarnings, 0);
    assert.equal(parsed.meta.posture, 'Clean');
  });

  it('flags embedded URL credentials in scripted pipeline', () => {
    const scripted = [
      'node {',
      '  stage("Fetch") {',
      '    sh "curl https://admin:secret123@registry.internal.example/pkg.tgz"',
      '  }',
      '}',
    ].join('\n');
    const parsed = parseJenkinsfile(scripted, 'deploy.jenkinsfile');
    assert.equal(parsed.meta.style, 'Scripted Pipeline');
    const rules = new Set(parsed.findings.map((f) => f.rule));
    assert.ok(rules.has('jenkins-embedded-url-secret'));
  });

  it('supports view model filtering, pagination and detail lookup', () => {
    const parsed = parseJenkinsfile(sampleDirty, 'Jenkinsfile');
    const vm = new JenkinsfileViewModel(parsed, 'Jenkinsfile', sampleDirty.length);
    assert.equal(vm.totalCount(), parsed.rows.length);
    const fCount = vm.setFilter({ kind: 'findings' });
    assert.ok(fCount > 0 && fCount <= vm.totalCount());
    const tCount = vm.setFilter({ text: 'maven:latest' });
    assert.equal(tCount, 1);
    const page = vm.rows(0, 5);
    assert.ok(page.length >= 1);
    const detail = vm.detail(page[0].index);
    assert.ok(detail && detail.name);
  });

  it('builds Markdown audit, diff, inventory and CSV reports', () => {
    const p1 = parseJenkinsfile(sampleDirty, 'Jenkinsfile');
    const p2 = parseJenkinsfile(sampleClean, 'Jenkinsfile.clean');
    const audit = buildAuditMarkdown([{ fileName: 'Jenkinsfile', parsed: p1 }]);
    assert.ok(audit.includes('Jenkinsfile Pipeline Security Audit'));
    const diff = buildDiffMarkdown('Jenkinsfile', p1, 'Jenkinsfile.clean', p2);
    assert.ok(diff.includes('Jenkinsfile Pipeline Diff'));
    const invMd = buildInventoryMarkdown(p1, 'Jenkinsfile');
    assert.ok(invMd.includes('Jenkinsfile Pipeline Inventory'));
    const invCsv = buildInventoryCsv(p1);
    assert.ok(invCsv.startsWith('name,scope,kind,value,security,risk,line\n'));
  });

  it('produces strict CSP in editorHtml', () => {
    const html = editorHtml({ cspSource: 'vscode-webview://x', script: 'v.js', styleUri: 'v.css', title: 'Jenkinsfile', nonce: 'abc123' });
    assert.ok(html.includes("default-src 'none'"));
    assert.ok(csp('vscode-webview://x', 'abc123').includes("script-src 'nonce-abc123'"));
  });
});
