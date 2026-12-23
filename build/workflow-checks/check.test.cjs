'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { checkWorkflow } = require('./check.cjs');

const ci = fs.readFileSync(path.join(__dirname, '../../.github/workflows/ci.yml'), 'utf8');
const check = text => checkWorkflow('ci.yml', text);
const baseline = 'permissions: {contents: read}\njobs:\n  build:\n    ';

test('both Windows editions and all three other required check names remain', () => {
  const jobs = require('yaml').parse(ci).jobs;
  assert.equal(jobs.windows.name, 'Windows ($' + '{{ matrix.shell }})');
  assert.deepEqual(jobs.windows.strategy.matrix.shell, ['powershell', 'pwsh']);
  assert.equal(jobs.secrets.name, 'Gitleaks');
  assert.equal(jobs.analyzer.name, 'PSScriptAnalyzer');
  assert.equal(jobs.devskim.name, 'Microsoft DevSkim');
  assert.ok(jobs.secrets.steps.some(step => step['working-directory'] === 'build/workflow-checks' &&
    step.run.includes('npm test') && step.run.includes('npm run check')));
  check(ci);
});

test('rejects floating and short pins including flow-style YAML and reusable workflows', () => {
  assert.throws(() => check(ci.replace(/actions\/checkout@[a-f0-9]{40}/, 'actions/checkout@v7')), /full commit SHA/);
  assert.throws(() => check(baseline + 'steps: [{uses: org/action@abc1234}]'), /full commit SHA/);
  assert.throws(() => check(baseline + 'uses: org/repo/.github/workflows/test.yml@main'), /full commit SHA/);
  assert.throws(() => check(baseline + 'uses: ./../outside'), /full commit SHA/);
  check(baseline + 'uses: ./.github/workflows/ci.yml');
  check(baseline + 'uses: org/repo/.github/workflows/test.yml@' + 'a'.repeat(40));
});

test('requires explicit workflow permissions and restricts grants by file and job', () => {
  assert.throws(() => check(ci.replace('permissions:', 'other:')), /permissions map/);
  assert.throws(() => check(ci.replace('contents: read', 'contents: write')), /unexpected permission/);
  assert.throws(() => check(baseline + 'permissions: write-all'), /permissions map/);
  assert.throws(() => check(baseline + 'permissions: {issues: write}'), /unexpected permission/);
  assert.throws(() => check(ci.replace('security-events: write', 'id-token: write')), /unexpected permission/);
  assert.throws(() => checkWorkflow('other.yml', ci), /unexpected permission/);
  assert.throws(() => check(ci + '\npermissions: {}\n'), /unique/i);
});

test('checkout cannot persist credentials', () => {
  assert.throws(() => check(ci.replace('persist-credentials: false', 'persist-credentials: true')), /credential/);
  assert.throws(() => check(ci.replace('persist-credentials: false', 'fetch-depth: 1')), /credential/);
});

test('expressions enter shell commands via the environment', () => {
  const expression = '$' + '{{ inputs.tag }}';
  assert.throws(() => check(baseline + 'steps:\n      - run: |\n          echo "' + expression + '"'), /via env/);
  check(baseline + 'env:\n      TAG: ' + expression + '\n    steps:\n      - run: echo "$TAG"');
});

test('allows only the specific grant in an approved job', () => {
  const workflow = baseline.replace('build:', 'analyzer:') +
    'permissions: {contents: read, security-events: write}\n    steps: [{run: echo ok}]';
  check(workflow);
  assert.throws(() => check(workflow.replace('analyzer:', 'other:')), /unexpected permission/);
  assert.throws(() => check(workflow.replace('contents: read,', 'contents: write,')), /unexpected permission/);
});
