'use strict';

const fs = require('node:fs');
const path = require('node:path');
const YAML = require('yaml');

// All other jobs may read the repository, but cannot request writes.
const extraPermissions = new Map([
  ['ci.yml/analyzer', ['security-events']],
  ['ci.yml/devskim', ['security-events']],
  ['release.yml/validate', ['security-events']],
  ['release.yml/release', ['contents', 'id-token', 'attestations']],
  ['scorecard.yml/scorecard', ['security-events', 'id-token']]
]);

function checkPermissions(permissions, job, location) {
  if (!permissions || typeof permissions !== 'object' || Array.isArray(permissions)) {
    throw new Error(location + ': declare an explicit permissions map');
  }
  const allowed = extraPermissions.get(job) || [];
  for (const [scope, level] of Object.entries(permissions)) {
    if (level === 'none' || (scope === 'contents' && level === 'read')) continue;
    if (level === 'write' && allowed.includes(scope)) continue;
    throw new Error(location + ': unexpected permission ' + scope + '=' + level);
  }
}

function checkReference(ref, location) {
  if (typeof ref === 'string' && /^\.\/[\w.-]+(?:\/[\w.-]+)*$/.test(ref) &&
      !ref.split('/').includes('..')) return;
  if (typeof ref !== 'string' || !/^[\w.-]+\/[\w.-]+(?:\/[\w.-]+)*@[a-fA-F0-9]{40}$/.test(ref)) {
    throw new Error(location + ': pin external uses to a full commit SHA');
  }
}

function checkWorkflow(file, source) {
  const doc = YAML.parse(source, { maxAliasCount: 0, uniqueKeys: true });
  checkPermissions(doc?.permissions, null, file);
  if (!doc.jobs || typeof doc.jobs !== 'object' || Array.isArray(doc.jobs) ||
      !Object.keys(doc.jobs).length) throw new Error(file + ': missing jobs');

  for (const [id, job] of Object.entries(doc.jobs)) {
    const name = file + '/' + id;
    if (Object.hasOwn(job, 'permissions')) checkPermissions(job.permissions, name, name);
    if (Object.hasOwn(job, 'uses')) checkReference(job.uses, name);
    else if (!Array.isArray(job.steps) || !job.steps.length) throw new Error(name + ': expected steps');
    for (const [index, step] of (job.steps || []).entries()) {
      const location = name + ' step ' + (index + 1);
      if (Object.hasOwn(step, 'uses')) {
        checkReference(step.uses, location);
        if (/^actions\/checkout@/i.test(step.uses) && step.with?.['persist-credentials'] !== false) {
          throw new Error(location + ': disable checkout credential persistence');
        }
      }
      if (typeof step.run === 'string' && step.run.includes('$' + '{{')) {
        throw new Error(location + ': pass expressions via env and quote shell variables');
      }
    }
  }
}

if (require.main === module) {
  const dir = path.resolve(__dirname, '../../.github/workflows');
  const files = fs.readdirSync(dir).filter(file => /\.ya?ml$/i.test(file));
  if (!files.length) throw new Error('No workflows found');
  for (const file of files) {
    checkWorkflow(file, fs.readFileSync(path.join(dir, file), 'utf8'));
    console.log('Checked ' + file);
  }
}

module.exports = { checkWorkflow };
