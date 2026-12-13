import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  issueBrotherDawnContract,
  evaluateBrotherDayExecution,
  issueBrotherDuskReceipt,
  verifyBrotherDuskReceipt,
} from '../src/cleon-triad.mjs';

const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
const pubPem = publicKey.export({ type: 'spki', format: 'pem' });
const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' });

function baseDawn(harness = 'antigravity') {
  return issueBrotherDawnContract({
    taskId: 'RADIANT-042',
    repoRemote: 'https://github.com/example/service.git',
    baseSha: '4891cf2ce3f1e335025d2f2345ff95ab5218b352',
    harnessProfile: { harness, sandboxLocked: true, hooksPinned: true, permissionMode: 'read-write-scoped' },
    bounds: { allowed_globs: ['src/*.mjs', 'test/*.mjs'], max_files: 3, max_changed_lines: 120 },
    testCommand: 'node --test',
    humanApproved: true,
    approvedBy: 'brandon@ducar',
    declaredAt: '2026-12-13T19:00:00Z',
  });
}

test('Cleon Triad happy path across claude-code, codex, and antigravity harnesses with Ed25519 + MemFile handoff', () => {
  for (const harness of ['claude-code', 'codex', 'antigravity']) {
    const dawn = baseDawn(harness);
    const day = evaluateBrotherDayExecution(dawn, {
      executorId: `worker-${harness}`,
      harness,
      baseSha: dawn.base_sha,
      headSha: 'a4a09202affd592c9499a937c546df158db0d355',
      diffSha256: 'fae9baa2e442b42c8c6dd54ecd701a12bc97c5272f888cfdb02506b400e46a05',
      filesChanged: [{ path: 'src/gate.mjs', added: 24, deleted: 4 }],
      test: { command: 'node --test', exitCode: 0, outputSha256: 'abc123' },
    });
    assert.equal(day.status, 'ready_for_dusk_audit');

    const dusk = issueBrotherDuskReceipt({
      dawnContract: dawn,
      dayExecution: day,
      verifierId: 'independent-verifier-01',
      privateKeyPem: privPem,
      reviewedAt: '2026-12-13T19:05:00Z',
      reviewTtlSeconds: 3600,
    });
    assert.equal(dusk.authorityGranted, false);
    assert.equal(dusk.memfile_handoff.status, 'REFERENCE_ONLY');

    const check = verifyBrotherDuskReceipt(dusk, pubPem, { nowIso: '2026-12-13T19:15:00Z' });
    assert.equal(check.valid, true);
    assert.equal(check.status, 'REFERENCE_ONLY');
  }
});

test('negative: Brother Dawn refuses unapproved Radiant specs or unpinned Demerzel sandboxes', () => {
  assert.throws(
    () =>
      issueBrotherDawnContract({
        taskId: 'RADIANT-043',
        baseSha: 'abc',
        harnessProfile: { harness: 'codex', sandboxLocked: true, hooksPinned: true },
        bounds: { allowed_globs: ['src/*.mjs'], max_files: 2, max_changed_lines: 50 },
        testCommand: 'node --test',
        humanApproved: false,
        approvedBy: 'brandon',
      }),
    /DAWN_HUMAN_APPROVAL_REQUIRED/
  );

  assert.throws(
    () =>
      issueBrotherDawnContract({
        taskId: 'RADIANT-044',
        baseSha: 'abc',
        harnessProfile: { harness: 'claude-code', sandboxLocked: false, hooksPinned: true },
        bounds: { allowed_globs: ['src/*.mjs'], max_files: 2, max_changed_lines: 50 },
        testCommand: 'node --test',
        humanApproved: true,
        approvedBy: 'brandon',
      }),
    /DAWN_HARNESS_SANDBOX_OR_HOOKS_UNPINNED/
  );
});

test('negative: Brother Dusk forbids self-certification by executor', () => {
  const dawn = baseDawn('codex');
  const day = evaluateBrotherDayExecution(dawn, {
    executorId: 'same-agent',
    harness: 'codex',
    baseSha: dawn.base_sha,
    headSha: 'head1',
    diffSha256: 'diff1',
    filesChanged: [{ path: 'src/a.mjs', added: 5, deleted: 1 }],
    test: { command: 'node --test', exitCode: 0, outputSha256: 'ok' },
  });

  assert.throws(
    () =>
      issueBrotherDuskReceipt({
        dawnContract: dawn,
        dayExecution: day,
        verifierId: 'same-agent',
        privateKeyPem: privPem,
      }),
    /DUSK_SELF_CERTIFICATION_FORBIDDEN/
  );
});

test('negative: out-of-scope file, harness mismatch, tampered signature, and stale review all HOLD', () => {
  const dawn = baseDawn('claude-code');
  const badDay = evaluateBrotherDayExecution(dawn, {
    executorId: 'worker-1',
    harness: 'codex', // mismatch!
    baseSha: dawn.base_sha,
    headSha: 'head2',
    diffSha256: 'diff2',
    filesChanged: [{ path: '.github/workflows/deploy.yml', added: 10, deleted: 0 }],
    test: { command: 'node --test', exitCode: 0, outputSha256: 'ok' },
  });
  assert.equal(badDay.status, 'bounds_violated');
  assert.ok(badDay.violations.includes('HARNESS_PROFILE_MISMATCH'));
  assert.ok(badDay.violations.includes('OUT_OF_SCOPE_PATH:.github/workflows/deploy.yml'));

  const holdDusk = issueBrotherDuskReceipt({
    dawnContract: dawn,
    dayExecution: badDay,
    verifierId: 'auditor-2',
    privateKeyPem: privPem,
    reviewedAt: '2026-12-13T19:05:00Z',
  });
  assert.equal(holdDusk.verdict, 'HOLD_BOUNDS_VIOLATED');
  assert.equal(holdDusk.memfile_handoff.status, 'HOLD');
  const holdCheck = verifyBrotherDuskReceipt(holdDusk, pubPem, { nowIso: '2026-12-13T19:10:00Z' });
  assert.equal(holdCheck.valid, false);

  // Valid receipt tampered after signing -> INVALID_ED25519_SIGNATURE
  const goodDay = evaluateBrotherDayExecution(dawn, {
    executorId: 'worker-1',
    harness: 'claude-code',
    baseSha: dawn.base_sha,
    headSha: 'head3',
    diffSha256: 'diff3',
    filesChanged: [{ path: 'src/ok.mjs', added: 4, deleted: 0 }],
    test: { command: 'node --test', exitCode: 0, outputSha256: 'ok' },
  });
  const goodDusk = issueBrotherDuskReceipt({
    dawnContract: dawn,
    dayExecution: goodDay,
    verifierId: 'auditor-2',
    privateKeyPem: privPem,
    reviewedAt: '2026-12-13T19:05:00Z',
    reviewTtlSeconds: 600,
  });
  const tampered = { ...goodDusk, diff_sha256: 'tampered_hash' };
  const tamperRes = verifyBrotherDuskReceipt(tampered, pubPem, { nowIso: '2026-12-13T19:06:00Z' });
  assert.equal(tamperRes.valid, false);
  assert.equal(tamperRes.reason, 'INVALID_ED25519_SIGNATURE');

  // Expired receipt -> REVIEW_EXPIRED_STALE
  const staleRes = verifyBrotherDuskReceipt(goodDusk, pubPem, { nowIso: '2026-12-13T19:30:00Z' });
  assert.equal(staleRes.valid, false);
  assert.equal(staleRes.reason, 'REVIEW_EXPIRED_STALE');
});
