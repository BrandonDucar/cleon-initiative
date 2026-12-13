// The Cleon Initiative (Foundation Genetic Dynasty: Brother Dawn · Brother Day · Brother Dusk)
// Zero-dependency reference implementation:
//   Brother Dawn  = Human-approved task contract + per-harness sandbox profile -> patch-receipt.declaration.v1
//   Brother Day   = Bounded execution diff/test evidence check (cannot self-certify)
//   Brother Dusk  = Independent Ed25519 verifier + freshness-pinned handoff receipt (authorityGranted: false)

import crypto from 'node:crypto';

export const SUPPORTED_HARNESSES = Object.freeze(['claude-code', 'codex', 'antigravity']);

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
}

export function sha256Hex(value) {
  const input = typeof value === 'string' ? value : canonicalJson(value);
  return crypto.createHash('sha256').update(input, 'utf8').digest('hex');
}

function globToRegex(pattern) {
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*\*/g, '::DOUBLE::').replace(/\*/g, '[^/]*').replace(/::DOUBLE::/g, '.*');
  return new RegExp(`^${escaped}$`);
}

function matchesAnyGlob(filePath, globs) {
  const normalized = String(filePath).replace(/\\/g, '/');
  return globs.some((g) => globToRegex(g).test(normalized));
}

/**
 * BROTHER DAWN — Intent, Bounds & Harness Lock
 * Converts a human-approved task contract + harness profile into a pinned patch-receipt declaration.
 */
export function issueBrotherDawnContract({
  taskId,
  repoRemote,
  baseSha,
  harnessProfile,
  bounds,
  testCommand,
  humanApproved,
  approvedBy,
  declaredAt = new Date().toISOString(),
}) {
  if (!taskId || !baseSha || !testCommand) {
    throw new Error('DAWN_CONTRACT_INCOMPLETE');
  }
  if (humanApproved !== true || !approvedBy) {
    throw new Error('DAWN_HUMAN_APPROVAL_REQUIRED');
  }
  if (!harnessProfile || !SUPPORTED_HARNESSES.includes(harnessProfile.harness)) {
    throw new Error('DAWN_UNSUPPORTED_HARNESS_PROFILE');
  }
  if (harnessProfile.sandboxLocked !== true || harnessProfile.hooksPinned !== true) {
    throw new Error('DAWN_HARNESS_SANDBOX_OR_HOOKS_UNPINNED');
  }
  if (!bounds || !Array.isArray(bounds.allowed_globs) || bounds.allowed_globs.length === 0) {
    throw new Error('DAWN_BOUNDS_REQUIRED');
  }

  const declaration = {
    schema: 'patch-receipt.declaration.v1',
    cleon_role: 'brother_dawn',
    task_id: taskId,
    repo_remote: repoRemote || null,
    base_sha: baseSha,
    harness_profile: {
      harness: harnessProfile.harness,
      sandbox_locked: true,
      hooks_pinned: true,
      permission_mode: String(harnessProfile.permissionMode || 'least-privilege'),
    },
    bounds: {
      allowed_globs: [...bounds.allowed_globs],
      max_files: Number(bounds.max_files),
      max_changed_lines: Number(bounds.max_changed_lines),
    },
    test_command: testCommand,
    human_approved: true,
    approved_by: approvedBy,
    declared_at: declaredAt,
  };

  return {
    ...declaration,
    contract_sha256: sha256Hex(declaration),
  };
}

/**
 * BROTHER DAY — Bounded Execution Evidence
 * Evaluates execution diff/test artifacts against Brother Dawn's pinned contract.
 */
export function evaluateBrotherDayExecution(dawnContract, execution) {
  if (!dawnContract?.contract_sha256) throw new Error('DAY_MISSING_DAWN_CONTRACT');
  if (!execution?.executorId || !execution?.headSha || !execution?.diffSha256) {
    throw new Error('DAY_EXECUTION_INCOMPLETE');
  }

  const violations = [];
  if (execution.baseSha !== dawnContract.base_sha) {
    violations.push('BASE_SHA_DRIFT');
  }
  if (execution.harness !== dawnContract.harness_profile.harness) {
    violations.push('HARNESS_PROFILE_MISMATCH');
  }

  const files = Array.isArray(execution.filesChanged) ? execution.filesChanged : [];
  if (files.length > dawnContract.bounds.max_files) {
    violations.push('MAX_FILES_EXCEEDED');
  }

  let totalLines = 0;
  for (const f of files) {
    if (!matchesAnyGlob(f.path, dawnContract.bounds.allowed_globs)) {
      violations.push(`OUT_OF_SCOPE_PATH:${f.path}`);
    }
    totalLines += Number(f.added || 0) + Number(f.deleted || 0);
  }
  if (totalLines > dawnContract.bounds.max_changed_lines) {
    violations.push('MAX_CHANGED_LINES_EXCEEDED');
  }

  if (execution.test?.command !== dawnContract.test_command || execution.test?.exitCode !== 0) {
    violations.push('TEST_COMMAND_FAILED_OR_MISMATCHED');
  }

  const record = {
    schema: 'patch-receipt.v1',
    cleon_role: 'brother_day',
    contract_sha256: dawnContract.contract_sha256,
    executor_id: execution.executorId,
    harness: execution.harness,
    base_sha: execution.baseSha,
    head_sha: execution.headSha,
    diff_sha256: execution.diffSha256,
    files_changed: files,
    total_changed_lines: totalLines,
    test: {
      command: execution.test?.command || null,
      exit_code: execution.test?.exitCode ?? -1,
      output_sha256: execution.test?.outputSha256 || null,
      pass: execution.test?.exitCode === 0,
    },
    violations,
    status: violations.length === 0 ? 'ready_for_dusk_audit' : 'bounds_violated',
  };

  return {
    ...record,
    execution_sha256: sha256Hex(record),
  };
}

/**
 * BROTHER DUSK — Independent Verification & Institutional Memory
 * Enforces non-self-certification, Ed25519 signing, and MemFile freshness-bound handoff.
 */
export function issueBrotherDuskReceipt({
  dawnContract,
  dayExecution,
  verifierId,
  privateKeyPem,
  parentReceiptId = null,
  reviewedAt = new Date().toISOString(),
  reviewTtlSeconds = 86400,
}) {
  if (!verifierId) throw new Error('DUSK_VERIFIER_REQUIRED');
  if (verifierId === dayExecution.executor_id) {
    throw new Error('DUSK_SELF_CERTIFICATION_FORBIDDEN');
  }
  if (dayExecution.contract_sha256 !== dawnContract.contract_sha256) {
    throw new Error('DUSK_CONTRACT_LINK_MISMATCH');
  }

  const verdict = dayExecution.violations.length === 0 ? 'VERIFIED_WITHIN_BOUNDS' : 'HOLD_BOUNDS_VIOLATED';
  const payload = {
    schema: 'dreamnet.cleon.receipt.v1',
    cleon_role: 'brother_dusk',
    verdict,
    authorityGranted: false,
    contract_sha256: dawnContract.contract_sha256,
    execution_sha256: dayExecution.execution_sha256,
    diff_sha256: dayExecution.diff_sha256,
    executor_id: dayExecution.executor_id,
    verifier_id: verifierId,
    harness: dayExecution.harness,
    parent_receipt_id: parentReceiptId,
    reviewed_at: reviewedAt,
    expires_at: new Date(Date.parse(reviewedAt) + reviewTtlSeconds * 1000).toISOString(),
    memfile_handoff: {
      schema: 'dreamnet.memfile.review.v1',
      status: verdict === 'VERIFIED_WITHIN_BOUNDS' ? 'REFERENCE_ONLY' : 'HOLD',
      reviewed_sha256: dayExecution.diff_sha256,
      reviewer: verifierId,
      parent_receipt_id: parentReceiptId,
    },
  };

  const receiptId = sha256Hex(payload);
  const canonicalBytes = Buffer.from(canonicalJson({ ...payload, receipt_id: receiptId }), 'utf8');
  const signatureB64 = crypto.sign(null, canonicalBytes, privateKeyPem).toString('base64');

  return {
    ...payload,
    receipt_id: receiptId,
    signature_alg: 'Ed25519',
    signature: signatureB64,
  };
}

export function verifyBrotherDuskReceipt(receipt, publicKeyPem, { nowIso = new Date().toISOString() } = {}) {
  const { signature, signature_alg, ...unsigned } = receipt || {};
  if (!signature || signature_alg !== 'Ed25519') {
    return { valid: false, status: 'HOLD', reason: 'MISSING_ED25519_SIGNATURE' };
  }
  const canonicalBytes = Buffer.from(canonicalJson(unsigned), 'utf8');
  const sigValid = crypto.verify(null, canonicalBytes, publicKeyPem, Buffer.from(signature, 'base64'));
  if (!sigValid) {
    return { valid: false, status: 'HOLD', reason: 'INVALID_ED25519_SIGNATURE' };
  }
  if (unsigned.authorityGranted !== false) {
    return { valid: false, status: 'HOLD', reason: 'AUTHORITY_GRANT_FORBIDDEN' };
  }
  if (Date.parse(nowIso) > Date.parse(unsigned.expires_at)) {
    return { valid: false, status: 'HOLD', reason: 'REVIEW_EXPIRED_STALE' };
  }
  if (unsigned.verdict !== 'VERIFIED_WITHIN_BOUNDS') {
    return { valid: false, status: 'HOLD', reason: unsigned.verdict };
  }
  return { valid: true, status: 'REFERENCE_ONLY', reason: 'VERIFIED_ED25519_AND_FRESH' };
}
