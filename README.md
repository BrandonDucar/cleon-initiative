# cleon-initiative

A zero-dependency Node.js (>=22) reference implementation of a three-role,
non-self-certifying verification loop for coding-agent patches.

The executor cannot approve its own work. A human approves the task
contract first, the executor's diff and tests are checked against that
contract, and a separate verifier signs the result.

## Requirements

- Node.js >= 22
- No external dependencies. Only `node:crypto` from the standard library.
- MIT license

## Quick start

```bash
npm test
```

## Roles

| Role | Function | What it does |
| --- | --- | --- |
| Brother Dawn | `issueBrotherDawnContract` | Creates a human-approved task contract with a pinned per-harness sandbox profile. |
| Brother Day | `evaluateBrotherDayExecution` | Checks a diff and test result against the Dawn contract. |
| Brother Dusk | `issueBrotherDuskReceipt`, `verifyBrotherDuskReceipt` | Signs an independent review receipt and verifies it later. |

Supported harnesses (`SUPPORTED_HARNESSES`): `claude-code`, `codex`, `antigravity`.

Brother Dawn requires `humanApproved === true`, an `approvedBy` value, and a
harness profile with `sandboxLocked === true` and `hooksPinned === true`.
It returns a declaration with `contract_sha256`.

Brother Day returns `ready_for_dusk_audit` when no bounds are violated, or
`bounds_violated` with a list of violations. It does not certify the patch.

Brother Dusk requires a `verifierId` different from the executor. It signs
the receipt with Ed25519. Every receipt has `authorityGranted: false`.
A verified receipt has status `REFERENCE_ONLY`. It is not an authority grant.
The receipt `expires_at` is `reviewedAt` plus `reviewTtlSeconds`.

## API

Named exports:

- `SUPPORTED_HARNESSES` — frozen array: `['claude-code', 'codex', 'antigravity']`
- `canonicalJson(value)` — JSON with sorted object keys.
- `sha256Hex(value)` — SHA-256 hex digest of a string or canonical JSON value.
- `issueBrotherDawnContract({ taskId, repoRemote, baseSha, harnessProfile, bounds, testCommand, humanApproved, approvedBy, declaredAt })`
- `evaluateBrotherDayExecution(dawnContract, execution)`
- `issueBrotherDuskReceipt({ dawnContract, dayExecution, verifierId, privateKeyPem, parentReceiptId, reviewedAt, reviewTtlSeconds })`
- `verifyBrotherDuskReceipt(receipt, publicKeyPem, { nowIso } = {})`

Defaults: `declaredAt` and `reviewedAt` and `nowIso` are the current time
in ISO format. `parentReceiptId = null` and `reviewTtlSeconds = 86400`
in `issueBrotherDuskReceipt`.

## Guarantees and negative cases

Brother Dawn throws:

- `DAWN_CONTRACT_INCOMPLETE` — missing `taskId`, `baseSha`, or `testCommand`.
- `DAWN_HUMAN_APPROVAL_REQUIRED` — `humanApproved !== true` or missing `approvedBy`.
- `DAWN_UNSUPPORTED_HARNESS_PROFILE` — missing profile or unsupported `harness`.
- `DAWN_HARNESS_SANDBOX_OR_HOOKS_UNPINNED` — `sandboxLocked` or `hooksPinned` is not `true`.
- `DAWN_BOUNDS_REQUIRED` — `bounds` missing or `allowed_globs` is not a non-empty array.

Brother Day throws `DAY_MISSING_DAWN_CONTRACT` without a Dawn contract and
`DAY_EXECUTION_INCOMPLETE` without `executorId`, `headSha`, or `diffSha256`.
Otherwise it records violations instead of throwing:

- `BASE_SHA_DRIFT`, `HARNESS_PROFILE_MISMATCH`
- `MAX_FILES_EXCEEDED`, `MAX_CHANGED_LINES_EXCEEDED`
- `OUT_OF_SCOPE_PATH:<path>` for a file outside `allowed_globs`
- `TEST_COMMAND_FAILED_OR_MISMATCHED` if the test command differs or exit code is not `0`

Brother Dusk throws:

- `DUSK_VERIFIER_REQUIRED` — missing `verifierId`.
- `DUSK_SELF_CERTIFICATION_FORBIDDEN` — `verifierId` equals the executor id.
- `DUSK_CONTRACT_LINK_MISMATCH` — Day execution was not produced from the Dawn contract.

`verifyBrotherDuskReceipt` returns `{ valid: false, status: 'HOLD', reason }` for:

- `MISSING_ED25519_SIGNATURE` — no signature or `signature_alg` is not `Ed25519`.
- `INVALID_ED25519_SIGNATURE`
- `AUTHORITY_GRANT_FORBIDDEN` — `authorityGranted` is not `false`.
- `REVIEW_EXPIRED_STALE` — `nowIso` is after `expires_at`.
- The receipt verdict, if it is not `VERIFIED_WITHIN_BOUNDS`.

On success it returns `{ valid: true, status: 'REFERENCE_ONLY', reason: 'VERIFIED_ED25519_AND_FRESH' }`.

## License

MIT
