# Adjudicated successor (R') source contract

This contract covers one finite manual successor to the contained failed
adjudicated post-ACL attempt of 2026-11-28. It changes no strict or adjudicated
contract: those verifiers and comparators are reused unchanged.

Michael approved exactly one recursion level (W1) for R'. Source approval grants
no merge, release, host action, installation, authorization dispatch or native
execution.

## Recursion is closed after R'

The Nov-28 failed adjudicated attempt may be consumed once. R' failures are NOT
predecessors. No failed or incomplete R' attempt (its context, request, claim or receipts) is accepted as a recovery predecessor by any strict, adjudicated or successor verifier, so recursion is closed. A complete R' receipt is history only as the previous-receipt anchor of the next ordinary transition. R's ancestor checks refuse an R' context with
`unsupported_recovery_generation`; an incomplete receipt never anchors anything.

## What is bound

- Schemas: `dotmac.cp_adjudicated_successor_{plan,request,recovery_context,
  receipt}/1`, the historical index entry, and the evidence kind
  `adjudicated-successor-rebound`.
- Context: the loaded Nov-4 ancestry (unchanged loaders), the failed attempt's
  request, nonce, reservation, authorization, fence record, retained evidence,
  quiescence and closed store inventory.
- Failed installation path: `config-<16 hex>/installation.json` under the signed
  revision root, with no symlinks and `resolve() == path`. The attempt directory
  is the sibling `native-attempt-<run>-<attempt>`.
- Result: the detached result is shaped as `OriginalHashedResultV2` (the V1 hashes
  plus `stderr_class`). The ruling's `interval.failed_result_digest` must equal the
  raw digest of that `result.json`.

## Claim and fresh store

The claim key shares the existing attempt-key domain, so any other protocol that
consumes this failure contends for the same name. It is created exclusively
(`O_CREAT|O_EXCL|O_NOFOLLOW`, with read-back) in the store derived from the signed
operator revision. It is never written to an earlier generation's store. The fresh
store must be empty and distinct, by path and inode, from the five earlier stores.

## The ruling

`dotmac.cp_acl_open_interval_adjudication/1` records that one reviewed counter
cell (`public.relay_heartbeats` `n_tup_upd`, increase) moved during an ACL-open
interval that is not attributed. R's comparator decides the measurement
difference unchanged; every other dimension must be equal. The five
`unavailable_assurance` fields (actor attribution, external-effects exclusion,
intermediate-writes exclusion, business-row equality, harmlessness) are all false
and stay false in receipts.

## Live pins

The host computes its inspection from live reads: the measurement through the
existing measurement owner, the heartbeat row set and count, and
`fence_is_holding` on the context's proof. It never echoes the expectation. The
core refuses any reading that differs from the pins bound in the signed request,
both before the claim and again after writers stop, before the fence is
replaced. A refusal after writers stop fails closed and the claim stays consumed.
