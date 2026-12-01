<!-- DRAFT, not posted. Intended as a comment on #151 (F4, crash consistency), with a one-line pointer comment on #154 (F7). -->

# [C07] F4 follow-up: a correction to our grounding, and a crash-recovery rule that hides a replay (7.6.1, 7.3.1)

## Requirement

[7.6.1](https://github.com/LFDT-ProofOfControl/ov-poc-standard/blob/152a6bfde5cfca2566261cf747882eb0aae75c78/0.1/en/0x10-C07-Evidence-Generation-and-Properties.md#L109) (Level 2), with the text #151 proposes to append, and [7.3.1](https://github.com/LFDT-ProofOfControl/ov-poc-standard/blob/152a6bfde5cfca2566261cf747882eb0aae75c78/0.1/en/0x10-C07-Evidence-Generation-and-Properties.md#L61) (Level 2):

> 7.3.1: Verify that evidence records are hash-chained or Merkle-anchored so that modifying, inserting, or reordering any record invalidates the chain, …

Numbering is unchanged on `master` at `152a6bf`.

## Correction

#151 and #154 cite our C07 assessment at `f15bc45`. #154 cites `TestC07_7_3_1_ModifyInsertReorderDeleteAreDetected` as exercising 7.3.1, and our assessment listed it as passing for all five cases: modify, insert, reorder, delete and **replay**.

That was wrong. The **replay** case has failed since v3.3.3, the release that contains the #151 fix. The other four cases pass. We published an erratum: [`docs/CONFORMANCE_C07-ERRATA.md`](https://github.com/bigblue-r4/kiss-protocol/blob/main/docs/CONFORMANCE_C07-ERRATA.md) (kiss-protocol PR #81).

## Issue

The failure is a direct consequence of the crash-recovery rule we described in #151.

- After v3.3.3, opening the log treats whatever follows the last signed head as a crash tail, when it is a partial record or exactly one complete record.
- That tail is moved to a quarantine file (kept, never signed) and recorded as a WARN "crash tail recovered".
- An attacker who appends **one copy of an already committed record** after the head produces a tail that looks exactly like that.
- So the log opens. The replayed record never enters the signed history, but **it is reported as an interrupted write, not as tampering**. Two or more replayed records, or any modification, insertion, reordering or deletion, are still rejected.

This is the case Bjørn Vidar Hauge (VERITON AS) described in his comment on #151: recovery must not hide a mismatch "merely by classifying the later tail as incomplete". We reproduced it on our own log. That makes his paired assessor case concrete.

## Minimal reproducing example

Log of 3 records, signed head at size 3:

```
witness.log:     [r1][r2][r3]          tree-head.json: size 3, root R3, signed
tamper:          [r1][r2][r3][r1']     r1' = a byte-for-byte copy of r1, appended
open (v3.3.3+):  tail [r1'] = one complete record after the head
                 → moved to witness.log.crash-tail-<time>, WARN log_crash_tail_recovered
                 → log opens at size 3, root R3
expected:        replay reported as tampering (or at least as "duplicate of committed record 1")
```

Reproduce on our tagged suite:

```bash
git clone https://github.com/bigblue-r4/kiss-protocol && cd kiss-protocol
git checkout c07-assessment-2026-10
go test -tags poc_c07 -count=1 -v ./tests/poc_c07/ -run 'TestC07_7_3_1_ModifyInsertReorderDeleteAreDetected'
# replay sub-case fails; modify, insert, reorder, delete pass
```

## Proposed text

**Append to the 7.6.1 text proposed in #151:** "Recovery that sets aside material found after the last committed record shall compare it with the committed history first. Material that duplicates a committed record, by content or by sequence number, shall be reported as a replay and not as an interrupted write."

**Proposed auditor evidence for 7.3.1:** "Alter one record in a test copy and confirm detection" becomes "Alter, insert, reorder, delete or **replay** one record in a test copy, including a single replayed record placed immediately after the last committed record, and confirm detection is reported as tampering, not as a crash."

## Our fix

- We plan to change our recovery to report a quarantined tail that duplicates a committed record as a replay (ALERT), not as a crash. It is not yet scheduled.
- Until it is, our erratum tells operators to treat a "crash tail recovered" WARN that did not follow a crash, kill or power loss as possible tampering, and to inspect the quarantine file.

---
Submitted by: SGAIL LLC — contact Chris Howard (@bigblue-r4)

<!-- Pointer comment for #154, if Chris wants it:
"Correction to the grounding above: the replay sub-case of TestC07_7_3_1_ModifyInsertReorderDeleteAreDetected has failed since v3.3.3 (the other four cases pass). Details and proposed text in our follow-up on #151: <link>." -->
