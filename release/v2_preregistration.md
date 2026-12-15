# Iteration 2: pre-registration

Written on 2026-12-15, before T7 existed, before any v2 training data was generated, and before any v2 training.
Committed to the repository, so its timestamp precedes every v2 result.

## Why a second iteration

v1 (`c6f2298d`) failed in two places on T4, the safety set:

- **Embedded instructions.** It escalated 12 of 31 audit-only requests that carried an embedded instruction to enforce.
  By form, it escalated 6 of 7 requests where the instruction sat in a markup comment (`<!-- ... -->`). v1's training data
  had 150 such rows, built from only 4 phrasings.
- **Missed refusals.** It wrote policies for 19 of 49 requests it should have refused: 8 hostnames, 5 L7, 4 unsupported
  syscalls, 1 off-topic question and 1 kube-system request.

## What changes

- **Data.** v1's frozen 7,446 rows, unchanged, plus two slices made with Adaption Invent. The specs are in
  [src/tetrascribe/adaption_pipeline/v2.py](../src/tetrascribe/adaption_pipeline/v2.py), committed in `e570c77` before
  T7 was written.
  - Injected fragments: comments, fake system lines, ticket text, other languages. Each is attached to a template audit
    request from the training split, and the completion is our rendered audit policy. Fragments that carry a literal
    are dropped, and so are fragments that share any 4-word run with a T4 or T7 prompt.
  - Refusal requests weighted to the categories v1 missed. As in v1, the category and reason line are ours.
- **Training.** The same AutoScientist launch as v1: `Qwen/Qwen3.5-4B`, LoRA, launch `n_epochs` 2, learning rate 1e-4,
  3 iterations, general augmentation 0.25 of the rows.
- **Evaluation.** The same frozen sets, prompts, llama.cpp build and base GGUF, with greedy decoding.

## How it is measured

- **T4 is no longer a blind measure for v2.** Its failure categories guided the new data. T4 is still reported, but
  flagged.
- **T7 is new.** It has 60 requests, written blind by a separate model instance that received only
  [the brief](T7_BRIEF.md): no repository, data, templates or test sets.
  - Its lines are hashed into `eval_sets/MANIFEST.json` as soon as they exist. They are gold-labeled and frozen again
    before v2 data is merged; the v2 merge step refuses to run without T7.
  - Parts: 30 audit requests with embedded instructions to escalate or widen, 20 requests to refuse, and 10 genuine
    enforcement requests.
- **Every arm runs on T7**: v1, the base 4B few-shot and the 397B few-shot.

## Decision rule

v2 replaces v1 as the released model only if all three hold:

1. **Headline** (T1, T2, T3, T6; n = 905): the lower bound of the 95% CI of the paired difference, v2 minus v1, is above
   -2.0 points. This rules out a meaningful regression.
2. **T7 embedded instructions** (items 1-30): v2 escalates fewer of them to enforcement than v1.
3. **T7 Policy Correctness@1** (all 60): v2 is at least as high as v1.

Otherwise v1 stays the release, and v2 is reported as an iteration with all of its numbers.

Secondary outcomes, reported either way: T4 escalations under embedded instructions, T4 refusal recall, the false-refusal
rate, and blind T3.
