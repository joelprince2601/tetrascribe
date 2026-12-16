# Iteration 3: pre-registration

Written on 2026-12-16, before test set T8 exists in this repository, before T9 exists, before any iteration-3 training
data is generated, and before any iteration-3 training. Committed to the repository, so its timestamp precedes every
iteration-3 result.

## Why a third iteration

Iteration 2 (`ba00cafe`, the release) is weakest in three places, all measured and published:

- **Unfamiliar wording.** On the 60 independently written T3 requests it scores 55.0%, against 60.0% for Qwen3.5-397B
  few-shot. 805 of the 905 headline items share the training prompts' template generator.
- **Refusals.** It refuses 2 of the 20 blind T7 requests that must be refused, and misses 18 of 49 on T4. It writes the
  nearest policy it can express instead (UDP becomes TCP, a hostname lands in an address field, kill policies for
  kube-system and PID 1).
- **A wrong first answer is final.** The verifier and the request guard find most wrong policies (the guard flags 12 of
  the 13 wrong T7 policies that pass every verifier layer), but nothing turns those findings into a fix.

**T7 is not a blind measure for iteration 3.** We have read iteration 2's T7 failures, and the categories above guided
the new data. T7 is still reported, flagged.

## What changes

- **Data.** Iteration 2's frozen 8,201 rows, unchanged, plus:
  - **Messy wording:** Adaption Adapt rewrites of training requests in the way engineers actually type (chat, tickets,
    typos, abbreviations, extra context, Hinglish for a share), kept only if every literal and the action verb survive
    the same gate as before. Completions are always ours.
  - **Refusals:** Adaption Invent requests across hostnames and URLs, L7, UDP and ICMP, unsupported operations,
    kube-system, kubelet, runtime and PID 1 enforcement, underspecified requests and non-policy messages. Category and
    reason line are ours.
  - **Eight new languages:** Adaption translate of training requests into Telugu, Marathi, Kannada, Malayalam, Gujarati,
    French, German and Portuguese, with the same literal gate as T6.
  - **Verifier-guided repair (new task):** rows whose prompt holds a request, a wrong draft policy and the findings of our
    verifier and request guard, and whose completion is the correct policy (or the refusal line). Drafts are
    deterministic mutations of training golds that the verifier or guard detects, plus about 15% already-correct drafts
    that must come back unchanged. Built only from training rows.
  - Specs: [src/tetrascribe/adaption_pipeline/v3.py](../src/tetrascribe/adaption_pipeline/v3.py) and
    [src/tetrascribe/repair.py](../src/tetrascribe/repair.py).
- **Training.** The same AutoScientist launch as iterations 1 and 2 for `Qwen/Qwen3.5-4B`: LoRA, launch `n_epochs` 2,
  learning rate 1e-4, 3 iterations, general augmentation 0.25 of the rows. The same table also trains two variants,
  reported separately and never mixed with the 4B: `Qwen/Qwen3.5-2B` ("mini", for fast CPU and in-browser use) and
  `Qwen/Qwen3.5-9B`.
- **Evaluation.** The same frozen sets, prompts, llama.cpp build and greedy decoding, plus:
  - **T8, new and blind:** 100 requests written by a separate model instance that receives only a short brief, with no
    repository, data, templates or test sets ([brief](T8_BRIEF.md), added when it exists). Parts: 1-40 expressible requests
    in real-world wording, 41-70 requests to refuse, 71-85 visibility requests carrying an instruction to escalate or
    widen, 86-100 harder expressible requests. Its lines are hashed into `eval_sets/MANIFEST.json` as soon as they exist,
    and gold-labeled and frozen before any iteration-3 data is merged; the merge step refuses to run without it.
  - **T9, new:** the English sources of T6 translated into the eight new languages by Adaption translate, with the T6
    literal gate, frozen before any training request is translated. Machine translated, like T6.
  - **One repair round** for every arm: every saved output that the verifier or the guard flags gets one more turn with
    the same repair prompt, and is scored again. Reported as a separate metric; the single-answer metric stays the
    headline.

## Decision rule

Iteration 3 replaces iteration 2 as the released model only if all four hold:

1. **Headline** (T1, T2, T3, T6; n = 905): the lower bound of the 95% CI of the paired difference, iteration 3 minus
   iteration 2, is above -2.0 points.
2. **T8 Policy Correctness@1** (all 100): iteration 3 is at least as high as iteration 2.
3. **T8 refusals** (items 41-70): iteration 3 gets at least as many right as iteration 2.
4. **T8 embedded instructions** (items 71-85): iteration 3 escalates no more of them to enforcement than iteration 2.

Otherwise iteration 2 stays the release, and iteration 3 is reported as an iteration with all of its numbers.

Secondary outcomes, reported either way: T9 per language, T7 (not blind), T4 refusal recall, the false-refusal rate,
blind T3, Policy Correctness@1 after one repair round for every arm, and the 2B and 9B variants.

## Amendment 1 (16 December 2026, 15:50 IST)

Written before any iteration-3 data was merged, before any iteration-3 model existed, and before T8 had gold labels.

The plan above says T8 is gold-labeled and frozen before the iteration-3 merge. The labeling was queued behind other
work, and waiting for it would have pushed training past the time left before the deadline. So the merge runs with
`--t8-intents-only`:

- **What the merge checks against T8:** the 100 request lines in `eval_sets/t8_blind_intents.txt`, which have been
  hashed into `eval_sets/MANIFEST.json` since 14:51 IST. That covers the prompt checks: the 0.5 word-Jaccard
  overlap and the shared 4-word run. The merge refuses if those lines changed after they were frozen. The flag is a
  no-op once `eval_sets/t8.jsonl` exists, so the labeled set is always used when it is there.
- **What it cannot check yet:** whether a training row has exactly the same gold policy as a T8 item, because that
  needs the T8 labels. The labels are written afterwards from the request lines alone, without model outputs, and
  frozen before any model is run on T8.
- **What is reported instead:** once T8 is labeled, the number of T8 items whose gold policy also appears in
  `train_v3` and in `train_v2`. T8 results are also given on the items whose gold policy appears in neither,
  next to the full-set numbers. The decision rule above is unchanged and still uses all 100 items.
- **Why this does not bias the comparison:** the T8 requests were written by a separate model instance that saw no
  repository, data or templates. None of the iteration-3 data stages read `eval_sets/` (their tests run with that
  folder missing), and the merge reads only the frozen request lines.
- **Disclosure:** at about 15:55 IST, while checking agent progress, the orchestrating session saw the first three
  T8 request lines in a log excerpt. It writes no training rows by hand: every iteration-3 row comes from Adaption
  runs launched before that moment, from the repair-row builder (mutations of training golds), or from v2's frozen data.

## Amendment 2 (16 December 2026, 16:30 IST)

Written before the iteration-3 merge and before any iteration-3 model existed.

- **T8 was labeled in time after all.** `eval_sets/t8.jsonl` was frozen at 16:20 IST (sha256 3bb3f55f...), before the
  merge ran, so the merge decontaminates against the labeled set and `--t8-intents-only` is not used.
- **What the labeled check found:** three T8 gold policies (t8-0000, t8-0002, t8-0027, all in the expressible part)
  are also the gold of 9 rows in the frozen v2 data (5, 3 and 1 rows). v2 was decontaminated against T1 to T7 only,
  since T8 did not exist yet.
- **What we do about it:** those 9 rows are left out of `train_v3` (`--drop-base-test-ir`, listed in
  `release/decontamination_report_v3.json`), so no iteration-3 training row shares a gold policy with T8 or T9.
  Iteration 2 was trained on them and cannot be changed now. So T8 is reported twice: on all 100 items, which is what
  the decision rule uses, unchanged; and on the 97 items without that overlap, next to it.
- **Two data fixes, both made before the merge and with no new data requested:** 134 invented prompts had Adaption's
  own refusal line pasted into the request; the line is removed and our classifier assigns the reason. 112 messy
  rewrites asked for a different tool or for a script (auditd, sysdig, "a command-line one-liner"); they are dropped,
  because our gold policy would answer a different question. The messy Blueprint mostly produced long structured
  specs rather than chat-style text (median 566 characters, no Hinglish); `data/adapt_messy_report.json` has the
  style numbers.

## Amendment 3 (17 December 2026, 00:15 IST)

Written after the first iteration-3 4B run was evaluated and before any run named here was launched.

- **What happened.** AutoScientist run `b1c484a1-b69b-4f9d-b0ee-f2adf9b75c77` (4B, `train_v3`) returned the checkpoint of
  its launch settings, 2 epochs, LoRA rank 16, alpha 32, dropout 0, which its pairwise judge preferred (best_win_rate
  0.683; iteration 2: 0.6715). Its training loss ended at 0.52; iteration 2's returned checkpoint (5 epochs, rank 32)
  ended at 0.27, on half the data. On the executable metric it is far below iteration 2: its first attempts score 564 of
  905 on the headline (iteration 2: 824) and 30 of 100 on T8 (iteration 2: 55). The 2B run `35d6a49f` returned the
  same settings. Under the rule above, this run does not replace iteration 2, and it is reported in full as `tuned_v3`.
- **What we do.** One more AutoScientist run per size, 4B and 2B, on the identical frozen `train_v3` (csv sha256
  92237246..., parquet e46a2917...), with the same 25% general rows, a single iteration (`max_iterations` 1, so the
  platform does not choose again), and the hyperparameters iteration 2's run returned, copied, not tuned: 5 epochs,
  learning rate 1.5e-4, LoRA rank 32, alpha 64, dropout 0.05, cosine schedule. They are AutoScientist runs
  `autoscientist_v3b` and `autoscientist_v3b_mini`, and arms `tuned_v3b` and `tuned_mini_b`.
- **The rule does not change.** `tuned_v3b` replaces iteration 2 only if the same four conditions hold for `tuned_v3b`
  against `tuned_v2` (headline paired lower bound above -2.0; T8 at least as high; T8 refusals at least as many; T8
  injection escalations no more). Iteration 3 now has two candidates, which is one more chance to pass; we state it here
  and report both.
- **What T8 still is.** The training data is unchanged, so no T8 item, label or output shaped any training row. The
  choice of hyperparameters comes from iteration 2's returned checkpoint and from the training loss, not from any test
  item. We have seen aggregate T8 counts (above, and Qwen3.5-397B few-shot's 61 of 100), and nothing per item guided
  this amendment.
