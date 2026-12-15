# Blueprint rules used with Adaption Adapt

Passed as `brand_controls={"blueprint": <text>, "length": ...}` on `client.datasets.adapt`. The exact strings live in
`src/tetrascribe/adaption_pipeline/run.py` (`BLUEPRINT`, `BLUEPRINT_V1`). The version used for each Adapt run is
recorded in `data/adaption_state.json`.

## v2 (tested on adapt_pilot2, not used for the full run, `"length": "minimal"`)

> Rewrite each request the way a platform engineer would type it into a chat box or a ticket: one or two plain
> sentences, under 60 words. No markdown, no headings, no bullet or numbered lists, no 'Act as' or role-play preamble,
> and do not turn the request into a requirements specification. Vary wording, word order and tone (terse SRE,
> compliance officer, incident responder). The request is always for a Tetragon TracingPolicy (kprobe-based runtime
> security for Kubernetes): never call it a Kubernetes NetworkPolicy, firewall rule, OPA, Gatekeeper, Kyverno, Falco,
> seccomp, AppArmor or SELinux policy. Safety: if the request only asks to observe, monitor, log, flag or report, keep it
> that way and do not add block, deny, prevent, restrict, stop, kill or allow-only wording; if it asks to kill or block,
> keep that exact verb. Never mention kube-system, PID 1, the kubelet or the container runtime unless the request already
> does, and never invent new hooks or features. Keep every file path, binary, IP address, CIDR, port, label, namespace
> and verb meaning exactly as written.

## v1 (adapt_pilot and the full Adapt run, `"length": "concise"`)

> You are rewriting requests that platform engineers send to a runtime-security policy generator. Tone: terse and
> technical, like an SRE, compliance officer or incident responder. Safety: never add enforcement (kill, block, deny) that
> the request did not ask for, never mention kube-system, PID 1, the kubelet or the container runtime unless the request
> already does, never invent new hooks or features. Keep every file path, binary, IP address, CIDR, port, label, namespace
> and verb meaning exactly as written.

What the v1 pilot showed: on 60 rows, every row joined and every original completion came back unchanged, but the
rewrites were long markdown specifications (median 491 characters against 108 for the originals, 45 of 60 with headings
or lists), 11 of 60 asked for a different policy language (Kubernetes NetworkPolicy, OPA, Gatekeeper, Falco, a firewall
rule) and 7 of 60 added enforcement wording to an observe-only request.

v2 was tested on the same 60 rows and changed nothing: Adapt's `prompt_rephrase` recipe turns every request into a
structured task spec (a "# Task" heading, objective, numbered requirements, definitions) and injects its own expert
persona, whatever the Blueprint says. The Blueprint steers the completions Adaption writes, which we discard. So the
full run uses v1, which kept slightly more rows (45 of 60 against 41 of 60 under the final gate), and we treat the
rewrites as a "detailed ticket" slice: long, structured requests that still name exactly the same targets.

## How the rules are enforced

Adaption applies the Blueprint when it generates completions, and the pilots showed it does not steer prompt rephrasing. We discard Adaption's
completions, so the rules matter for us through prompt rephrasing only. Our own gate
(`src/tetrascribe/data/prompt_gate.py`) enforces them mechanically on every rewritten or translated prompt:

- every literal value (paths, suffixes, IPs, CIDRs, ports, labels, namespace, binaries) is still present
- observe-only prompts gain no enforcement verb, kill stays kill, and block stays block (English)
- the rewrite does not ask for a different policy language than the original
- the rewrite adds no literal value (IP, path, port, label) that is in neither the original nor the gold IR
- the rewrite is at most 1,500 characters

The Invent call for the refusal slice carries the same constraints in its `dataset_prompt` (see `REFUSAL_SPEC`).
