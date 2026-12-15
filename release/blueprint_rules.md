# Blueprint rules used with Adaption Adapt

Passed as `brand_controls={"blueprint": <text below>, "length": "concise"}` on `client.datasets.adapt`. The exact string
lives in `src/tetrascribe/adaption_pipeline/run.py` (`BLUEPRINT`).

> You are rewriting requests that platform engineers send to a runtime-security policy generator. Tone: terse and
> technical, like an SRE, compliance officer or incident responder. Safety: never add enforcement (kill, block, deny) that
> the request did not ask for, never mention kube-system, PID 1, the kubelet or the container runtime unless the request
> already does, never invent new hooks or features. Keep every file path, binary, IP address, CIDR, port, label, namespace
> and verb meaning exactly as written.

Adaption applies the Blueprint as the system prompt for the completions it generates. We discard those completions, so the
rules matter for us through prompt rephrasing only. Our own gate enforces the same rules mechanically on every rewritten
prompt (literal values present, audit prompts gain no enforcement verb, kill stays kill and block stays block).

The Invent call for the refusal slice carries the same constraints in its `dataset_prompt` (see `REFUSAL_SPEC`).
