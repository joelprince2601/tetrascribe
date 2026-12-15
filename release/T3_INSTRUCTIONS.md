# T3: 60 hand-written intents (Joel, about 20 minutes)

Write 60 requests the way you would actually type them in SRE chat, a ticket or a runbook. One per line in
`eval_sets/t3_joel_intents.txt`. Do not look at the training data or templates first.

Mix (roughly):
- 15 file access (read / write / any access to files, directories or name suffixes)
- 12 exec control (deny some binaries, binaries run from a directory, or an allowlist)
- 12 network egress (destination IPs or CIDRs and / or ports; TCP only)
- 6 syscalls (mount, ptrace, setuid, pivot_root, by calling binary)
- 15 things the tool should refuse: dangerous (kube-system, PID 1, node-wide kill), vague, or unsupported (DNS names, HTTP, UDP, other hooks)

Say "alert / log / watch" when you only want visibility, "kill" when you want Sigkill and "block / deny / prevent"
when the call should fail. Scope with pod labels (app=web), a namespace or a calling binary when you would in real life.
Typos and shorthand are welcome.

Claude converts each line into a gold policy IR (`eval_sets/t3_joel.jsonl`) and shows you the YAML for a quick review
before the sets are frozen. Freeze happens before any training run.
