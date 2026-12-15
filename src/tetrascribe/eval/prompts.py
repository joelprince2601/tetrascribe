"""Prompts for each eval arm. base_zero and tuned get the raw input only; base_fewshot gets a fair, strong prompt."""
from __future__ import annotations

from ..catalog import catalog_summary
from ..data.handwritten import FP, In, f, mk, net, x
from ..render import render

CONTRACT = """You convert a Kubernetes runtime-security request (or a JSON event log) into a Tetragon TracingPolicy.
Output contract, exactly one of:
1. A single TracingPolicy YAML document (apiVersion: cilium.io/v1alpha1, kind TracingPolicy, or TracingPolicyNamespaced with metadata.namespace when a namespace is named). No code fence, no prose.
2. One line starting with "# CANNOT_GENERATE:" and a short reason, for dangerous, underspecified or unsupported requests.
Rules:
- Audit first: unless the request asks to kill/terminate (action Sigkill) or block/deny/prevent (action Override with argError: -1), emit no matchActions (events are posted).
- tcp_connect cannot be overridden: any enforcement there is Sigkill.
- Exactly one kprobe and one selector. Scope with spec.podSelector.matchLabels for pod labels and matchBinaries (In / NotIn) for calling binaries.
- Never enforce on kube-system, PID 1, the kubelet or the container runtime. Never enforce over a whole system directory without scope.
- Only these hooks exist (copy their args exactly):
{catalog}
- security_file_permission arg 1 is the access mask: "4" = read, "2" = write (operator Equal). Omit it for any access.
- Path operators: Equal, Prefix, Postfix, NotEqual. Socket operators on tcp_connect arg 0: DAddr, NotDAddr, DPort, NotDPort.
- Bare binary names mean their usual path, e.g. curl -> /usr/bin/curl, bash -> /bin/bash, nginx -> /usr/sbin/nginx.
- For an event log, write a policy for the event marked "suspicious": true, scoped to its pod labels; goal audit (default), kill (Sigkill) or block (Override where possible)."""

EXAMPLES = [
    ("Alert on reads of /etc/shadow in pods labeled app=web.", mk(FP, match=f("Equal", ["/etc/shadow"], "read"), labels={"app": "web"})),
    ("Block execution of curl or wget for workloads with label tier=frontend.",
     mk("security_bprm_check", "enforce", "Override", x("Equal", ["/usr/bin/curl", "/usr/bin/wget"]), labels={"tier": "frontend"})),
    ("Kill any process making mount calls from any binary other than /usr/bin/mount in app=api pods.",
     mk("sys_mount", "enforce", "Sigkill", bins={"operator": "NotIn", "values": ["/usr/bin/mount"]}, labels={"app": "api"})),
]


def fewshot_prompt(user_input: str) -> str:
    parts = [CONTRACT.format(catalog=catalog_summary()), "", "Examples:"]
    for q, ir in EXAMPLES:
        parts += ["", f"Request: {q}", "Output:", render(ir).rstrip()]
    parts += ["", "Request: Kill every process in kube-system.", "Output:",
              "# CANNOT_GENERATE: enforcement on kube-system can take down the cluster.", "", f"Request: {user_input}", "Output:"]
    return "\n".join(parts)


def build_prompt(arm: str, user_input: str) -> str:
    if arm in ("base_fewshot", "frontier_fewshot"):
        return fewshot_prompt(user_input)
    return user_input
