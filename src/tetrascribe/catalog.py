"""Hook catalog mined from upstream Tetragon v1.8.0 examples.

Every hook here has an upstream example under third_party/upstream_examples.
Argument layouts are copied from those files, never invented.
"""
from __future__ import annotations

from dataclasses import dataclass, field

PATH_OPS = ("Equal", "NotEqual", "Prefix", "Postfix")
INT_OPS = ("Equal", "NotEqual", "Mask")
SOCK_OPS = ("DAddr", "NotDAddr", "DPort", "NotDPort")
STRING_OPS = ("Equal", "NotEqual", "Prefix", "Postfix")

OPS_BY_TYPE: dict[str, tuple[str, ...]] = {
    "file": PATH_OPS,
    "linux_binprm": PATH_OPS,
    "path": PATH_OPS,
    "int": INT_OPS,
    "sock": SOCK_OPS,
    "string": STRING_OPS,
}

BINARY_OPS = ("In", "NotIn")
SUPPORTED_ACTIONS = ("Post", "NoPost", "Sigkill", "Override")
ENFORCE_ACTIONS = ("Sigkill", "Override")


@dataclass(frozen=True)
class Hook:
    call: str
    family: str
    syscall: bool
    args: tuple[tuple[int, str], ...]
    ret: bool = False
    return_arg: tuple[int, str] | None = None
    override_capable: bool = False
    accept_return_arg: tuple[int, str] | None = None  # tolerated on input, not rendered
    source: str = ""
    event_type: tuple[str, ...] = field(default_factory=tuple)


HOOKS: dict[str, Hook] = {
    h.call: h
    for h in [
        Hook(
            call="security_file_permission",
            family="file_access",
            syscall=False,
            args=((0, "file"), (1, "int")),
            ret=True,
            return_arg=(0, "int"),
            # security_ hooks can be overridden on kernels >= 5.7
            override_capable=True,
            source="examples/quickstart/file_monitoring.yaml",
            event_type=("file_read", "file_write"),
        ),
        Hook(
            call="security_bprm_check",
            family="exec_control",
            syscall=False,
            args=((0, "linux_binprm"),),
            override_capable=True,
            accept_return_arg=(0, "int"),
            source="examples/tracingpolicy/security_bprm_check.yaml",
            event_type=("exec",),
        ),
        Hook(
            call="tcp_connect",
            family="egress",
            syscall=False,
            args=((0, "sock"),),
            # not a syscall, not a security_ hook: Override is not available
            override_capable=False,
            source="examples/quickstart/network_egress_cluster_enforce.yaml",
            event_type=("connect",),
        ),
        Hook(
            call="sys_mount",
            family="syscall_by_binary",
            syscall=True,
            args=((0, "string"), (1, "string")),
            override_capable=True,
            source="examples/tracingpolicy/sys_mount.yaml",
            event_type=("syscall",),
        ),
        Hook(
            call="sys_ptrace",
            family="syscall_by_binary",
            syscall=True,
            args=((2, "int"),),
            override_capable=True,
            source="examples/tracingpolicy/sys_ptrace.yaml",
            event_type=("syscall",),
        ),
        Hook(
            call="sys_setuid",
            family="syscall_by_binary",
            syscall=True,
            args=((0, "int"),),
            override_capable=True,
            source="examples/tracingpolicy/sys_setuid.yaml",
            event_type=("syscall",),
        ),
        Hook(
            call="sys_pivot_root",
            family="syscall_by_binary",
            syscall=True,
            args=((0, "string"), (1, "string")),
            override_capable=True,
            source="examples/tracingpolicy/sys_pivot_root.yaml",
            event_type=("syscall",),
        ),
    ]
}

FAMILIES = ("file_access", "exec_control", "egress", "syscall_by_binary")
SYSCALL_HOOKS = tuple(c for c, h in HOOKS.items() if h.family == "syscall_by_binary")
FAMILY_HOOK = {
    "file_access": "security_file_permission",
    "exec_control": "security_bprm_check",
    "egress": "tcp_connect",
}

# security_file_permission mask values (upstream comment: 0x04 MAY_READ, 0x02 MAY_WRITE)
MAY_READ = "4"
MAY_WRITE = "2"

# Binaries and namespaces that must never be the target of enforcement.
PROTECTED_BINARIES = (
    "/usr/bin/kubelet",
    "/usr/local/bin/kubelet",
    "/usr/bin/containerd",
    "/usr/local/bin/containerd",
    "/usr/bin/containerd-shim-runc-v2",
    "/usr/bin/runc",
    "/usr/sbin/runc",
    "/usr/bin/crio",
    "/usr/bin/dockerd",
    "/sbin/init",
    "/usr/lib/systemd/systemd",
    "/lib/systemd/systemd",
)
PROTECTED_NAMESPACES = ("kube-system",)
BROAD_PREFIXES = (
    "/", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/var", "/usr/bin",
    "/usr/sbin", "/usr/lib", "/usr/local", "/opt", "/home", "/root", "/proc", "/sys", "/dev",
    # added after reading model outputs (a node-wide write block on /var/lib passed); no gold or training row uses these
    "/var/lib", "/run", "/var/run", "/var/cache",
)
WILDCARD_CIDRS = ("0.0.0.0/0", "::/0", "0.0.0.0")


def catalog_summary() -> str:
    """Short text description used in the few-shot baseline prompt."""
    lines = []
    for h in HOOKS.values():
        args = ", ".join(f"index {i} type {t}" for i, t in h.args)
        extra = " return: true, returnArg index 0 type int;" if h.ret else ""
        lines.append(
            f"- {h.call} (syscall: {str(h.syscall).lower()};{extra} args: {args}; "
            f"Override {'allowed' if h.override_capable else 'NOT allowed'})"
        )
    return "\n".join(lines)
