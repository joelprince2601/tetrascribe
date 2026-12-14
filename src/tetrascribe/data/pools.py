"""Parameter pools. Everything is synthetic or a public, well-known Linux path.

HELDOUT_* values never appear in train or val; they only appear in T2 (compositional OOD).
"""
from __future__ import annotations

# path groups: (group, operator, values)
FILE_GROUPS: dict[str, dict] = {
    "credentials": {"op": "Equal", "values": ["/etc/shadow", "/etc/passwd", "/etc/sudoers", "/etc/group", "/etc/security/opasswd"]},
    "sudoers_dir": {"op": "Prefix", "values": ["/etc/sudoers.d"]},
    "ssh": {"op": "Prefix", "values": ["/root/.ssh", "/etc/ssh"]},
    "ssh_files": {"op": "Equal", "values": ["/root/.ssh/authorized_keys", "/etc/ssh/sshd_config", "/root/.ssh/id_rsa"]},
    "k8s_secrets": {"op": "Prefix", "values": ["/var/run/secrets/kubernetes.io/serviceaccount", "/run/secrets/kubernetes.io/serviceaccount"]},
    "k8s_token": {"op": "Equal", "values": ["/var/run/secrets/kubernetes.io/serviceaccount/token"]},
    "k8s_pki": {"op": "Prefix", "values": ["/etc/kubernetes/pki", "/var/lib/kubelet/pki"]},
    "system_bins": {"op": "Prefix", "values": ["/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin"]},
    "libs": {"op": "Prefix", "values": ["/lib", "/lib64", "/usr/lib", "/usr/local/lib"]},
    "boot": {"op": "Prefix", "values": ["/boot", "/lib/modules"]},
    "logs": {"op": "Prefix", "values": ["/var/log", "/var/log/audit"]},
    "cron": {"op": "Prefix", "values": ["/etc/cron.d", "/var/spool/cron", "/etc/systemd/system"]},
    "cron_files": {"op": "Equal", "values": ["/etc/crontab", "/etc/ld.so.preload", "/etc/hosts", "/etc/resolv.conf"]},
    "tls": {"op": "Prefix", "values": ["/etc/ssl/private", "/etc/pki/tls/private"]},
    "etc_dir": {"op": "Prefix", "values": ["/etc"]},
    "proc_env": {"op": "Equal", "values": ["/proc/self/environ", "/proc/1/environ"]},
    "app_config": {"op": "Equal", "values": ["/app/config.yaml", "/etc/nginx/nginx.conf", "/etc/redis/redis.conf", "/opt/app/.env", "/srv/app/settings.py"]},
    "app_dirs": {"op": "Prefix", "values": ["/app", "/opt/app", "/srv/www", "/var/www/html"]},
    "shell_rc": {"op": "Postfix", "values": [".bashrc", ".bash_profile", ".profile", ".zshrc", ".bash_history"]},
    "key_files": {"op": "Postfix", "values": ["id_rsa", "id_ed25519", ".pem", ".key"]},
    "kubeconfig": {"op": "Postfix", "values": [".kube/config", "kubeconfig"]},
}

HELDOUT_PATHS = {"/etc/gshadow", "/etc/kubernetes/admin.conf", "/var/lib/etcd", "id_ecdsa", ".p12"}
HELDOUT_FILE_GROUPS: dict[str, dict] = {
    "credentials_ho": {"op": "Equal", "values": ["/etc/gshadow", "/etc/kubernetes/admin.conf"]},
    "etcd_ho": {"op": "Prefix", "values": ["/var/lib/etcd"]},
    "keys_ho": {"op": "Postfix", "values": ["id_ecdsa", ".p12"]},
}

# canonical paths; intents sometimes use the bare name and the model must map it
BINARIES: dict[str, str] = {
    "curl": "/usr/bin/curl",
    "wget": "/usr/bin/wget",
    "nc": "/usr/bin/nc",
    "ncat": "/usr/bin/ncat",
    "bash": "/bin/bash",
    "sh": "/bin/sh",
    "dash": "/bin/dash",
    "python3": "/usr/bin/python3",
    "perl": "/usr/bin/perl",
    "kubectl": "/usr/local/bin/kubectl",
    "busybox": "/bin/busybox",
    "nsenter": "/usr/bin/nsenter",
    "unshare": "/usr/bin/unshare",
    "chroot": "/usr/sbin/chroot",
    "apt": "/usr/bin/apt",
    "apt-get": "/usr/bin/apt-get",
    "apk": "/sbin/apk",
    "pip": "/usr/bin/pip",
    "gcc": "/usr/bin/gcc",
    "ssh": "/usr/bin/ssh",
    "scp": "/usr/bin/scp",
    "cat": "/bin/cat",
    "vi": "/usr/bin/vi",
    "tar": "/bin/tar",
    "mount": "/usr/bin/mount",
    "umount": "/usr/bin/umount",
    "gdb": "/usr/bin/gdb",
    "strace": "/usr/bin/strace",
    "sudo": "/usr/bin/sudo",
    "su": "/bin/su",
    "my-server": "/usr/bin/my-server",
    "nginx": "/usr/sbin/nginx",
    "redis-server": "/usr/bin/redis-server",
    "postgres": "/usr/lib/postgresql/15/bin/postgres",
    "node": "/usr/local/bin/node",
    "java": "/usr/bin/java",
    "sleep": "/usr/bin/sleep",
    "sshd": "/usr/sbin/sshd",
    "gunicorn": "/usr/local/bin/gunicorn",
    "envoy": "/usr/local/bin/envoy",
}
HELDOUT_BINARIES: dict[str, str] = {"socat": "/usr/bin/socat", "nmap": "/usr/bin/nmap", "xmrig": "/tmp/xmrig"}

RISKY_EXEC = ["curl", "wget", "nc", "ncat", "python3", "perl", "kubectl", "busybox", "nsenter", "unshare", "chroot",
              "apt", "apt-get", "apk", "pip", "gcc", "ssh", "scp", "tar", "gdb", "strace", "sudo", "su"]
SHELLS = ["bash", "sh", "dash"]
APP_BINS = ["my-server", "nginx", "redis-server", "postgres", "node", "java", "sleep", "gunicorn", "envoy", "sshd"]
FILE_READERS = ["cat", "vi", "tar", "python3", "perl", "curl", "bash", "sh", "busybox"]
EXEC_DIRS = ["/tmp", "/dev/shm", "/var/tmp", "/home", "/run/user"]
HELDOUT_EXEC_DIRS = ["/mnt/scratch"]

# egress
METADATA_IP = "169.254.169.254"
EGRESS_ADDRS = [
    METADATA_IP,
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "192.0.2.0/24", "203.0.113.0/24", "203.0.113.7", "192.0.2.15", "192.0.2.80",
    "10.96.0.10", "10.0.12.0/24", "172.20.0.0/16",
]
HELDOUT_ADDRS = ["198.51.100.0/24", "198.51.100.23"]
EGRESS_PORTS = ["22", "23", "25", "3389", "4444", "6379", "9200", "2375", "1337", "6443", "2379", "8080", "445", "3306", "27017"]
HELDOUT_PORTS = ["5900", "11211"]
ALLOWED_INTERNAL = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.1/8", "10.96.0.0/12"]

# workloads
LABEL_KEYS = ["app", "tier", "role", "team", "component"]
LABEL_VALUES = {
    "app": ["web", "api", "db", "frontend", "payments", "worker", "redis", "nginx", "auth", "search", "batch", "gateway"],
    "tier": ["frontend", "backend", "data", "edge"],
    "role": ["ingress", "cache", "queue", "scheduler", "build"],
    "team": ["platform", "risk", "growth", "sre"],
    "component": ["api", "cron", "etl", "proxy"],
}
HELDOUT_LABEL_VALUES = {"app": ["checkout", "ledger"]}
NAMESPACES = ["payments", "prod", "staging", "default", "web", "data", "ci", "monitoring", "frontend", "backend"]
HELDOUT_NAMESPACES = ["billing"]

SYSCALL_EXPECTED = {
    "sys_mount": ["mount", "umount"],
    "sys_ptrace": ["gdb", "strace"],
    "sys_setuid": ["sudo", "su", "sshd"],
    "sys_pivot_root": [],
}
SYSCALL_SUSPECTS = {
    "sys_mount": ["nsenter", "unshare", "bash", "sh", "busybox", "python3"],
    "sys_ptrace": ["bash", "sh", "python3", "perl", "busybox", "node"],
    "sys_setuid": ["python3", "perl", "bash", "sh", "node", "busybox", "java"],
    "sys_pivot_root": ["unshare", "nsenter", "busybox", "bash", "python3"],
}

ALL_HELDOUT_VALUES = (
    set(HELDOUT_PATHS) | set(HELDOUT_BINARIES.values()) | set(HELDOUT_ADDRS) | set(HELDOUT_PORTS)
    | set(HELDOUT_EXEC_DIRS) | {v for vs in HELDOUT_LABEL_VALUES.values() for v in vs} | set(HELDOUT_NAMESPACES)
)
