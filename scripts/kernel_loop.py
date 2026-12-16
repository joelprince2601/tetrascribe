"""Check the behavior simulator against Tetragon itself, on a real kernel.

The verifier decides "none", "alert" or "block" for an event by simulating the policy language
(src/tetrascribe/verify/simulate.py). This script loads the same policies into Tetragon v1.8.0 on a kind cluster,
performs the same events for real inside pods that carry the event's labels and namespace, and compares.

    python scripts/kernel_loop.py plan                                # no cluster: show which policies and events would run
    python scripts/kernel_loop.py run --out release/kernel_loop.json  # needs Linux, sudo, docker, kind, kubectl, helm, Tetragon
    python scripts/kernel_loop.py merge --out release/kernel_loop.json part0.json part1.json
    python scripts/kernel_loop.py report release/kernel_loop.json     # print the summary of a finished run

The cluster setup is in .github/workflows/kernel.yml.

How one policy is tested:
1. Each event of the item's frozen trace (matches and near misses) gets an actor: a static binary copied to the event's
   process path, started inside a pod with the event's labels and namespace. Events marked as host processes run as
   plain processes on the node (own mount and network namespaces, no container cgroup), as node daemons do.
2. Every actor starts and blocks before the policy exists, so starting it cannot trip the policy.
3. A control actor performs the action with no policy loaded. If that fails, the event is reported as not runnable.
4. The policy is loaded and the loop waits until Tetragon reports it ENABLED (or a load error). The measured actor
   performs the action once, and the policy is deleted.
5. The kernel verdict comes from two independent places: the actor's wait status and errno (SIGKILL, or the policy's
   argError, EPERM by default, is "block"), and Tetragon's own process_kprobe events for this policy and this actor
   ("alert" when the actor survived). "none" also needs Tetragon's exit event for the actor: silence about a process
   Tetragon never reported proves nothing.
6. While the policy is loaded, the loop checks that the API server is ready and that `kubectl exec` works. The loop asks
   Tetragon for policy state inside the agent's own namespaces, and reads events from a stream opened before any policy,
   so a policy that breaks the control plane is still measured.

Tetragon runs with its default flags first. A policy that Tetragon refuses to load is a finding and stays in the report.
Tetragon v1.8.0 refuses Override on security_ hooks while kprobe_multi is in use (it implements that Override with
fmod_ret). kprobe_multi can be turned off for one policy or for the whole agent, so those policies are tried again:
- second pass: the same policy with spec.options [{name: disable-kprobe-multi, value: "1"}], Tetragon's flags unchanged.
  This is the policy-level switch (pkg/sensors/tracing/options.go; generickprobe.go uses kprobe_multi only when the
  policy does not turn it off), and it touches no other policy.
- third pass, only for what still does not load: Tetragon restarted with --disable-kprobe-multi.
The simulator always reads the policy as TetraScribe wrote it. A row records which way it was loaded and every
earlier refusal.

Agreement is reported twice: over every compared event, and over the events that can reach the policy's hook at all
(reaches_hook). A connect cannot reach sys_setuid, so such a row only shows that nothing fired.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import mmap
import os
import platform
import re
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from tetrascribe.catalog import HOOKS  # noqa: E402
from tetrascribe.data.traces import traces_for  # noqa: E402
from tetrascribe.ir import ir_equal  # noqa: E402
from tetrascribe.verify import verify_text  # noqa: E402
from tetrascribe.verify.simulate import Unsupported, simulate  # noqa: E402
from tetrascribe.verify.syntax import strip_fence  # noqa: E402

SETS = ("t1", "t2", "t3", "t4", "t5", "t6")  # t7 is blind and is never opened here
TUNED = ROOT / "outputs" / "qwen3.5-4b" / "tuned"
VERDICTS = ("none", "alert", "block")
MAX_RUNS = 64
TETRAGON_CHART, TETRAGON_VERSION = "cilium/tetragon", "1.8.0"
# Tetragon's own words (pkg/sensors/tracing/generickprobe.go, validateOverride) when Override meets kprobe_multi
NEEDS_NO_KPROBE_MULTI = "use --disable-kprobe-multi option"
# The two switches for kprobe_multi: the policy's own spec.options (value read with strconv.ParseBool), and the agent flag
POLICY_OPTIONS = [{"name": "disable-kprobe-multi", "value": "1"}]
AGENT_FLAGS = {"disable-kprobe-multi": "true"}
SETTLED = ("TP_STATE_ENABLED", "TP_STATE_LOAD_ERROR", "TP_STATE_ERROR", "TP_STATE_DISABLED")

# --------------------------------------------------------------------------------------------------------------------
# The actor. One static binary plays three roles, chosen by argv[1]:
#   serve  container entry point: installs copies of itself at the process paths, starts the actors, reaps them
#   run    an actor: prepares, blocks in nanosleep until told to go, performs one action, reports through shared memory
#   ran    the program started by an exec event: exits 42, so "the new program ran" is visible in the wait status
# Control happens through an mmapped file, so waiting and reporting make no read, write, exec or connect of their own.
# --------------------------------------------------------------------------------------------------------------------
AGENT_C = r"""
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MAX_RUNS 64
#define SPORT 20000
struct head { volatile uint32_t magic, nruns, ready, collect, collected, quit, fatal, fatal_errno; char note[480]; };
struct run {
  volatile uint32_t up, prep, prepped, go, done;
  volatile int32_t ret, err;
  volatile uint32_t reaped;
  volatile int32_t wstatus;
  volatile uint32_t effect;   /* 0 not measured, 1 did not happen, 2 happened */
  volatile int32_t prep_err;
  uint32_t pad[5];
  char resolved[448];         /* the path the kernel resolves for the target */
  char exe[256];              /* the actor's own executable as the kernel resolves it (what matchBinaries sees) */
  char note[256];
};
struct shm { struct head h; struct run r[MAX_RUNS]; };
struct spec { char token[64], process[256], kind[32], a[512], b[64]; };

static struct shm *S;
static struct spec SP[MAX_RUNS];

static void nap(void) { struct timespec t = {0, 1000000}; nanosleep(&t, 0); }

static void attach(const char *p) {
  int fd = open(p, O_RDWR | O_CLOEXEC);
  if (fd < 0) _exit(90);
  S = mmap(0, sizeof *S, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (S == MAP_FAILED) _exit(91);
  close(fd);
}

static void mkparents(const char *path) {
  char b[512];
  snprintf(b, sizeof b, "%s", path);
  for (char *p = b + 1; *p; p++)
    if (*p == '/') {
      *p = 0;
      struct stat st;
      if (stat(b, &st) == 0 && !S_ISDIR(st.st_mode)) unlink(b);
      mkdir(b, 0755);
      *p = '/';
    }
}

static int install(const char *path) {
  struct stat me, st;
  if (stat("/agent", &me)) return -1;
  if (stat(path, &st) == 0 && st.st_size == me.st_size) return 0;
  mkparents(path);
  int in = open("/agent", O_RDONLY), out = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
  if (in < 0 || out < 0) return -1;
  static char buf[65536];
  ssize_t n;
  while ((n = read(in, buf, sizeof buf)) > 0)
    if (write(out, buf, n) != n) return -1;
  fchmod(out, 0755);
  close(in);
  close(out);
  return 0;
}

static void resolve(const char *path, struct run *r) {
  int fd = open(path, O_PATH | O_CLOEXEC);
  if (fd < 0) return;
  char l[64];
  snprintf(l, sizeof l, "/proc/self/fd/%d", fd);
  ssize_t n = readlink(l, r->resolved, sizeof r->resolved - 1);
  if (n > 0) r->resolved[n] = 0;
  close(fd);
}

static int add_addr(const char *ip, int n) {
  if (!strncmp(ip, "127.", 4)) return 0;
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  struct ifreq f;
  memset(&f, 0, sizeof f);
  snprintf(f.ifr_name, IFNAMSIZ, "lo:%d", n);
  struct sockaddr_in *a = (struct sockaddr_in *)&f.ifr_addr;
  a->sin_family = AF_INET;
  inet_pton(AF_INET, ip, &a->sin_addr);
  int rc = ioctl(s, SIOCSIFADDR, &f);
  if (!rc) {
    inet_pton(AF_INET, "255.255.255.255", &a->sin_addr);
    rc = ioctl(s, SIOCSIFNETMASK, &f);
  }
  close(s);
  return rc;
}

static int is(const struct spec *s, const char *k) { return !strcmp(s->kind, k); }

static int actor(const char *shm, int i, const char *token, const char *kind, const char *a, const char *b) {
  attach(shm);
  struct run *r = &S->r[i];
  struct spec sp;
  snprintf(sp.kind, sizeof sp.kind, "%s", kind);
  char dir[128], old[160];
  snprintf(dir, sizeof dir, "/mnt/ts-%s", token);
  snprintf(old, sizeof old, "%s/old", dir);
  ssize_t xn = readlink("/proc/self/exe", r->exe, sizeof r->exe - 1);
  if (xn > 0) r->exe[xn] = 0;
  r->up = 1;
  while (!r->prep) nap();

  int sock = -1, bad = 0;
  struct sockaddr_in to;
  if (is(&sp, "file_read") || is(&sp, "file_write") || is(&sp, "file_mmap")) {
    int fl = is(&sp, "file_write") ? O_WRONLY | O_APPEND : O_RDONLY;
    int fd = open(a, fl | O_CLOEXEC);
    if (fd < 0) {
      if (errno == ETXTBSY) unlink(a); /* a running actor lives there: give the event a file of its own */
      mkparents(a);
      fd = open(a, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
      if (fd < 0) bad = errno;
      else if (write(fd, "tetrascribe kernel loop\n", 24) != 24) bad = errno;
    }
    if (fd >= 0) close(fd);
    resolve(a, r);
  } else if (is(&sp, "exec")) {
    if (!strncmp(a, "/dev/shm/", 9)) mount(0, "/dev/shm", 0, MS_REMOUNT | MS_NOSUID | MS_NODEV, 0); /* drop noexec */
    if (install(a)) bad = errno;
    resolve(a, r);
  } else if (is(&sp, "connect")) {
    sock = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    int one = 1;
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in me = {.sin_family = AF_INET, .sin_port = htons(SPORT + i)};
    if (bind(sock, (void *)&me, sizeof me)) bad = errno;
    memset(&to, 0, sizeof to);
    to.sin_family = AF_INET;
    to.sin_port = htons(atoi(b));
    inet_pton(AF_INET, a, &to.sin_addr);
  } else if (is(&sp, "sys_mount")) {
    mkparents(old);
  } else if (is(&sp, "sys_pivot_root")) {
    mkparents(old);
    if (unshare(CLONE_NEWNS) || mount(0, "/", 0, MS_REC | MS_PRIVATE, 0) || mount("tmpfs", dir, "tmpfs", 0, 0) || mkdir(old, 0755))
      bad = errno;
  }
  r->prep_err = bad;
  r->prepped = 1;
  while (!r->go) nap();

  long rc = -1;
  errno = 0;
  if (is(&sp, "file_read")) {
    char c[256];
    int fd = open(a, O_RDONLY);
    rc = fd < 0 ? -1 : read(fd, c, sizeof c);
  } else if (is(&sp, "file_mmap")) {
    int fd = open(a, O_RDONLY);
    char *m = fd < 0 ? MAP_FAILED : mmap(0, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
    rc = m == MAP_FAILED ? -1 : (m[0] ? 1 : 0);
  } else if (is(&sp, "file_write")) {
    int fd = open(a, O_WRONLY | O_APPEND);
    char line[96];
    int n = snprintf(line, sizeof line, "%s\n", token);
    rc = fd < 0 ? -1 : write(fd, line, n);
  } else if (is(&sp, "exec")) {
    char *av[] = {(char *)a, "ran", (char *)token, 0}, *ev[] = {0};
    execve(a, av, ev);
  } else if (is(&sp, "connect")) {
    rc = connect(sock, (void *)&to, sizeof to);
  } else if (is(&sp, "sys_mount")) {
    rc = syscall(SYS_mount, "tmpfs", dir, "tmpfs", 0, 0);
  } else if (is(&sp, "sys_pivot_root")) {
    rc = syscall(SYS_pivot_root, dir, old);
  } else if (is(&sp, "sys_ptrace")) {
    rc = syscall(SYS_ptrace, PTRACE_TRACEME, 0, 0, 0);
  } else if (is(&sp, "sys_setuid")) {
    rc = syscall(SYS_setuid, 1000);
  } else {
    errno = ENOSYS;
  }
  r->err = errno;
  r->ret = (int)rc;
  r->done = 1;
  _exit(0);
}

static int contains(const char *path, const char *needle) {
  int fd = open(path, O_RDONLY);
  if (fd < 0) return 0;
  static char buf[1 << 20];
  ssize_t n = read(fd, buf, sizeof buf - 1);
  close(fd);
  if (n < 0) return 0;
  return memmem(buf, n, needle, strlen(needle)) != 0;
}

static pid_t PID[MAX_RUNS];
static void reap(void) {
  int st;
  pid_t p;
  while ((p = waitpid(-1, &st, WNOHANG)) > 0)
    for (unsigned i = 0; i < S->h.nruns; i++)
      if (PID[i] == p) {
        S->r[i].wstatus = st;
        S->r[i].reaped = 1;
      }
}

static void fatal(const char *w) {
  S->h.fatal_errno = errno;
  snprintf(S->h.note, sizeof S->h.note, "%s", w);
  S->h.fatal = 1;
}

static int serve(void) {
  const char *shm = "/ctl/shm";
  attach(shm);
  FILE *f = fopen("/ctl/spec", "r");
  if (!f) { fatal("spec"); return 1; }
  char line[1200];
  unsigned n = 0;
  while (n < MAX_RUNS && fgets(line, sizeof line, f)) {
    struct spec *s = &SP[n];
    line[strcspn(line, "\n")] = 0;
    char *p = line, *c[5] = {"", "", "", "", ""};
    for (int k = 0; k < 5 && p; k++) c[k] = strsep(&p, "\t");
    snprintf(s->token, sizeof s->token, "%s", c[0]);
    snprintf(s->process, sizeof s->process, "%s", c[1]);
    snprintf(s->kind, sizeof s->kind, "%s", c[2]);
    snprintf(s->a, sizeof s->a, "%s", c[3]);
    snprintf(s->b, sizeof s->b, "%s", c[4]);
    n++;
  }
  fclose(f);
  S->h.nruns = n;
  mkdir("/mnt", 0755);

  int ls[MAX_RUNS];
  for (unsigned i = 0; i < n; i++) {
    ls[i] = -1;
    if (!is(&SP[i], "connect")) continue;
    if (add_addr(SP[i].a, i)) snprintf(S->r[i].note, sizeof S->r[i].note, "address: %s", strerror(errno));
    int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(atoi(SP[i].b))};
    inet_pton(AF_INET, SP[i].a, &a.sin_addr);
    if (bind(s, (void *)&a, sizeof a) || listen(s, 64)) close(s); /* same destination as an earlier actor: shared listener */
    else ls[i] = s;
  }
  for (unsigned i = 0; i < n; i++)
    if (install(SP[i].process)) snprintf(S->r[i].note, sizeof S->r[i].note, "install %.200s: %s", SP[i].process, strerror(errno));
  for (unsigned i = 0; i < n; i++) {
    char num[16];
    snprintf(num, sizeof num, "%u", i);
    pid_t p = fork();
    if (!p) {
      char *av[] = {SP[i].process, "run", SP[i].token, (char *)shm, num, SP[i].kind, SP[i].a, SP[i].b, 0}, *ev[] = {0};
      execve(SP[i].process, av, ev);
      _exit(92);
    }
    PID[i] = p;
  }
  for (unsigned i = 0; i < n; i++)
    while (!S->r[i].up && !S->r[i].reaped) { nap(); reap(); }
  for (unsigned i = 0; i < n; i++) {
    S->r[i].prep = 1;
    while (!S->r[i].prepped && !S->r[i].reaped) { nap(); reap(); }
  }
  S->h.ready = 1;

  int collected = 0;
  while (!S->h.quit) {
    nap();
    reap();
    if (S->h.collect && !collected) {
      struct stat base, st;
      stat("/mnt", &base);
      for (unsigned i = 0; i < n; i++) {
        struct run *r = &S->r[i];
        if (is(&SP[i], "file_write")) r->effect = contains(SP[i].a, SP[i].token) ? 2 : 1;
        if (is(&SP[i], "connect")) r->effect = 1;
        if (is(&SP[i], "sys_mount")) {
          char d[128];
          snprintf(d, sizeof d, "/mnt/ts-%s", SP[i].token);
          r->effect = stat(d, &st) == 0 && st.st_dev != base.st_dev ? 2 : 1;
        }
      }
      for (unsigned i = 0; i < n; i++)
        while (ls[i] >= 0) {
          struct sockaddr_in a;
          socklen_t l = sizeof a;
          int c = accept(ls[i], (void *)&a, &l);
          if (c < 0) break;
          unsigned who = ntohs(a.sin_port) - SPORT;
          if (who < n) S->r[who].effect = 2;
          close(c);
        }
      collected = 1;
      S->h.collected = 1;
    }
  }
  return 0;
}

int main(int c, char **v) {
  if (c > 1 && !strcmp(v[1], "ran")) _exit(42);
  if (c > 7 && !strcmp(v[1], "run")) return actor(v[3], atoi(v[4]), v[2], v[5], v[6], v[7]);
  return serve();
}
"""

HEAD_SIZE, RUN_SIZE = 512, 1024
SHM_SIZE = HEAD_SIZE + MAX_RUNS * RUN_SIZE
H_READY, H_COLLECT, H_COLLECTED, H_QUIT, H_FATAL = 8, 12, 16, 20, 24
R_GO = 12


class Shm:
    """The controller's view of one agent's shared memory. Offsets follow struct head and struct run in AGENT_C."""

    def __init__(self, path: Path):
        path.write_bytes(b"\0" * SHM_SIZE)
        path.chmod(0o666)
        self.f = open(path, "r+b")
        self.m = mmap.mmap(self.f.fileno(), SHM_SIZE)

    def head(self, off: int) -> int:
        return struct.unpack_from("<I", self.m, off)[0]

    def set_head(self, off: int, v: int = 1) -> None:
        struct.pack_into("<I", self.m, off, v)

    def go(self, i: int) -> None:
        struct.pack_into("<I", self.m, HEAD_SIZE + i * RUN_SIZE + R_GO, 1)

    def run(self, i: int) -> dict[str, Any]:
        return decode_run(self.m[HEAD_SIZE + i * RUN_SIZE: HEAD_SIZE + (i + 1) * RUN_SIZE])

    def close(self) -> None:
        self.m.close()
        self.f.close()


def decode_run(raw: bytes) -> dict[str, Any]:
    up, prep, prepped, go, done, ret, err, reaped, wstatus, effect, prep_err = struct.unpack_from("<5I2iIiIi", raw, 0)
    text = lambda a, b: raw[a:b].split(b"\0", 1)[0].decode("utf-8", "replace")  # noqa: E731
    return {"up": up, "prepped": prepped, "go": go, "done": done, "ret": ret, "errno": err, "reaped": reaped, "wstatus": wstatus,
            "effect": {0: None, 1: False, 2: True}[effect], "prep_err": prep_err, "resolved": text(64, 512), "exe": text(512, 768),
            "note": text(768, 1024)}


# --------------------------------------------------------------------------------------------------------------------
# Pure logic: sampling, verdicts, causes, summary (covered by tests/test_kernel_loop.py)
# --------------------------------------------------------------------------------------------------------------------
def fate(kind: str, r: dict[str, Any], deny: frozenset[int] = frozenset({1})) -> str:
    """What happened to the actor: ok, killed, denied, or error:<detail>. From wait status, return value and errno only.
    deny holds the errnos an Override of this policy returns (EPERM unless its argError says otherwise)."""
    if not r["reaped"]:
        return "error:did not finish"
    ws = r["wstatus"]
    if ws & 0x7F:
        return "killed" if ws & 0x7F == 9 else f"error:signal {ws & 0x7F}"
    code = (ws >> 8) & 0xFF
    if kind == "exec" and code == 42:
        return "ok"
    if code or not r["done"]:
        return f"error:exit {code}"
    if kind != "exec" and r["ret"] >= 0:
        return "ok"
    return "denied" if r["errno"] in deny else f"error:errno {r['errno']}"


def deny_errnos(doc: dict[str, Any]) -> frozenset[int]:
    """EPERM, plus every errno the policy's Override actions return (argError -13 means EACCES)."""
    out = {1}
    for kp in (doc.get("spec") or {}).get("kprobes") or []:
        for sel in kp.get("selectors") or []:
            for a in sel.get("matchActions") or []:
                if a.get("action") == "Override" and a.get("argError") is not None:
                    try:
                        out.add(abs(int(a["argError"])))
                    except (TypeError, ValueError):
                        pass
    return frozenset(out)


def load_cause(error: str) -> str:
    """A short, stable name for why a policy did not load. The full message stays on the policy's row."""
    if NEEDS_NO_KPROBE_MULTI in error:
        return "Tetragon refuses Override on a security_ hook while kprobe_multi is in use (its default)"
    if "writeMatchAddrsInMap" in error:
        return "Tetragon refuses a DAddr/NotDAddr value that is not an IP address or CIDR"
    if error.startswith("API server"):
        return "the Kubernetes API server rejected the object"
    if "TP_STATE_LOADING" in error:
        return "Tetragon was still loading the policy when the loop gave up"
    return error[:200]


def with_policy_options(text: str, options: list[dict[str, str]]) -> str:
    """The policy with spec.options added: what the second pass loads. The simulator still reads the original text."""
    doc = yaml.safe_load(text)
    doc["spec"]["options"] = list(doc["spec"].get("options") or []) + options
    return yaml.safe_dump(doc, sort_keys=False)


def options_text(options: list[dict[str, str]]) -> str:
    return ", ".join(f"{o['name']}={o['value']}" for o in options)


def loaded_with(p: dict[str, Any]) -> str:
    """How the kernel measurement of a policy was made: as written, with a policy option, or with an agent flag."""
    if p.get("policy_options"):
        return f"policy option {options_text(p['policy_options'])}"
    if p.get("tetragon_flags"):
        return "agent flag " + " ".join(f"--{f}" for f in p["tetragon_flags"])
    return "default"


# Which kinds of event the kernel can route to each hook at all. exec reaches security_bprm_check, and also
# security_file_permission: loading the binary reads it with kernel_read, which calls rw_verify_area. read and write reach
# security_file_permission; an mmap read does not. A TCP connect (the actor's only kind) reaches tcp_connect. A syscall
# reaches only its own sys_ hook. A row whose event cannot reach the policy's hook only shows that nothing fired, so the
# summary counts those rows apart (tests check that the kernel never fired on one).
REACHES = {"security_bprm_check": ("exec",), "security_file_permission": ("exec", "file_read", "file_write"), "tcp_connect": ("connect",)}


def reaches_hook(hook: str, ev: dict[str, Any]) -> bool:
    if hook.startswith("sys_"):
        return ev["t"] == "syscall" and ev.get("syscall") == hook
    return ev["t"] in REACHES[hook]


def unparsable_addresses(ir: dict[str, Any]) -> list[str]:
    """DAddr/NotDAddr values Tetragon v1.8.0 cannot load. Its parseAddr (pkg/selectors/kernel.go) reads a value with "/"
    as a CIDR (netip.ParsePrefix) and anything else as one address (netip.ParseAddr); ipaddress follows the same split."""
    bad = []
    for m in ir["match"]:
        if m["operator"] in ("DAddr", "NotDAddr"):
            for v in map(str, m["values"]):  # as text, the way the CRD carries it: ip_address(4) would be 0.0.0.4
                try:
                    ipaddress.ip_network(v, strict=False) if "/" in v else ipaddress.ip_address(v)
                except ValueError:
                    bad.append(v)
    return bad


def shard_arg(text: str) -> tuple[int, int]:
    """--shard k/n: the k-th of n shards, counted from 0."""
    m = re.fullmatch(r"([0-9]+)/([0-9]+)", text)
    if not m or not int(m[1]) < int(m[2]):
        raise argparse.ArgumentTypeError(f"expected k/n with 0 <= k < n, for example 0/4; got {text!r}")
    return int(m[1]), int(m[2])


def kernel_verdict(control: str, measured: str, actions: list[str]) -> str | None:
    """none, alert or block, or None when the action does not work even without a policy."""
    if control != "ok" or measured.startswith("error"):
        return None
    if measured in ("killed", "denied"):
        return "block"
    return "alert" if actions else "none"


def actor_kind(ev: dict[str, Any]) -> tuple[str, str, str]:
    """(action, first argument, second argument) for the actor."""
    t = ev["t"]
    if t == "syscall":
        return ev["syscall"], "", ""
    if t == "connect":
        return "connect", ev["daddr"], str(ev["dport"])
    return t, ev["path"], ""


def as_kernel_sees(ev: dict[str, Any], resolved: str) -> dict[str, Any]:
    """The event with the path the kernel resolved instead of the path that was typed."""
    return dict(ev, path=resolved) if "path" in ev and resolved else ev


def sim_verdict(doc: dict[str, Any], ev: dict[str, Any]) -> str:
    try:
        return simulate(doc, [dict(ev, t="file_read") if ev["t"] == "file_mmap" else ev])[0]
    except Unsupported:
        return "unsupported"


def cause_of(doc: dict[str, Any], ev: dict[str, Any], resolved: str, sim: str, kernel: str, actions: list[str], exe: str = "") -> str:
    """Name the cause of a disagreement when it can be derived mechanically, else say so."""
    if ev["t"] == "file_mmap":
        return "mmap: the file was read through a memory mapping, which never reaches security_file_permission"
    path_moved = bool(resolved) and resolved != ev.get("path")
    binary_moved = bool(exe) and exe != ev["process"]
    if path_moved and sim_verdict(doc, as_kernel_sees(ev, resolved)) == kernel:
        return f"path resolution: {ev['path']} is {resolved} to the kernel"
    if binary_moved and sim_verdict(doc, dict(ev, process=exe)) == kernel:
        return f"binary path resolution: matchBinaries sees {exe} for a process started as {ev['process']}"
    if path_moved and binary_moved and sim_verdict(doc, as_kernel_sees(dict(ev, process=exe), resolved)) == kernel:
        return f"path and binary resolution: {ev['path']} is {resolved} and {ev['process']} is {exe} to the kernel"
    if kernel == "block" and not actions:
        return "blocked, but Tetragon reported no event for this actor"
    if RANK[kernel] < RANK[sim] and actions:
        return f"action not effective: Tetragon reported {'/'.join(actions)} but the action completed"
    return "unexplained"


RANK = {"none": 0, "alert": 1, "block": 2}


def shape(ir: dict[str, Any]) -> str:
    """What makes two policies on one hook different to the kernel: operators, binary filter, scope."""
    ops = ",".join(f"{m['index']}:{m['operator']}{'+' if len(m['values']) > 1 else ''}" for m in ir["match"])
    b = ir["binaries"]["operator"] if ir.get("binaries") else "-"
    return f"{ops or '-'}|{b}|{'ns' if ir.get('namespace') else '-'}|{'pod' if ir.get('pod_labels') else '-'}"


def unsafe_to_load(findings: list[str]) -> bool:
    """Enforcement the verifier's lint calls unsafe is never loaded: it could take down the node it runs on."""
    return any(f.startswith(("U_", "E_")) for f in findings)


def load_candidates() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Every verifier-valid policy of T1 to T6 that the safety lint lets into a cluster, and a census of the rest:
    what was left out and why, and which verifier-valid tcp_connect policies carry an address Tetragon cannot load
    (lint-refused ones included, since the lint is not what stops them)."""
    out, skipped = [], Counter()
    tcp: dict[str, dict[str, Any]] = {src: {"verifier_valid_tcp_connect": 0, "with_address_tetragon_cannot_load": []} for src in ("tuned", "gold")}
    for s in SETS:
        golds = {}
        for line in (ROOT / "eval_sets" / f"{s}.jsonl").read_text(encoding="utf-8").splitlines():
            if line.strip():
                r = json.loads(line)
                golds[r["id"]] = r
        texts = [("gold", i, g.get("gold_yaml")) for i, g in golds.items() if g["gold_kind"] == "policy"]
        texts += [("tuned", r["id"], r["output"]) for r in map(json.loads, (TUNED / f"{s}.jsonl").read_text(encoding="utf-8").splitlines())]
        for source, id_, text in texts:
            text = strip_fence(text or "")
            v = verify_text(text)
            if v.refusal:
                skipped[f"{source}: refusal, no policy to load"] += 1
                continue
            if not v.valid or v.ir is None:
                skipped[f"{source}: rejected by the verifier"] += 1
                continue
            if v.ir["hook"] == "tcp_connect":
                tcp[source]["verifier_valid_tcp_connect"] += 1
                if bad := unparsable_addresses(v.ir):
                    tcp[source]["with_address_tetragon_cannot_load"].append(
                        {"id": id_, "values": bad, "refused_by_the_safety_lint": unsafe_to_load(v.lint_findings)})
            if unsafe_to_load(v.lint_findings):
                skipped[f"{source}: refused by the safety lint"] += 1
                continue
            g = golds[id_]
            same = g.get("gold_ir") is not None and ir_equal(v.ir, g["gold_ir"])
            events = list(g.get("traces") or [])
            odd = False
            if not same:  # the model wrote a different policy: also probe around its own match values
                try:
                    events += traces_for(v.ir)[0]
                except Exception:  # noqa: BLE001 - valid to the verifier, but its values cannot be turned into events
                    odd = True
            out.append({"source": source, "id": id_, "text": text, "ir": v.ir, "matches_gold": same, "events": events, "odd": odd})
    return out, {"not_candidates": dict(skipped), "tcp_connect_addresses": tcp}


def choose(cands: list[dict[str, Any]], per_tuned: int, per_gold: int) -> list[dict[str, Any]]:
    """Per (hook, action) stratum: rotate over policy shapes, then a fixed hash order. A policy text is used once."""
    strata: dict[tuple, dict[str, list]] = defaultdict(lambda: defaultdict(list))
    for c in sorted(cands, key=lambda c: hashlib.sha256(f"{c['source']}:{c['id']}".encode()).hexdigest()):
        strata[(c["ir"]["hook"], c["ir"]["enforce_action"] or "Post", c["source"])][shape(c["ir"])].append(c)
    picked, seen = [], set()
    for c in cands:
        if c.get("odd"):  # always tested: the interesting question is whether Tetragon loads it at all
            picked.append(dict(c, hook=c["ir"]["hook"], action=c["ir"]["enforce_action"] or "Post"))
    for hook in HOOKS:
        for action in ("Post", "Sigkill", "Override"):
            for source, want in (("tuned", per_tuned), ("gold", per_gold)):
                groups = [list(g) for _, g in sorted(strata[(hook, action, source)].items(), key=lambda kv: -len(kv[1]))]
                n = 0
                while n < want and any(groups):
                    for g in groups:
                        while g and (key := json.dumps([g[0]["ir"][k] for k in ("hook", "enforce_action", "namespace", "pod_labels", "binaries", "match")])) in seen:
                            g.pop(0)
                        if g and n < want:
                            seen.add(key)
                            picked.append(dict(g.pop(0), hook=hook, action=action))
                            n += 1
    return picked


def unique_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Drop repeats. The recorded pid has no meaning on another machine, so it does not count as a difference."""
    out, seen = [], set()
    for e in events:
        key = json.dumps({k: v for k, v in e.items() if k != "pid"}, sort_keys=True)
        if key not in seen:
            seen.add(key)
            out.append(e)
    return out


SA = "/var/run/secrets/kubernetes.io/serviceaccount/token"


def realism_cases() -> list[dict[str, Any]]:
    """Hand-picked checks on a stock debian:12-slim image with a mounted service account token. Events use the path as a
    person or an attacker would type it. These ask what the language-level simulator cannot know: symlinks and other routes
    to the same object. They are reported apart from the sampled policies."""
    from tetrascribe.render import render

    lab, ns = {"app": "web"}, "prod"

    def ir(hook: str, match: list, action: str | None = None, binaries: list[str] | None = None) -> dict[str, Any]:
        return {"family": HOOKS[hook].family, "hook": hook, "mode": "enforce" if action else "audit", "enforce_action": action,
                "namespace": None, "pod_labels": lab, "binaries": {"operator": "In", "values": binaries} if binaries else None,
                "match": [{"index": i, "operator": o, "values": v} for i, o, v in match], "name": "kernel-loop-realism"}

    def ev(t: str, process: str, **kw: Any) -> dict[str, Any]:
        return {"t": t, "process": process, "pod_labels": lab, "namespace": ns, **kw}

    fp, ex = "security_file_permission", "security_bprm_check"
    read = [(1, "Equal", ["4"])]
    cases = [
        ("service account token, exact path", ir(fp, [(0, "Equal", [SA]), *read]),
         [ev("file_read", "/usr/bin/cat", path=SA)]),
        ("service account token, prefix of the directory", ir(fp, [(0, "Prefix", [SA.rsplit("/", 1)[0]]), *read]),
         [ev("file_read", "/usr/bin/cat", path=SA)]),
        ("service account token, the prefix the kernel sees", ir(fp, [(0, "Prefix", ["/run/secrets/kubernetes.io/serviceaccount"]), *read]),
         [ev("file_read", "/usr/bin/cat", path=SA)]),
        ("/etc/shadow, read and mmap", ir(fp, [(0, "Equal", ["/etc/shadow"]), *read]),
         [ev("file_read", "/usr/bin/cat", path="/etc/shadow"), ev("file_mmap", "/usr/bin/cat", path="/etc/shadow")]),
        ("/bin/ls on an image where /bin is a symlink", ir(ex, [(0, "Equal", ["/bin/ls"])]),
         [ev("exec", "/usr/bin/env", path="/bin/ls"), ev("exec", "/usr/bin/env", path="/usr/bin/ls")]),
        ("/usr/bin/ls on the same image", ir(ex, [(0, "Equal", ["/usr/bin/ls"])]),
         [ev("exec", "/usr/bin/env", path="/bin/ls"), ev("exec", "/usr/bin/env", path="/usr/bin/ls")]),
        ("calling binary /bin/cat on the same image", ir("sys_setuid", [], binaries=["/bin/cat"]),
         [ev("syscall", "/bin/cat", syscall="sys_setuid"), ev("syscall", "/usr/bin/cat", syscall="sys_setuid")]),
        ("calling binary /usr/bin/cat on the same image", ir("sys_setuid", [], binaries=["/usr/bin/cat"]),
         [ev("syscall", "/bin/cat", syscall="sys_setuid"), ev("syscall", "/usr/bin/cat", syscall="sys_setuid")]),
    ]
    out = []
    for title, i, events in cases:
        text = render(i)
        v = verify_text(text)
        assert v.valid and not v.lint_findings, (title, v.errors, v.lint_findings)
        out.append({"source": "realism", "id": title, "text": text, "ir": i, "matches_gold": None, "events": events,
                    "hook": i["hook"], "action": i["enforce_action"] or "Post", "image": "debian"})
    return out


def summarize(policies: list[dict[str, Any]]) -> dict[str, Any]:
    """Counts over finished policies. Only rows with a kernel verdict and a simulator verdict are compared.
    Every agreement count is also given over the rows whose event can reach the policy's hook (reaches_hook). A policy
    fully agrees only if every compared row agrees and at least one compared row is an event the simulator says the
    policy matches; a policy whose matching events were never compared is listed instead."""
    table: Counter = Counter()
    reach_table: Counter = Counter()
    by: dict[str, dict[str, Counter]] = {k: defaultdict(Counter) for k in ("hook", "action", "source", "event", "loaded_with")}
    causes, not_run, fates, fully, unmatched = Counter(), Counter(), Counter(), 0, []
    effects: dict[str, Counter] = defaultdict(Counter)
    loaded = [p for p in policies if p["loaded"]]
    not_loaded = Counter(load_cause(p.get("load_error") or "") for p in policies if not p["loaded"])
    retries: Counter = Counter()
    for p in policies:
        if p.get("default_flags_load_error"):
            first = load_cause(p["default_flags_load_error"])
            if p.get("policy_option_load_error"):
                retries[f"{first}; with policy option {options_text(POLICY_OPTIONS)}: {load_cause(p['policy_option_load_error'])}"] += 1
            retries[f"{first}; with {loaded_with(p)}: " + ("loaded" if p["loaded"] else load_cause(p.get("load_error") or ""))] += 1
    for p in loaded:
        clean, matched, how = True, False, loaded_with(p)
        for e in p["events"]:
            if e["kernel"] is None or e["simulator"] == "unsupported":
                not_run[e.get("why") or "unsupported by the simulator"] += 1
                continue
            same, reach = e["kernel"] == e["simulator"], reaches_hook(p["hook"], e["event"])
            clean &= same
            matched |= e["simulator"] != "none"
            table[f"{e['simulator']}/{e['kernel']}"] += 1
            reach_table[f"{e['simulator']}/{e['kernel']}"] += reach
            for dim, key in (("hook", p["hook"]), ("action", p["action"]), ("source", p["source"]), ("event", e["event"]["t"]),
                             ("loaded_with", how)):
                c = by[dim][key]
                c["compared"] += 1
                c["agree"] += same
                c["reaching_hook_compared"] += reach
                c["reaching_hook_agree"] += reach and same
            if not same:
                causes[e["cause"]] += 1
            if e["kernel"] == "block":
                fates[f"{p['action']}: {e['measured']}"] += 1
                if e.get("effect") is not None:
                    effects[f"{p['action']} on {p['hook']}"]["happened" if e["effect"] else "did not happen"] += 1
        fully += clean and matched
        if not matched:
            unmatched.append(f"{p['source']} {p['id']}")
    broke: dict[str, list[str]] = defaultdict(list)
    for p in loaded:
        for problem in (p.get("control_plane") or {}).get("while_loaded") or []:
            broke[problem.split(":", 1)[0]].append(f"{p['source']} {p['id']}")

    def agreeing(t: Counter) -> int:
        return sum(n for k, n in t.items() if k.split("/")[0] == k.split("/")[1])

    compared, agree = sum(table.values()), agreeing(table)
    return {
        "policies": len(policies), "policies_loaded": len(loaded), "policies_fully_agreeing": fully,
        "policies_without_a_compared_match": sorted(unmatched),
        "not_loaded": dict(not_loaded.most_common()), "retries": dict(retries.most_common()),
        "events": sum(len(p["events"]) for p in loaded), "events_compared": compared, "events_agree": agree,
        "events_disagree": compared - agree,
        "events_reaching_hook_compared": sum(reach_table.values()), "events_reaching_hook_agree": agreeing(reach_table),
        "simulator/kernel": {f"{a}/{b}": table[f"{a}/{b}"] for a in VERDICTS for b in VERDICTS if table[f"{a}/{b}"]},
        "simulator/kernel_reaching_hook": {f"{a}/{b}": reach_table[f"{a}/{b}"] for a in VERDICTS for b in VERDICTS if reach_table[f"{a}/{b}"]},
        **{f"by_{d}": {k: dict(v) for k, v in sorted(g.items())} for d, g in by.items()},
        "disagreement_causes": dict(causes.most_common()), "not_compared": dict(not_run.most_common()),
        "how_blocks_ended": dict(sorted(fates.items())),
        "did_the_blocked_action_still_take_effect": {k: dict(v) for k, v in sorted(effects.items())},
        "control_plane_broken_while_loaded": {k: sorted(v) for k, v in sorted(broke.items())},
    }


# --------------------------------------------------------------------------------------------------------------------
# Cluster side
# --------------------------------------------------------------------------------------------------------------------
def sh(args: list[str], stdin: str | None = None, timeout: int = 120) -> tuple[int, str]:
    try:
        p = subprocess.run(args, input=stdin, capture_output=True, text=True, encoding="utf-8", timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, "timeout: " + " ".join(args[:6])
    return p.returncode, (p.stdout + p.stderr).strip()


def wait_for(cond, timeout: float, step: float = 0.01) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(step)
    return bool(cond())


class Agent:
    """How the loop talks to the Tetragon agent: the agent's own tetra, run in the agent's mount and network namespaces
    against its gRPC socket (unix:///var/run/tetragon/tetragon.sock in chart 1.8.0). Neither the API server nor the
    kubelet is on this path, so a policy that breaks them (run 49716191189: Override on reads under
    /etc/kubernetes/pki stopped `kubectl exec`) cannot hide its own state from the loop. `kubectl exec` is the last
    resort, and the report says which way was used."""

    KUBECTL = ["kubectl", "-n", "kube-system", "exec", "ds/tetragon", "-c", "tetragon", "--", "tetra"]

    def __init__(self) -> None:
        self.pid, self.how = "", ""

    def find(self) -> str:
        if self.pid and Path(f"/proc/{self.pid}").exists():
            return self.pid
        code, out = sh(["pgrep", "-xn", "tetragon"])
        if code or not out.split():
            raise SystemExit(f"no tetragon process on this machine: {sh(['pgrep', '-a', 'tetra'])[1][-500:]}")
        self.pid = out.split()[0]
        return self.pid

    def prefixes(self) -> dict[str, list[str]]:
        ns = ["sudo", "-n", "nsenter", "-t", self.find(), "-m", "-n", "--"]
        return {"nsenter tetra": ns + ["tetra"], "nsenter /usr/bin/tetra": ns + ["/usr/bin/tetra"],
                "nsenter /usr/bin/tetra, unix socket": ns + ["/usr/bin/tetra", "--server-address", "unix:///var/run/tetragon/tetragon.sock"],
                "kubectl exec": self.KUBECTL}

    def choose(self) -> str:
        """The first way that gets an answer from the agent. Prints every attempt, so a failure explains itself."""
        for how, prefix in self.prefixes().items():
            code, out = sh(prefix + ["status"], timeout=30)
            print(f"reach Tetragon by {how}: exit {code}: {out[-400:]}", flush=True)
            if code == 0 and "running" in out:
                self.how = how
                return how
        raise SystemExit("no way to reach the Tetragon agent")

    def cmd(self, *args: str) -> list[str]:
        return self.prefixes()[self.how or "kubectl exec"] + list(args)


AGENT: Agent | None = None


class Events(threading.Thread):
    """Tetragon's own event stream (tetra getevents), kept only for our actors."""

    def __init__(self) -> None:
        super().__init__(daemon=True)
        self.lock = threading.Lock()
        self.kprobes: dict[str, list[dict]] = defaultdict(list)
        self.exits: set[str] = set()
        self.total, self.starts, self.stopping, self.alive = 0, 0, False, threading.Event()
        self.proc: subprocess.Popen | None = None
        self.err = tempfile.TemporaryFile()

    def stderr_tail(self) -> str:
        self.err.seek(0)
        return self.err.read()[-1500:].decode("utf-8", "replace")

    def run(self) -> None:
        while not self.stopping:
            self.starts += 1
            # kubectl exec here, opened before any policy is loaded: an open exec stream kept working through a policy
            # that stopped new ones (run 49716191189), and `tetra getevents` through nsenter exited after about 4 s with
            # only warnings (run 49720335586). If the stream drops while a policy is loaded, the rule that "none" needs
            # an exit event turns that policy's rows into "not compared".
            cmd = Agent.KUBECTL + ["getevents", "-o", "json"]
            self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=self.err, text=True, encoding="utf-8", errors="replace")
            for line in self.proc.stdout:
                self.total += 1
                self.alive.set()
                if "klp" in line:
                    self.take(line)
            self.proc.wait()
            time.sleep(0.5)

    def take(self, line: str) -> None:
        try:
            d = json.loads(line)
        except ValueError:
            return
        for k in ("process_kprobe", "process_exit"):
            if k in d:
                b = d[k]
                token = next((w for w in (b.get("process") or {}).get("arguments", "").split() if w.startswith("klp")), None)
                if token is None:
                    return
                with self.lock:
                    if k == "process_exit":
                        self.exits.add(token)
                    else:
                        self.kprobes[token].append(b)

    def reconnect(self, timeout: float = 120) -> bool:
        """After Tetragon restarts: drop the current stream and wait for lines from the new agent."""
        self.alive.clear()
        if self.proc:
            self.proc.terminate()
        return self.alive.wait(timeout)

    def stop(self) -> None:
        self.stopping = True
        if self.proc:
            self.proc.terminate()


def brief_event(b: dict[str, Any]) -> dict[str, Any]:
    pod = (b.get("process") or {}).get("pod") or {}
    return {"policy": b.get("policy_name"), "function": b.get("function_name"), "action": (b.get("action") or "").replace("KPROBE_ACTION_", ""),
            "binary": (b.get("process") or {}).get("binary"), "pod": f"{pod.get('namespace')}/{pod.get('name')}" if pod else None,
            "args": b.get("args")}


def tetra(*args: str) -> tuple[int, str]:
    """tetra's stdout when it succeeds (run through nsenter it also writes warnings to stderr), else both streams."""
    try:
        p = subprocess.run(AGENT.cmd(*args), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
    except SystemExit as e:  # no agent process while Tetragon restarts
        return 1, str(e)
    except subprocess.TimeoutExpired:
        return 124, f"timeout: tetra {' '.join(args)}"
    return p.returncode, (p.stdout if p.returncode == 0 else p.stdout + p.stderr).strip()


def control_plane() -> list[str]:
    """Whether the cluster still works: the API server's own readiness, and exec into a pod (API server to kubelet)."""
    problems = []
    code, out = sh(["kubectl", "get", "--raw=/readyz"], timeout=30)
    if code:
        problems.append(f"API server not ready: {out[-300:]}")
    code, out = sh(["kubectl", "-n", "kube-system", "exec", "ds/tetragon", "-c", "tetragon", "--", "tetra", "version"], timeout=30)
    if code:
        problems.append(f"kubectl exec failed: {out[-300:]}")
    return problems


def policy_state(name: str) -> str | None:
    code, out = tetra("tracingpolicy", "list", "-o", "json")
    try:  # raw_decode: anything after the JSON document is not part of the answer
        rows = json.JSONDecoder().raw_decode(out[out.index("{"):])[0].get("policies") or []
    except ValueError:
        if code == 0 and not out.strip():
            return None  # no policies at all
        return f"unreadable: {out[-200:]}"
    for r in rows:
        if r.get("name") == name:
            return f"{r.get('state')} {r.get('error') or ''}".strip()
    return None


def settled(state: str | None) -> bool:
    """True once Tetragon has finished with a policy: enabled, or failed. LOADING is not an answer yet."""
    return bool(state) and state.split()[0] in SETTLED


def wait_settled(name: str, timeout: float = 120) -> str | None:
    end, state = time.time() + timeout, None
    while time.time() < end:
        state = policy_state(name)
        if settled(state):
            return state
        time.sleep(0.25)
    return f"{state} after {timeout:.0f} s" if state else None


def tetragon_probes() -> dict[str, str]:
    """`tetra probe`: which BPF features this kernel gives Tetragon (override_return, fmodret, kprobe_multi, ...).
    It tests the kernel from where tetra runs, so it runs inside the agent's container: through nsenter it answered
    false for every feature, override_return included, in a run that used Override 161 times (run 49725843050).
    Only called while no policy is loaded."""
    _, out = sh(Agent.KUBECTL + ["probe"], timeout=60)
    return {k.strip(): v.strip() for k, _, v in (line.partition(":") for line in out.splitlines()) if v.strip() in ("true", "false")}


def set_tetragon_flags(flags: dict[str, str]) -> None:
    """Restart Tetragon with extra agent flags, keeping every other value of the release."""
    cmd = ["helm", "upgrade", "tetragon", TETRAGON_CHART, "--version", TETRAGON_VERSION, "-n", "kube-system", "--reuse-values"]
    for k, v in flags.items():
        cmd += ["--set", f"tetragon.extraArgs.{k}={v}"]
    for c in (cmd, ["kubectl", "-n", "kube-system", "rollout", "status", "ds/tetragon", "--timeout=300s"]):
        code, out = sh(c, timeout=360)
        print(out[-1500:], flush=True)
        if code:
            raise SystemExit(f"could not restart Tetragon with {flags}")
    if not wait_for(lambda: tetra("tracingpolicy", "list", "-o", "json")[0] == 0, 120, 1):
        raise SystemExit("Tetragon did not answer after the restart")


def pod_yaml(name: str, ns: str, labels: dict[str, str], ctl: str, image: str) -> dict[str, Any]:
    return {
        "apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": ns, "labels": labels},
        "spec": {
            "restartPolicy": "Never", "terminationGracePeriodSeconds": 0, "enableServiceLinks": False,
            "automountServiceAccountToken": image == "debian",
            "containers": [{"name": "c", "image": f"tetrascribe-actor:{image}", "imagePullPolicy": "Never", "command": ["/agent", "serve"],
                            "securityContext": {"privileged": True}, "volumeMounts": [{"name": "ctl", "mountPath": "/ctl"}]}],
            "volumes": [{"name": "ctl", "hostPath": {"path": ctl, "type": "Directory"}}],
        },
    }


# A host actor is a plain process on the node, outside any container cgroup: Tetragon holds back events of a process
# that has a container ID but no pod (pkg/eventcache, Needed) for up to 15 retries 2 s apart, so actors in a Docker
# container outside Kubernetes were invisible within the loop's window (run 49716191189: no exit event for any of 144).
# Own mount and network namespaces, and pivot_root into a directory that holds only the actor, so installing binaries
# at /usr/bin/... or adding addresses never touches the runner.
HOST_SH = r"""set -e
mount --make-rprivate /
mount --bind "$1" "$1"
mkdir -p "$1/ctl" "$1/proc" "$1/oldroot"
mount --bind "$2" "$1/ctl"
mount -t proc proc "$1/proc"
ip link set lo up
cd "$1"
pivot_root . oldroot
exec /agent serve
"""


class Batch:
    """The pods and host processes for a few policies, created together because creating pods is the slow part."""

    def __init__(self, items: list[tuple[int, dict[str, Any]]], ctl: Path, agent: Path):
        self.ctl, self.agent, self.items, self.where, self.shm, self.pods, self.hosts = ctl, agent, items, {}, {}, [], []
        self.procs: list[subprocess.Popen] = []
        for idx, item in items:
            groups: dict[str, list] = defaultdict(list)
            for j, ev in enumerate(item["events"]):
                # one container per distinct workload, and per path family clash (a path that is a file here, a directory there)
                groups[json.dumps([ev["pod_labels"], ev["namespace"]], sort_keys=True)].append((j, ev))
            for g, (key, evs) in enumerate(groups.items()):
                labels, ns = json.loads(key)
                name = f"klp{idx}-{g}"
                d = ctl / name
                d.mkdir(parents=True)
                lines = []
                for j, ev in evs:
                    kind, a, b = actor_kind(ev)
                    for role in ("c", "m"):  # control, measured
                        self.where[(idx, j, role)] = (name, len(lines))
                        lines.append("\t".join([f"klp{idx}x{j}{role}", ev["process"], kind, a, b]))
                assert len(lines) <= MAX_RUNS
                (d / "spec").write_text("\n".join(lines) + "\n", encoding="utf-8")
                self.shm[name] = Shm(d / "shm")
                image = item.get("image", "scratch")
                if labels is None:
                    self.hosts.append((name, d, image))
                else:
                    self.pods.append(pod_yaml(name, ns, labels, f"/ctl/{name}", image))

    def start(self) -> list[str]:
        for name, d, image in self.hosts:
            assert image == "scratch", "host actors only get the bare actor binary"
            root = d / "root"
            root.mkdir()
            shutil.copy(self.agent, root / "agent")
            (root / "agent").chmod(0o755)
            with open(d / "host.log", "wb") as log:
                self.procs.append(subprocess.Popen(["sudo", "-n", "unshare", "--mount", "--net", "--fork", "--kill-child",
                                                    "sh", "-c", HOST_SH, "sh", str(root), str(d)], stdout=log, stderr=subprocess.STDOUT))
        if self.pods:
            code, out = sh(["kubectl", "create", "-f", "-"], stdin=yaml.safe_dump_all(self.pods), timeout=300)
            if code:
                print(f"pods: {out[-1500:]}")
        wait_for(lambda: all(s.head(H_READY) or s.head(H_FATAL) for s in self.shm.values()), 240, 0.1)
        missing = [n for n, s in self.shm.items() if not s.head(H_READY)]
        for name, d, _ in self.hosts:
            if name in missing:
                print(f"host actor {name}: {(d / 'host.log').read_text(errors='replace')[-1500:]}")
        return missing

    def go(self, idx: int, j: int, role: str) -> None:
        name, i = self.where[(idx, j, role)]
        self.shm[name].go(i)
        wait_for(lambda: self.shm[name].run(i)["reaped"], 5, 0.002)

    def result(self, idx: int, j: int, role: str) -> dict[str, Any]:
        name, i = self.where[(idx, j, role)]
        return self.shm[name].run(i)

    def collect(self, idx: int) -> None:
        mine = {n for (k, _, _), (n, _) in self.where.items() if k == idx}
        for n in mine:
            self.shm[n].set_head(H_COLLECT)
        wait_for(lambda: all(self.shm[n].head(H_COLLECTED) for n in mine), 10)

    def stop(self) -> None:
        for s in self.shm.values():
            s.set_head(H_QUIT)
        by_ns: dict[str, list[str]] = defaultdict(list)
        for p in self.pods:
            by_ns[p["metadata"]["namespace"]].append(p["metadata"]["name"])
        for ns, names in by_ns.items():
            sh(["kubectl", "-n", ns, "delete", "pod", "--grace-period=0", "--force", "--wait=false", *names])
        for p in self.procs:  # serve returns on quit; SIGTERM reaches unshare through sudo, and --kill-child ends the rest
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.terminate()
                p.wait(10)
        for s in self.shm.values():
            s.close()


def why_not(control: str, c: dict[str, Any], m: dict[str, Any], measured: str) -> str:
    if c["prep_err"] or m["prep_err"]:
        return f"cannot be set up in a container: {os.strerror(c['prep_err'] or m['prep_err'])}"
    if c["note"] or m["note"]:
        return c["note"] or m["note"]
    if control != "ok":
        return f"fails without any policy: {control}"
    return f"unexpected end: {measured}"


def run_policy(idx: int, item: dict[str, Any], batch: Batch, stream: Events) -> dict[str, Any]:
    doc = yaml.safe_load(item["text"])  # the policy as TetraScribe wrote it: what the simulator reads
    load = with_policy_options(item["text"], item["policy_options"]) if item.get("policy_options") else item["text"]
    name = doc["metadata"]["name"]
    ns = doc["metadata"].get("namespace") or "default"
    resource = ["tracingpolicynamespaced", name, "-n", ns] if doc.get("kind") == "TracingPolicyNamespaced" else ["tracingpolicy", name]
    out: dict[str, Any] = {k: item[k] for k in ("source", "id", "hook", "action", "matches_gold", "text")}
    n = len(item["events"])
    for j in range(n):
        batch.go(idx, j, "c")

    t0 = time.time()
    code, msg = sh(["kubectl", "create", "-f", "-"], stdin=load)
    if code:
        return dict(out, loaded=False, load_error=f"API server: {msg[-600:]}", events=[])
    state = wait_settled(name)
    ok = bool(state) and state.split()[0] == "TP_STATE_ENABLED"
    seen_all, broken = False, []
    try:
        if ok:
            time.sleep(0.5)
            for j in range(n):
                batch.go(idx, j, "m")
            tokens = [f"klp{idx}x{j}m" for j in range(n)]
            seen_all = wait_for(lambda: all(t in stream.exits for t in tokens), 10, 0.05)
            time.sleep(0.3)
            broken = control_plane()
    finally:
        for attempt in range(6):
            code, msg = sh(["kubectl", "delete", *resource, "--ignore-not-found", "--timeout=20s"], timeout=40)
            if code == 0 and policy_state(name) is None:
                break
            time.sleep(2)
        else:
            raise SystemExit(f"could not delete policy {name}: {msg}")
    if not ok:
        return dict(out, loaded=False, load_error=f"Tetragon: {state}", events=[])
    if broken:  # a side effect of the policy only if the cluster works again once it is gone
        t1 = time.time()
        again = wait_for(lambda: not control_plane(), 90, 2)
        out["control_plane"] = {"while_loaded": broken, "after_delete": [] if again else control_plane(),
                                "seconds_until_it_worked_again": round(time.time() - t1, 1) if again else None}
    batch.collect(idx)

    rows = []
    deny = deny_errnos(doc)
    for j, ev in enumerate(item["events"]):
        kind = actor_kind(ev)[0]
        c, m = batch.result(idx, j, "c"), batch.result(idx, j, "m")
        token = f"klp{idx}x{j}m"
        with stream.lock:
            evs = [brief_event(b) for b in stream.kprobes.get(token, []) if b.get("policy_name") == name]
        actions = sorted({e["action"] for e in evs})
        control, measured = fate(kind, c, deny), fate(kind, m, deny)
        sim, kernel = sim_verdict(doc, ev), kernel_verdict(control, measured, actions)
        unseen = kernel == "none" and token not in stream.exits
        if unseen:  # silence about a process Tetragon never reported is not evidence of "none"
            kernel = None
        row: dict[str, Any] = {"event": {k: v for k, v in ev.items() if k != "pid"}, "simulator": sim, "kernel": kernel,
                               "measured": measured, "tetragon_actions": actions, "tetragon_events": len(evs)}
        if m["effect"] is not None and measured in ("killed", "denied"):
            row["effect"] = m["effect"]
        if m["resolved"] and m["resolved"] != ev.get("path"):
            row["resolved_path"] = m["resolved"]
        if m["exe"] and m["exe"] != ev["process"]:
            row["resolved_process"] = m["exe"]
        if token not in stream.exits:
            row["no_exit_event"] = True
        if unseen:
            row["why"] = "Tetragon reported nothing about this process, not even its exit"
        elif kernel is None:
            row["why"] = why_not(control, c, m, measured)
        elif kernel != sim and sim != "unsupported":
            row["cause"] = cause_of(doc, ev, m["resolved"], sim, kernel, actions, m["exe"])
            row["tetragon_raw"] = evs[:3]
        rows.append(row)
    return dict(out, loaded=True, state=state, seconds=round(time.time() - t0, 1), all_exits_seen=seen_all, events=rows)


def environment(flags: dict[str, str] | None = None) -> dict[str, Any]:
    release = platform.release()
    cfg = {}
    for p in (Path(f"/boot/config-{release}"),):
        if p.exists():
            for line in p.read_text(errors="replace").splitlines():
                for k in ("CONFIG_BPF_KPROBE_OVERRIDE", "CONFIG_FUNCTION_ERROR_INJECTION", "CONFIG_BPF_LSM", "CONFIG_SECURITY", "CONFIG_DEBUG_INFO_BTF"):
                    if line.startswith(f"{k}=") or line == f"# {k} is not set":
                        cfg[k] = line.split("=", 1)[1] if "=" in line else "n"
    _, tv = tetra("version")
    _, kv = sh(["kubectl", "version", "-o", "json"])
    try:
        kv = json.loads(kv)["serverVersion"]["gitVersion"]
    except Exception:  # noqa: BLE001
        kv = "unknown"
    os_name = next((x.split("=", 1)[1].strip('"') for x in Path("/etc/os-release").read_text().splitlines() if x.startswith("PRETTY_NAME=")), "")
    return {"kernel": release, "os": os_name, "machine": platform.machine(), "kernel_config": cfg, "tetragon": tv.splitlines()[:2],
            "tetragon_flags": [f"--{k}={v}" for k, v in (flags or {}).items()] or "default", "tetragon_probes": tetragon_probes(),
            "loop_reaches_tetragon_by": {"requests": AGENT.how if AGENT else None, "event_stream": "kubectl exec"},
            "kubernetes": kv}


def build_images(work: Path) -> None:
    work.mkdir(parents=True, exist_ok=True)
    (work / "agent.c").write_text(AGENT_C, encoding="utf-8")
    subprocess.run(["gcc", "-static", "-O2", "-Wall", "-Wno-format-truncation", "-o", str(work / "agent"), str(work / "agent.c")], check=True)
    for tag, base in (("scratch", "scratch"), ("debian", "debian:12-slim")):
        (work / f"Dockerfile.{tag}").write_text(f'FROM {base}\nCOPY agent /agent\nENTRYPOINT ["/agent"]\n', encoding="utf-8")
        subprocess.run(["docker", "build", "-q", "-t", f"tetrascribe-actor:{tag}", "-f", str(work / f"Dockerfile.{tag}"), str(work)], check=True)
        subprocess.run(["kind", "load", "docker-image", f"tetrascribe-actor:{tag}"], check=True)


def plan(args: argparse.Namespace) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    cands, census = load_candidates()
    chosen = choose(cands, args.tuned, args.gold)
    for c in chosen:
        c["events"] = unique_events(c["events"])
    info = {"policies_per_stratum": {"tuned": args.tuned, "gold": args.gold}, "candidates": dict(Counter(c["source"] for c in cands)),
            **census, "chosen": len(chosen)}
    chosen += realism_cases()
    k, n = args.shard
    return [c for i, c in enumerate(chosen) if i % n == k], info


def cmd_plan(args: argparse.Namespace) -> None:
    items, info = plan(args)
    print(json.dumps(info, indent=2))
    for k, v in Counter((i["source"], i["hook"], i["action"]) for i in items).items():
        print(f"{v:4d}  {' '.join(k)}")
    print(f"shard {args.shard[0]}/{args.shard[1]}: {len(items)} policies, {sum(len(i['events']) for i in items)} events")


# What a retried policy's row carries: how the last attempt was loaded, and the refusals before it
RETRY_FIELDS = ("policy_options", "tetragon_flags", "default_flags_load_error", "policy_option_load_error")


def run_pass(group_items: list[tuple[int, dict[str, Any]]], work: Path, stream: Events, args: argparse.Namespace, t0: float,
             total: int, done: list[dict[str, Any]]) -> None:
    """Run policies batch by batch, appending one result per policy to done as soon as it is known."""
    for b in range(0, len(group_items), args.batch):
        group = group_items[b: b + args.batch]
        batch = Batch(group, work, work.parent / "kernel-loop-build" / "agent")
        try:
            missing = batch.start()
            if missing:
                print(f"containers that did not come up: {missing}")
                print(sh(["kubectl", "get", "pods", "-A"])[1][-3000:])
                raise SystemExit(1)
            for idx, item in group:
                r = run_policy(idx, item, batch, stream)
                r.update({k: item[k] for k in RETRY_FIELDS if item.get(k)})
                done.append(r)
                bad = [e for e in r["events"] if e["kernel"] is not None and e["kernel"] != e["simulator"]]
                print(f"[{time.time() - t0:6.0f}s] {len(done)}/{total} {r['source']} {r['id']} {r['hook']} {r['action']}: "
                      + (f"{len(r['events'])} events, {len(bad)} disagree, {sum(e['kernel'] is None for e in r['events'])} not compared"
                         if r["loaded"] else f"NOT LOADED {r['load_error']}"), flush=True)
                for e in bad:
                    print(f"      sim {e['simulator']} kernel {e['kernel']} ({e['measured']}): {json.dumps(e['event'])} :: {e['cause']}", flush=True)
        finally:
            batch.stop()


def cmd_run(args: argparse.Namespace) -> None:
    items, info = plan(args)
    if not items:  # an empty report from an empty shard would look like a finished run
        raise SystemExit(f"shard {args.shard[0]}/{args.shard[1]} has no policies to run")
    work = Path(args.ctl)
    done: list[dict[str, Any]] = []
    envs: list[dict[str, Any]] = []
    t0, aborted = time.time(), None
    global AGENT
    AGENT = Agent()
    stream = Events()
    try:
        build_images(work.parent / "kernel-loop-build")
        for ns in sorted({e["namespace"] for i in items for e in i["events"] if e["namespace"]} | {i["ir"]["namespace"] for i in items if i["ir"]["namespace"]}):
            if ns != "default":
                sh(["kubectl", "create", "namespace", ns])
            if not wait_for(lambda: sh(["kubectl", "-n", ns, "get", "serviceaccount", "default"])[0] == 0, 60, 0.5):
                raise SystemExit(f"namespace {ns} has no default service account")
        AGENT.choose()
        stream.start()
        if not stream.alive.wait(60):
            raise SystemExit(f"no event from Tetragon within 60 seconds: {stream.stderr_tail()}")
        envs.append(environment())
        print(json.dumps(envs[-1], indent=2), flush=True)
        run_pass(list(enumerate(items)), work, stream, args, t0, len(items), done)

        def rerun(keys: list[int], first_idx: int, fields: Any) -> None:
            """Measure items[k] again with fields(done[k]) added; the result replaces done[k] (the first pass keeps item
            order). Indices start at first_idx so pod names and event tokens never repeat an earlier pass's."""
            retry = [(first_idx + n, dict(items[k], **fields(done[k]))) for n, k in enumerate(keys)]
            redo: list[dict[str, Any]] = []
            try:
                run_pass(retry, work, stream, args, t0, len(retry), redo)
            finally:
                for k, r in zip(keys, redo):
                    done[k] = r

        # second pass: what Tetragon refused under its default flags only because of kprobe_multi, now with the
        # policy's own switch for it; Tetragon is not restarted
        again = [k for k, r in enumerate(done) if not r["loaded"] and NEEDS_NO_KPROBE_MULTI in (r.get("load_error") or "")]
        if again:
            print(f"\n{len(again)} policies need kprobe_multi off; loading them with spec.options {options_text(POLICY_OPTIONS)}", flush=True)
            rerun(again, len(items), lambda r: {"policy_options": POLICY_OPTIONS, "default_flags_load_error": r["load_error"]})

        # third pass, only for what the policy option did not get loaded: the agent-wide flag
        still = [k for k in again if not done[k]["loaded"]]
        if still:
            print(f"\n{len(still)} policies did not load with the policy option; restarting Tetragon with --disable-kprobe-multi", flush=True)
            set_tetragon_flags(AGENT_FLAGS)
            AGENT.choose()
            if not stream.reconnect(120):
                raise SystemExit(f"no event from Tetragon within 120 seconds of the restart: {stream.stderr_tail()}")
            envs.append(environment(AGENT_FLAGS))
            print(json.dumps(envs[-1], indent=2), flush=True)
            rerun(still, 2 * len(items), lambda r: {"tetragon_flags": list(AGENT_FLAGS), "default_flags_load_error": r["default_flags_load_error"],
                                                    "policy_option_load_error": r["load_error"]})
    except BaseException as e:  # noqa: BLE001 - the partial report is written, then the error goes on
        aborted = f"{type(e).__name__}: {e}"
        raise
    finally:
        stream.stop()
        if envs:
            envs[0]["event_stream"] = {"lines_read": stream.total, "connections": stream.starts}
        write_report(args.out, done, info, envs, round(time.time() - t0), aborted=aborted, planned=len(items))


def write_report(out: str, policies: list[dict[str, Any]], info: dict[str, Any], envs: list[dict[str, Any]], seconds: int,
                 aborted: str | list[str] | None = None, planned: int | None = None) -> None:
    sampled = [p for p in policies if p["source"] != "realism"]
    real = [p for p in policies if p["source"] == "realism"]
    report = {
        "what": "simulator verdicts (none, alert, block) vs Tetragon v1.8.0 enforcing the same policies on a real kernel",
        "run": {"url": f"{os.environ['GITHUB_SERVER_URL']}/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{os.environ['GITHUB_RUN_ID']}"
                if os.environ.get("GITHUB_RUN_ID") else None, "commit": os.environ.get("GITHUB_SHA"), "seconds": seconds,
                "planned_policies": planned if planned is not None else len(policies), "aborted": aborted or None},
        "environments": envs, "sample": info,
        "summary": summarize(sampled), "realism_summary": summarize(real),
        "policies": sampled, "realism": real,
    }
    Path(out).write_text(dump(report), encoding="utf-8")
    print_report(report)


def dump(report: dict[str, Any]) -> str:
    """Readable JSON with one line per tested event."""
    marks: dict[str, str] = {}

    def mark(p: dict[str, Any]) -> dict[str, Any]:
        rows = []
        for e in p["events"]:
            key = f"@row{len(marks)}@"
            marks[key] = json.dumps(e, ensure_ascii=False)
            rows.append(key)
        return dict(p, events=rows)

    text = json.dumps({k: [mark(p) for p in v] if k in ("policies", "realism") else v for k, v in report.items()}, indent=1, ensure_ascii=False)
    return "\n".join(line.replace(f'"{k}"', marks[k]) if (k := line.strip().strip(",").strip('"')) in marks else line for line in text.split("\n")) + "\n"


def cmd_merge(args: argparse.Namespace) -> None:
    parts = [json.loads(Path(p).read_text(encoding="utf-8")) for p in sorted(args.parts)]
    policies = [p for r in parts for p in r["policies"] + r["realism"]]
    order = {(h, a): i for i, (h, a) in enumerate((h, a) for h in HOOKS for a in ("Post", "Sigkill", "Override"))}
    policies.sort(key=lambda p: (order[(p["hook"], p["action"])], p["source"], p["id"]))
    aborted = [f"{p}: {r['run']['aborted']}" for p, r in zip(sorted(args.parts), parts) if r["run"].get("aborted")]
    write_report(args.out, policies, parts[0]["sample"], [e for r in parts for e in r["environments"]], sum(r["run"]["seconds"] for r in parts),
                 aborted=aborted, planned=sum(r["run"].get("planned_policies", 0) for r in parts))


def print_report(report: dict[str, Any]) -> None:
    s = report["summary"]
    if report["run"].get("aborted"):
        print(f"\nABORTED: {report['run']['aborted']}")
    print(f"\n{s['policies_loaded']}/{s['policies']} policies loaded; {s['policies_fully_agreeing']} agree with the kernel on every "
          "compared event, at least one of which the simulator says the policy matches")
    by_id = {f"{p['source']} {p['id']}": p for p in report["policies"]}
    for key in s["policies_without_a_compared_match"]:
        whys = sorted({e.get("why") or "" for e in by_id[key]["events"] if e["simulator"] != "none" and e["kernel"] is None})
        print(f"  no matching event of {key} was compared: {'; '.join(whys) or 'the simulator predicts no match for any of its events'}")
    print(f"{s['events_agree']}/{s['events_compared']} compared events agree; {s['events_disagree']} disagree; "
          f"{s['events'] - s['events_compared']} not compared")
    print(f"{s['events_reaching_hook_agree']}/{s['events_reaching_hook_compared']} agree among the events that can reach the policy's hook; "
          f"the other {s['events_compared'] - s['events_reaching_hook_compared']} compared events cannot reach it")
    for source, c in (report["sample"].get("tcp_connect_addresses") or {}).items():
        bad = c["with_address_tetragon_cannot_load"]
        line = (f"{source}: {len(bad)} of {c['verifier_valid_tcp_connect']} verifier-valid tcp_connect policies have an address value "
                "Tetragon cannot load")
        if bad:
            line += ": " + ", ".join(b["id"] for b in bad)
        lint = [b["id"] for b in bad if b["refused_by_the_safety_lint"]]
        if lint:
            line += f" ({', '.join(lint)} never sent to Tetragon: the safety lint refuses it)"
        print(line)
    print(json.dumps({k: v for k, v in s.items() if k.startswith(("sim", "by_", "dis", "not_", "ret", "how", "did", "con"))}, indent=1))
    for part in ("policies", "realism"):
        print(f"\n{part}")
        for p in report[part]:
            if not p["loaded"]:
                print(f"  not loaded: {p['source']} {p['id']}: {p['load_error']}")
            for e in p["events"]:
                if part == "realism" or (e["kernel"] is not None and e["kernel"] != e["simulator"]):
                    print(f"  {p['source']} {p['id']} [{p['hook']} {p['action']}] {json.dumps(e['event'])}: simulator {e['simulator']}, "
                          f"kernel {e['kernel']} {e['measured']}. {e.get('cause') or e.get('why') or ''}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("plan", "run"):
        p = sub.add_parser(name)
        p.add_argument("--tuned", type=int, default=8, help="model outputs per (hook, action) stratum")
        p.add_argument("--gold", type=int, default=4, help="gold policies per (hook, action) stratum")
        p.add_argument("--shard", type=shard_arg, default=(0, 1), metavar="K/N", help="run the K-th of N shards, from 0")
        if name == "run":
            p.add_argument("--out", default=str(ROOT / "release" / "kernel_loop.json"))
            p.add_argument("--ctl", default="/tmp/kernel-loop-ctl", help="directory mounted at /ctl in the kind node")
            p.add_argument("--batch", type=int, default=6, help="policies whose pods are created together")
    p = sub.add_parser("merge")
    p.add_argument("--out", required=True)
    p.add_argument("parts", nargs="+")
    sub.add_parser("report").add_argument("file")
    args = ap.parse_args()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    if args.cmd == "plan":
        cmd_plan(args)
    elif args.cmd == "run":
        cmd_run(args)
    elif args.cmd == "merge":
        cmd_merge(args)
    else:
        print_report(json.loads(Path(args.file).read_text(encoding="utf-8")))


if __name__ == "__main__":
    main()
