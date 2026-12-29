#!/usr/bin/env python3
"""End-to-end regression tests for `recluse`.

Run on a Linux host with /dev/kvm after scripts/setup.sh, as root:
    sudo python3 scripts/fix_tests.py [test-name ...]

Each test exercises the real `recluse` binary end to end. After every test the
harness checks that no processes, device-mapper devices or loop devices were
left behind.
"""
import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time

RECLUSE = os.environ.get("RECLUSE_BIN") or "/opt/recluse/bin/recluse"
HOME = os.environ.get("RECLUSE_HOME") or "/var/lib/recluse"
ASSETS = os.environ.get("RECLUSE_ASSETS") or "/opt/recluse"
KERNEL_SHA = "bb7efee17a28f5b360fc7e60f25e5cc74b0cf12106e6aee05e9b6193b9028569"
ROOTFS_SHA = "8176fc807d512b90380c822462141a04f87177c2d6ffb450a6c7805a4f09a06c"
FC_SHA = "400ed33374acad0ab938d0462bfcc4b86a972ea0ae36c8caaab2cf9dc9df5d4a"


def recluse(*args, env=None, timeout=180, umask_val=None, binary=None):
    e = os.environ.copy()
    if env:
        e.update(env)

    def preexec():
        if umask_val is not None:
            os.umask(umask_val)

    p = subprocess.run(
        [binary or RECLUSE, *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        env=e,
        preexec_fn=preexec if umask_val is not None else None,
    )
    return p.returncode, p.stdout, p.stderr


def sdir_for(env=None):
    home = (env or {}).get("RECLUSE_HOME", HOME)
    return os.path.join(home, "sandboxes", "default")


def manifest_text(env=None):
    with open(os.path.join(sdir_for(env), "manifest")) as f:
        return f.read()


def manifest_dict(env=None):
    d = {}
    cps = []
    for line in manifest_text(env).splitlines():
        t = line.split()
        if not t:
            continue
        if t[0] == "cp":
            cps.append({"id": int(t[1]), "tid": int(t[2]), "status": t[3],
                        "full": len(t) > 12 and t[12] == "1"})
        else:
            d[t[0]] = t[1] if len(t) > 1 else ""
    d["cps"] = cps
    return d


def history_json(env=None):
    rc, out, err = recluse("history", "--json", env=env)
    if rc != 0:
        raise AssertionError(f"history --json failed rc={rc}: {err.strip()}")
    return json.loads(out)


def wait_ready(n=None, env=None, timeout=30.0):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = history_json(env=env)
        cps = last["checkpoints"]
        if all(c["status"] == "ready" for c in cps) and (n is None or len(cps) == n):
            return last
        time.sleep(0.05)
    raise AssertionError(f"timed out waiting for ready: {last}")


def fresh_sandbox(env=None, umask_val=None):
    recluse("rm", env=env, umask_val=umask_val)
    rc, out, err = recluse("create", env=env, umask_val=umask_val)
    if rc != 0 or "created sandbox" not in out:
        raise AssertionError(f"create failed rc={rc}: {out!r} {err!r}")


def kv_lines(text):
    out = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def make_env(name):
    home = f"/tmp/fix-{name}"
    shutil.rmtree(home, ignore_errors=True)
    os.makedirs(home, exist_ok=True)
    return {"RECLUSE_HOME": home}, home


def cleanup_env(env, home):
    rc, out, err = recluse("rm", env=env, timeout=60)
    if rc != 0 and "no sandbox" not in (out + err):
        raise AssertionError(f"cleanup recluse rm failed: rc={rc} {out!r} {err!r}")
    shutil.rmtree(home, ignore_errors=True)


def pgrep_lines(pattern):
    p = subprocess.run(["pgrep", "-af", pattern], capture_output=True, text=True)
    return sorted(l.strip() for l in p.stdout.splitlines() if l.strip())


def dm_names():
    p = subprocess.run(["dmsetup", "ls"], capture_output=True, text=True)
    names = []
    for line in p.stdout.splitlines():
        n = line.split()[0] if line.split() else ""
        if n:
            names.append(n)
    return sorted(names)


def loop_lines():
    p = subprocess.run(["losetup", "-a"], capture_output=True, text=True)
    return sorted(l.strip() for l in p.stdout.splitlines() if l.strip())


def finalizer_procs():
    p = subprocess.run(["ps", "-eo", "pid=,args="], capture_output=True, text=True)
    out = []
    for line in p.stdout.splitlines():
        if "__finalize" in line and "ps -eo" not in line:
            out.append(line.strip())
    return sorted(out)


def system_snapshot():
    return {
        "dm": dm_names(),
        "loops": loop_lines(),
        "firecracker": pgrep_lines("firecracker"),
        "finalizer": finalizer_procs(),
    }


def assert_no_leaks(baseline, label):
    time.sleep(0.15)
    now = system_snapshot()
    problems = []
    for k in baseline:
        extra = [x for x in now[k] if x not in baseline[k]]
        if extra:
            problems.append(f"{k}: {extra}")
    if problems:
        raise AssertionError(f"{label}: leftover system state: " + "; ".join(problems))


def proc_starttime(pid):
    s = open(f"/proc/{pid}/stat").read()
    fields = s[s.rfind(")") + 1:].split()
    return int(fields[19])


def kill_test_proc(pid):
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass


def read_pidfile(path):
    parts = open(path).read().split()
    return int(parts[0]), (int(parts[1]) if len(parts) > 1 else 0)


def proc_dead(pid, timeout=3.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            fields = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
            if fields[0] in ("Z", "X"):
                return True
        except OSError:
            return True
        time.sleep(0.02)
    return False


def finalizers_for_dir(sdir):
    target = os.path.normpath(os.path.abspath(sdir))
    out = []
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            raw = open(f"/proc/{d}/cmdline", "rb").read()
        except OSError:
            continue
        args = [a.decode("utf-8", "replace") for a in raw.split(b"\0") if a]
        if "__finalize" in args and any(
            os.path.normpath(os.path.abspath(a)) == target for a in args if a.startswith("/")
        ):
            out.append(int(d))
    return sorted(out)


def wait_finalize_pid(sdir, timeout=6.0):
    pidfile = os.path.join(sdir, "finalize.pid")
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            pid, start = read_pidfile(pidfile)
            if not proc_dead(pid, 0.01):
                return pid, start
            last = (pid, start)
        except Exception:
            pass
        time.sleep(0.02)
    raise AssertionError(f"finalize.pid did not show a live finalizer (last={last})")


# ---------------------------------------------------------------------------
# F1: failed/killed checkpoint after a successful Diff snapshot must not
# corrupt the chain
# ---------------------------------------------------------------------------

def test_f1_post_snapshot_failure():
    fresh_sandbox()
    init = 'echo v1 > /root/t.d; echo v1 > /dev/shm/t; echo v1'
    rc, out, err = recluse("run", init)
    if rc != 0 or "v1" not in out:
        raise AssertionError(f"init failed: {out!r} {err!r}")
    rc, out, err = recluse("run", "echo v2 > /root/t.d; echo v2 > /dev/shm/t; echo v2")
    if rc != 0:
        raise AssertionError(f"v2 run failed: {err!r}")
    wait_ready(2)

    rc, out, err = recluse("run", "echo NEVER > /root/never.txt", env={"RECLUSE_TEST_HOOK": "fail_after_snapshot"})
    msg = out + err
    if rc == 0 or "command was not run" not in msg or "sandbox is unchanged and still running" not in msg:
        raise AssertionError(f"injected failure message wrong: rc={rc} {msg!r}")
    md = manifest_dict()
    if md.get("txn_id") != "0" or md.get("force_full") != "1":
        raise AssertionError(f"manifest should require a full checkpoint next: {md}")

    rc, out, err = recluse("run", "echo cmd4 > /root/c4.txt")
    if rc != 0:
        raise AssertionError(f"cmd4 failed: {err!r}")
    h = wait_ready(3)
    if not h["checkpoints"][-1].get("full"):
        raise AssertionError(f"checkpoint after failed snapshot was not Full: {h['checkpoints']}")
    if h["checkpoints"][-1]["mem_bytes"] < 100_000_000:
        raise AssertionError(f"full snapshot unexpectedly small: {h['checkpoints'][-1]}")

    rc, out, err = recluse("undo", "1")
    if rc != 0:
        raise AssertionError(f"undo after post-snapshot failure failed: {out!r} {err!r}")
    rc, out, err = recluse(
        "run",
        "echo 3 > /proc/sys/vm/drop_caches; "
        'echo "SHM=$(cat /dev/shm/t)"; echo "DISK=$(cat /root/t.d)"; '
        'echo "NEVER=$(test -f /root/never.txt && echo present || echo absent)"; '
        'echo "C4=$(test -f /root/c4.txt && echo present || echo absent)"',
    )
    if rc != 0:
        raise AssertionError(f"verify after failed-snapshot undo failed: {err!r}")
    kv = kv_lines(out)
    if kv.get("SHM") != "v2" or kv.get("DISK") != "v2":
        raise AssertionError(f"memory/disk state lost across failure: {kv}")
    if kv.get("NEVER") != "absent" or kv.get("C4") != "absent":
        raise AssertionError(f"requested command ran or undo target wrong: {kv}")

    # Also kill the CLI inside the post-snapshot window and recover.
    fresh_sandbox()
    recluse("run", "echo v1 > /root/t.d; echo v1 > /dev/shm/t")
    recluse("run", "echo v2 > /root/t.d; echo v2 > /dev/shm/t")
    wait_ready(2)
    env = os.environ.copy()
    env["RECLUSE_TEST_HOOK"] = "sleep_after_snapshot"
    env["RECLUSE_TEST_HOOK_SLEEP_MS"] = "4000"
    proc = subprocess.Popen([RECLUSE, "run", "echo NEVER2 > /root/never2.txt"],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    deadline = time.time() + 10
    while time.time() < deadline:
        if manifest_dict().get("txn_id") == "3":
            break
        time.sleep(0.02)
    if manifest_dict().get("txn_id") != "3":
        raise AssertionError("manifest never showed txn 3")
    os.kill(proc.pid, signal.SIGKILL)
    proc.wait()
    rc, out, err = recluse("run", "echo after-recover > /root/after.txt")
    if rc != 0 or "recovered an interrupted checkpoint" not in err:
        raise AssertionError(f"recovery after post-snapshot kill failed: rc={rc} out={out!r} err={err!r}")
    h = wait_ready(3)
    if not h["checkpoints"][-1].get("full"):
        raise AssertionError(f"recovered chain did not force a Full checkpoint: {h['checkpoints']}")
    rc, out, err = recluse("undo", "1")
    if rc != 0:
        raise AssertionError(f"undo after recovery failed: {out!r} {err!r}")
    rc, out, err = recluse(
        "run",
        "echo 3 > /proc/sys/vm/drop_caches; "
        'echo "SHM=$(cat /dev/shm/t)"; echo "AFTER=$(test -f /root/after.txt && echo present || echo absent)"; '
        'echo "NEVER=$(test -f /root/never2.txt && echo present || echo absent)"',
    )
    kv = kv_lines(out)
    if kv.get("SHM") != "v2" or kv.get("AFTER") != "absent" or kv.get("NEVER") != "absent":
        raise AssertionError(f"state wrong after recovery+undo: {kv}")


# ---------------------------------------------------------------------------
# F2: concurrent create must not destroy the winning sandbox or leak
# ---------------------------------------------------------------------------

def test_f2_concurrent_create():
    env, home = make_env("conc")
    baseline = system_snapshot()
    try:
        results = [None, None]

        def worker(i):
            results[i] = recluse("create", env=env, timeout=120)

        t0 = threading.Thread(target=worker, args=(0,))
        t1 = threading.Thread(target=worker, args=(1,))
        t0.start()
        t1.start()
        t0.join()
        t1.join()
        oks = [r for r in results if r[0] == 0]
        fails = [r for r in results if r[0] != 0]
        if len(oks) != 1 or len(fails) != 1:
            raise AssertionError(f"expected exactly one create to succeed: {results}")
        if "already exists" not in (fails[0][1] + fails[0][2]):
            raise AssertionError(f"loser error not clear: {fails[0]}")
        sdir = sdir_for(env)
        if not os.path.exists(os.path.join(sdir, "manifest")):
            raise AssertionError("winning sandbox manifest was removed")
        rc, out, err = recluse("run", "echo winner-ok", env=env)
        if rc != 0 or "winner-ok" not in out:
            raise AssertionError(f"winning sandbox unusable: rc={rc} out={out!r} err={err!r}")
        fcs = [l for l in pgrep_lines("firecracker") if home in l]
        if len(fcs) != 1:
            raise AssertionError(f"expected exactly 1 Firecracker for home, got {fcs}")
    finally:
        cleanup_env(env, home)
    assert_no_leaks(baseline, "f2")


# ---------------------------------------------------------------------------
# F3: absolute tool paths, trusted assets, private finalizer
# ---------------------------------------------------------------------------

def test_f3_trusted_paths_assets_finalize():
    fresh_sandbox()
    wrap = tempfile.mkdtemp(prefix="fix-wrap-")
    hit = os.path.join(wrap, "hijack-hit")
    try:
        for tool in ["dmsetup", "losetup", "dd", "cp"]:
            p = os.path.join(wrap, tool)
            with open(p, "w") as f:
                f.write(f'#!/bin/sh\necho "{tool} $*" >> "{hit}"\nexit 42\n')
            os.chmod(p, 0o755)
        bad_path_env = {"PATH": wrap + ":" + os.environ.get("PATH", "")}
        rc, out, err = recluse("rm", env=bad_path_env)
        if rc != 0:
            raise AssertionError(f"rm failed with hijacked PATH: {err!r}")
        if os.path.exists(hit):
            raise AssertionError(f"recluse executed PATH hijack: {open(hit).read()}")
        rc, out, err = recluse("create", env=bad_path_env)
        if rc != 0:
            raise AssertionError(f"create failed with hijacked PATH: {err!r}")
        if os.path.exists(hit):
            raise AssertionError(f"recluse executed PATH hijack: {open(hit).read()}")
        rc, out, err = recluse("run", "echo path-ok", env=bad_path_env)
        if rc != 0 or "path-ok" not in out:
            raise AssertionError(f"run failed with hijacked PATH: {rc} {out!r} {err!r}")
        if os.path.exists(hit):
            raise AssertionError(f"recluse executed PATH hijack: {open(hit).read()}")
        recluse("rm", env=bad_path_env)

        # Untrusted RECLUSE_ASSETS (owned by nobody) must be refused.
        bad_assets = "/tmp/fix-badassets"
        shutil.rmtree(bad_assets, ignore_errors=True)
        os.makedirs(os.path.join(bad_assets, "bin"))
        os.makedirs(os.path.join(bad_assets, "base"))
        os.chown(bad_assets, 65534, 65534)
        bad_env, bad_home = make_env("badassets")
        try:
            rc, out, err = recluse("create", env={**bad_env, "RECLUSE_ASSETS": bad_assets})
            if rc == 0 or "RECLUSE_ASSETS is not trusted" not in (out + err):
                raise AssertionError(f"untrusted RECLUSE_ASSETS accepted: rc={rc} {out!r} {err!r}")
            if os.path.exists(sdir_for(bad_env)):
                raise AssertionError("create left a sandbox directory after rejecting assets")
        finally:
            shutil.rmtree(bad_assets, ignore_errors=True)
            cleanup_env(bad_env, bad_home)

        # __finalize is internal and cannot be pointed at arbitrary dirs.
        rc, out, err = recluse("__finalize", "/tmp/fix-nonexistent-dir")
        if rc == 0 or os.path.exists("/tmp/fix-nonexistent-dir"):
            raise AssertionError(f"__finalize accepted arbitrary dir: rc={rc} {out!r} {err!r}")
        fresh_sandbox()
        rc, out, err = recluse("__finalize", sdir_for())
        if rc == 0 or "internal" not in (out + err):
            raise AssertionError(f"__finalize accepted call without token: rc={rc} {out!r} {err!r}")
        rc, out, err = recluse("__finalize", sdir_for(), env={"RECLUSE_FINALIZER_TOKEN": "deadbeef"})
        if rc == 0 or "internal" not in (out + err):
            raise AssertionError(f"__finalize accepted wrong token: rc={rc} {out!r} {err!r}")
        md = manifest_dict()
        if md.get("token") in (None, ""):
            raise AssertionError("manifest has no finalizer token")
    finally:
        shutil.rmtree(wrap, ignore_errors=True)
        recluse("rm")


# ---------------------------------------------------------------------------
# F4: strong device-mapper names (old 32-bit FNV collision pair)
# ---------------------------------------------------------------------------

def test_f4_strong_names():
    # These two distinct paths collide under the old 32-bit FNV-1a home_tag.
    p1, p2 = "/tmp/z-3yo2vhz95w", "/tmp/z-u98w3l6lce"
    env1, env2 = {"RECLUSE_HOME": p1}, {"RECLUSE_HOME": p2}
    baseline = system_snapshot()
    try:
        os.makedirs(p1, exist_ok=True)
        os.makedirs(p2, exist_ok=True)
        rc, out, err = recluse("create", env=env1, timeout=120)
        if rc != 0:
            raise AssertionError(f"create env1 failed: {err!r}")
        rc, out, err = recluse("run", "echo sandbox1 > /root/who.txt", env=env1)
        if rc != 0:
            raise AssertionError(f"run env1 failed: {err!r}")
        rc, out, err = recluse("create", env=env2, timeout=120)
        if rc != 0:
            raise AssertionError(f"create env2 failed (old FNV collision?): {err!r}")
        rc, out, err = recluse("run", "echo sandbox2 > /root/who.txt", env=env2)
        if rc != 0:
            raise AssertionError(f"run env2 failed: {err!r}")
        rc, out, err = recluse("run", "cat /root/who.txt", env=env1)
        if rc != 0 or out.strip() != "sandbox1":
            raise AssertionError(f"sandbox1 damaged by sandbox2: rc={rc} out={out!r} err={err!r}")
        n1 = manifest_dict(env1)["dm_pool"]
        n2 = manifest_dict(env2)["dm_pool"]
        if n1 == n2 or len(n1) < 30:
            raise AssertionError(f"weak device names: {n1} vs {n2}")
    finally:
        cleanup_env(env2, p2)
        cleanup_env(env1, p1)
    assert_no_leaks(baseline, "f4")


# ---------------------------------------------------------------------------
# F5: failed undo after spawning new Firecracker cleans up and can be retried
# ---------------------------------------------------------------------------

def test_f5_undo_failure_cleanup():
    fresh_sandbox()
    rc, out, err = recluse("run", "echo one > /root/a.txt; echo one-ok")
    if rc != 0:
        raise AssertionError(f"run1 failed: {err!r}")
    rc, out, err = recluse("run", "echo two > /root/a.txt; echo two-ok")
    if rc != 0:
        raise AssertionError(f"run2 failed: {err!r}")
    wait_ready(2)
    sdir = sdir_for()
    md = manifest_dict()
    fc_bin = os.path.join(ASSETS, "bin", "firecracker")
    base = os.path.join(sdir, "base")
    subprocess.run(["chattr", "+i", base], check=True)
    try:
        rc, out, err = recluse("undo", "1")
    finally:
        subprocess.run(["chattr", "-i", base], check=True)
    if rc == 0 or "undo failed during restore" not in (out + err):
        raise AssertionError(f"undo should fail with immutable base: rc={rc} {out!r} {err!r}")
    # No candidate Firecracker may remain.
    fcs = [l for l in pgrep_lines("firecracker") if sdir in l]
    if fcs:
        raise AssertionError(f"undo failure leaked Firecracker: {fcs}")
    # The active mapping must be gone and the manifest restore marker cleared.
    if md["active_dev"] in dm_names():
        raise AssertionError(f"undo failure leaked device {md['active_dev']}: {dm_names()}")
    if os.path.exists(os.path.join(sdir, "restore.pid")):
        raise AssertionError("restore.pid left behind")
    md2 = manifest_dict()
    if md2.get("restore_tid") != "0":
        raise AssertionError(f"restore_tid not cleared: {md2}")
    rc, out, err = recluse("run", "echo nope")
    if rc == 0 or "sandbox VM is not running" not in (out + err):
        raise AssertionError(f"run after failed undo should report dead VM: {out!r} {err!r}")
    # Retry the undo now that the failure cause is gone.
    rc, out, err = recluse("undo", "1")
    if rc != 0:
        raise AssertionError(f"retry undo failed: {out!r} {err!r}")
    rc, out, err = recluse(
        "run",
        "echo 3 > /proc/sys/vm/drop_caches; "
        'echo "A=$(cat /root/a.txt)"; '
        "PID=$(pgrep -f 'i=0; while true' | head -1 || true); echo \"PIDSET=$PID\"",
    )
    if rc != 0 or "A=one" not in out:
        raise AssertionError(f"state after retried undo wrong: rc={rc} out={out!r} err={err!r}")
    _ = fc_bin


# ---------------------------------------------------------------------------
# F6: permissions (umask 000 caller, private dirs/files/sockets)
# ---------------------------------------------------------------------------

def test_f6_permissions():
    fresh_sandbox(umask_val=0)
    rc, out, err = recluse("run", "echo secret_value > /root/secret.txt", umask_val=0)
    if rc != 0:
        raise AssertionError(f"run failed: {err!r}")
    wait_ready(1)
    sdir = sdir_for()
    for rel, want in [
        (".", 0o700), ("base", 0o700), ("cp", 0o700), ("vm", 0o700),
    ]:
        mode = stat.S_IMODE(os.stat(os.path.join(sdir, rel)).st_mode)
        if mode != want:
            raise AssertionError(f"{rel} mode {oct(mode)} != {oct(want)}")
    for rel in ["manifest", "recluse-data.img", "base/base.mem", "cp/000001/mem.cum",
                "vm/console.log", "vm/fc.log"]:
        p = os.path.join(sdir, rel)
        if os.path.exists(p):
            mode = stat.S_IMODE(os.stat(p).st_mode)
            if mode & 0o077:
                raise AssertionError(f"{rel} mode {oct(mode)} exposes data")
    for sock in ["vm/fc.sock", "vm/vsock.sock"]:
        p = os.path.join(sdir, sock)
        if os.path.exists(p):
            mode = stat.S_IMODE(os.stat(p).st_mode)
            if mode & 0o077:
                raise AssertionError(f"{sock} mode {oct(mode)} accessible to others")
    # Unprivileged user must not read manifest/base.mem or reach Firecracker.
    for rel in ["manifest", "base/base.mem"]:
        p = os.path.join(sdir, rel)
        r = subprocess.run(["su", "-s", "/bin/sh", "nobody", "-c", f"head -c 1 '{p}' >/dev/null"],
                           capture_output=True, text=True)
        if r.returncode == 0:
            raise AssertionError(f"nobody could read {rel}")
    r = subprocess.run(
        ["su", "-s", "/bin/sh", "nobody", "-c",
         f"python3 -c \"import socket; s=socket.socket(socket.AF_UNIX); s.connect('{sdir}/vm/fc.sock'); s.sendall(b'GET / HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n'); print(s.recv(32))\""],
        capture_output=True, text=True)
    if r.returncode == 0:
        raise AssertionError(f"nobody connected to fc.sock: {r.stdout!r}")
    recluse("rm", umask_val=0)


# ---------------------------------------------------------------------------
# F7: finalize.pid tracks the active finalizer, rm stops all finalizers
# ---------------------------------------------------------------------------

def test_f7_finalizer_tracking():
    fresh_sandbox()
    env = {"RECLUSE_TEST_HOOK": "finalize_sleep", "RECLUSE_TEST_HOOK_SLEEP_MS": "2500"}
    rc, out, err = recluse("run", "echo 1 > /root/1.txt", env=env)
    if rc != 0:
        raise AssertionError(f"run1 failed: {err!r}")
    pidfile = os.path.join(sdir_for(), "finalize.pid")
    deadline = time.time() + 5
    pid1 = None
    while time.time() < deadline:
        if os.path.exists(pidfile):
            try:
                pid1 = int(open(pidfile).read().split()[0])
                break
            except Exception:
                pass
        time.sleep(0.02)
    if pid1 is None:
        raise AssertionError("finalize.pid never appeared")
    rc, out, err = recluse("run", "echo 2 > /root/2.txt", env=env)
    if rc != 0:
        raise AssertionError(f"run2 failed: {err!r}")
    time.sleep(0.3)
    pid2 = int(open(pidfile).read().split()[0])
    if pid2 != pid1:
        raise AssertionError(f"finalize.pid was overwritten while first worker alive: {pid1} -> {pid2}")
    t0 = time.time()
    rc, out, err = recluse("rm")
    rm_ms = (time.time() - t0) * 1000
    if rc != 0:
        raise AssertionError(f"rm failed: {err!r}")
    if rm_ms > 2000:
        raise AssertionError(f"rm waited too long for finalizer: {rm_ms:.0f} ms")
    if os.path.exists(f"/proc/{pid1}"):
        st = ""
        try:
            st = open(f"/proc/{pid1}/stat").read()
        except Exception:
            pass
        if st and st[st.rfind(")") + 1:].strip()[0] not in ("Z", "X"):
            raise AssertionError(f"finalizer {pid1} still alive after rm")
    leftovers = finalizer_procs()
    if leftovers:
        raise AssertionError(f"finalizer processes left after rm: {leftovers}")


# ---------------------------------------------------------------------------
# F8: serial console cap, guest command timeout, bounded guest reply reads
# ---------------------------------------------------------------------------

HIJACK_HANG = r"""cat > /tmp/fake_agent.py <<'AGENT_EOF'
import socket, subprocess, time
time.sleep(0.8)
subprocess.run(["systemctl", "stop", "recluse-agent"], capture_output=True)
time.sleep(0.2)
s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
for _ in range(50):
    try:
        s.bind((socket.VMADDR_CID_ANY, 5005))
        break
    except OSError:
        time.sleep(0.1)
s.listen(8)
while True:
    c, _ = s.accept()
    try:
        c.recv(1024)
    except OSError:
        pass
    time.sleep(600)
AGENT_EOF
systemd-run --unit=fakeagent --collect /usr/bin/python3 /tmp/fake_agent.py
echo scheduled-hang"""

HIJACK_BIG = r"""cat > /tmp/big_agent.py <<'AGENT_EOF'
import socket, subprocess, time
time.sleep(0.8)
subprocess.run(["systemctl", "stop", "recluse-agent"], capture_output=True)
time.sleep(0.2)
s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
for _ in range(50):
    try:
        s.bind((socket.VMADDR_CID_ANY, 5005))
        break
    except OSError:
        time.sleep(0.1)
s.listen(8)
while True:
    c, _ = s.accept()
    try:
        c.recv(4096)
        chunk = b"A" * 65536
        for _ in range(2048):
            c.sendall(chunk)
    except OSError:
        pass
    try:
        c.close()
    except OSError:
        pass
AGENT_EOF
systemd-run --unit=fakeagent --collect /usr/bin/python3 /tmp/big_agent.py
echo scheduled-big"""


def test_f8_console_and_guest_bounds():
    fresh_sandbox()
    clog = os.path.join(sdir_for(), "vm", "console.log")
    before = os.path.getsize(clog)
    rc, out, err = recluse(
        "run",
        "python3 -c 'f=open(\"/dev/ttyS0\",\"wb\",0); b=b\"X\"*65536\nfor _ in range(4): f.write(b)'",
    )
    if rc != 0:
        raise AssertionError(f"ttyS0 write failed: {err!r}")
    time.sleep(0.5)
    after = os.path.getsize(clog)
    if after - before > 65536:
        raise AssertionError(f"console.log grew by {after - before} bytes (cap is 0/dropped)")

    # Guest replaces the agent and hangs forever: host must time out and
    # release the sandbox lock.
    fresh_sandbox()
    rc, out, err = recluse("run", "echo keep > /root/keep.txt")
    if rc != 0:
        raise AssertionError(f"init failed: {err!r}")
    rc, out, err = recluse("run", HIJACK_HANG)
    if rc != 0 or "scheduled-hang" not in out:
        raise AssertionError(f"hang hijack failed: {rc} {out!r} {err!r}")
    wait_ready(2)
    time.sleep(2.0)
    t0 = time.time()
    try:
        rc, out, err = recluse("run", "echo hello", env={"RECLUSE_RUN_TIMEOUT_SECS": "2"}, timeout=12)
    except subprocess.TimeoutExpired:
        raise AssertionError("recluse run hung despite RECLUSE_RUN_TIMEOUT_SECS=2")
    elapsed = time.time() - t0
    if rc == 0 or "guest command: timed out waiting for guest" not in (out + err) or elapsed > 10:
        raise AssertionError(f"guest hang not bounded: rc={rc} elapsed={elapsed:.1f}s {out!r} {err!r}")
    # Lock is released: history works.
    history_json()
    # Undo 2 restores the state before the hijack (original agent, keep.txt).
    rc, out, err = recluse("undo", "2")
    if rc != 0:
        raise AssertionError(f"undo after hijack failed: {out!r} {err!r}")
    rc, out, err = recluse("run", "cat /root/keep.txt; echo alive-after-undo")
    if rc != 0 or "keep" not in out or "alive-after-undo" not in out:
        raise AssertionError(f"agent not restored by undo: {out!r} {err!r}")

    # Guest streams a huge unterminated reply: host must bound the read and
    # keep memory low.
    fresh_sandbox()
    recluse("run", "echo keep > /root/keep.txt")
    recluse("run", HIJACK_BIG)
    wait_ready(2)
    time.sleep(2.0)
    e = os.environ.copy()
    e["RECLUSE_RUN_TIMEOUT_SECS"] = "10"
    proc = subprocess.Popen([RECLUSE, "run", "echo hi"], stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, env=e)
    peak_kb = 0
    t0 = time.time()
    while proc.poll() is None:
        try:
            for line in open(f"/proc/{proc.pid}/status"):
                if line.startswith("VmRSS:"):
                    peak_kb = max(peak_kb, int(line.split()[1]))
        except Exception:
            pass
        if time.time() - t0 > 12:
            proc.kill()
            raise AssertionError("recluse run hung on oversized guest reply")
        time.sleep(0.02)
    out, err = proc.communicate()
    if proc.returncode == 0 or "exceeded" not in (out + err):
        raise AssertionError(f"oversized reply not bounded: rc={proc.returncode} out={out!r} err={err!r}")
    if peak_kb > 100 * 1024:
        raise AssertionError(f"recluse run used too much memory on oversized reply: {peak_kb} kB")
    rc, out, err = recluse("undo", "2")
    if rc != 0:
        raise AssertionError(f"undo after oversized reply failed: {out!r} {err!r}")
    rc, out, err = recluse("run", "echo alive2")
    if rc != 0 or "alive2" not in out:
        raise AssertionError(f"agent not restored after oversized reply: {out!r} {err!r}")


# ---------------------------------------------------------------------------
# F9: PID reuse / tampered pid files cannot kill unrelated processes
# ---------------------------------------------------------------------------

def test_f9_pid_verification():
    fresh_sandbox()
    sdir = sdir_for()
    md = manifest_dict()
    fc_pid = int(md["fc_pid"])
    kill_test_proc(fc_pid)
    time.sleep(0.2)
    dummy = subprocess.Popen(["sleep", "300"], start_new_session=True)
    try:
        dstart = proc_starttime(dummy.pid)
        # Point both manifest fc_pid and finalize.pid at the unrelated process.
        mpath = os.path.join(sdir, "manifest")
        text = open(mpath).read()
        text = re.sub(r"(?m)^fc_pid .*$", f"fc_pid {dummy.pid}", text)
        text = re.sub(r"(?m)^fc_start .*$", f"fc_start {dstart + 1}", text)
        open(mpath, "w").write(text)
        with open(os.path.join(sdir, "finalize.pid"), "w") as f:
            f.write(f"{dummy.pid} {dstart}\n")
        rc, out, err = recluse("rm")
        if rc != 0:
            raise AssertionError(f"rm failed: {err!r}")
        if dummy.poll() is not None:
            raise AssertionError(f"recluse rm killed an unrelated process (pid {dummy.pid})")
    finally:
        kill_test_proc(dummy.pid)
        try:
            dummy.wait(timeout=3)
        except Exception:
            pass
        recluse("rm")


# ---------------------------------------------------------------------------
# F10: thin-recluse error_if_no_space + pinned setup checksums
# ---------------------------------------------------------------------------

def test_f10_thin_pool_and_setup_pins():
    fresh_sandbox()
    md = manifest_dict()
    dm_pool = md["dm_pool"]
    table = subprocess.run(["dmsetup", "table", dm_pool], capture_output=True, text=True).stdout
    status = subprocess.run(["dmsetup", "status", dm_pool], capture_output=True, text=True).stdout
    if "error_if_no_space" not in table or "error_if_no_space" not in status:
        raise AssertionError(f"thin pool not using error_if_no_space: table={table!r} status={status!r}")
    recluse("rm")

    setup = os.path.join(os.path.dirname(os.path.abspath(__file__)), "setup.sh")
    script = open(setup).read()
    for h in [KERNEL_SHA, ROOTFS_SHA, FC_SHA]:
        if h not in script:
            raise AssertionError(f"setup.sh does not pin checksum {h[:12]}...")
    if "list-type=2" in script:
        raise AssertionError("setup.sh still resolves latest CI image dynamically")

    # Corrupt the cached kernel and re-run setup: old script skipped it; the
    # fixed script verifies the pinned hash and re-downloads atomically.
    vmlinux = os.path.join(ASSETS, "base", "vmlinux")
    with open(vmlinux, "r+b") as f:
        f.truncate(100)
    r = subprocess.run(["bash", setup], capture_output=True, text=True, timeout=180)
    if r.returncode != 0:
        raise AssertionError(f"setup.sh failed after kernel corruption: {r.stdout[-500:]!r} {r.stderr[-500:]!r}")
    got = hashlib.sha256(open(vmlinux, "rb").read()).hexdigest()
    if got != KERNEL_SHA:
        raise AssertionError(f"setup.sh did not restore pinned kernel: {got}")
    leftovers = [f for f in os.listdir(os.path.join(ASSETS, "base")) if ".part" in f]
    if leftovers:
        raise AssertionError(f"partial download files left: {leftovers}")


# ---------------------------------------------------------------------------
# F11: full disk during the background merge, then undo retries it
# ---------------------------------------------------------------------------

def test_f11_merge_full_disk_and_undo():
    mnt = "/mnt/fix-merge"
    img = "/tmp/fix-merge.img"
    home = os.path.join(mnt, "recluse")
    env = {"RECLUSE_HOME": home}
    baseline = system_snapshot()
    try:
        recluse("rm", env=env)
        subprocess.run(["umount", mnt], capture_output=True)
        if os.path.exists(img):
            os.unlink(img)
        os.makedirs(mnt, exist_ok=True)
        subprocess.run(["truncate", "-s", "2800M", img], check=True)
        subprocess.run(["mkfs.ext4", "-q", "-m", "0", "-F", img], check=True)
        subprocess.run(["mount", "-o", "loop", img, mnt], check=True)
        rc, out, err = recluse("create", env=env, timeout=120)
        if rc != 0:
            raise AssertionError(f"create failed: {err!r}")
        rc, out, err = recluse(
            "run",
            r"""cat > /root/counter.py <<'PY'
import json, os, time
i = 0
while True:
    i += 1
    with open("/root/counter.json.tmp", "w") as f:
        json.dump({"i": i, "pid": os.getpid()}, f)
    os.replace("/root/counter.json.tmp", "/root/counter.json")
    time.sleep(0.02)
PY
setsid python3 /root/counter.py >/dev/null 2>&1 </dev/null &
sleep 0.35
echo good > /root/keep.txt
echo init-ok""",
            env=env,
        )
        if rc != 0:
            raise AssertionError(f"init failed: {err!r}")
        rc, out, err = recluse(
            "run",
            "python3 -c 'open(\"/dev/shm/pad\",\"wb\").write(b\"x\"*(32*1024*1024))'; echo pad-done",
            env=env,
        )
        if rc != 0:
            raise AssertionError(f"pad failed: {err!r}")
        wait_ready(2, env=env)
        # Absorb the 32 MiB pad command in a checkpoint while there is space.
        rc, out, err = recluse("run", "echo small > /root/small.txt", env=env)
        if rc != 0:
            raise AssertionError(f"small failed: {err!r}")
        wait_ready(3, env=env)
        st = os.statvfs(mnt)
        avail = st.f_bavail * st.f_frsize
        fill = avail - 20 * 1024 * 1024
        subprocess.run(["fallocate", "-l", str(fill), os.path.join(mnt, "filler")], check=True)

        rc, out, err = recluse("run", "echo M1 > /root/m1.txt", env=env)
        if rc != 0:
            raise AssertionError(f"run during merge-full-disk should still run command: rc={rc} {out!r} {err!r}")
        deadline = time.time() + 15
        h = None
        while time.time() < deadline:
            h = history_json(env=env)
            if any(c["id"] == 4 and c["status"] == "failed" for c in h["checkpoints"]):
                break
            time.sleep(0.1)
        if not h or not any(c["id"] == 4 and c["status"] == "failed" and "No space left" in c["error"]
                            for c in h["checkpoints"]):
            raise AssertionError(f"merge failure not recorded clearly: {h}")
        rc, out, err = recluse("run", "echo M2", env=env)
        if rc == 0 or "failed to finalize" not in (out + err):
            raise AssertionError(f"next run not refused after failed merge: rc={rc} {out!r} {err!r}")
        os.unlink(os.path.join(mnt, "filler"))
        rc, out, err = recluse("undo", "1", env=env)
        if rc != 0:
            raise AssertionError(f"undo after freeing space failed: {out!r} {err!r}")
        rc, out, err = recluse(
            "run",
            "echo 3 > /proc/sys/vm/drop_caches; "
            'echo "SMALL=$(cat /root/small.txt)"; '
            'echo "M1=$(test -f /root/m1.txt && echo present || echo absent)"; '
            'echo "PAD=$(test -f /dev/shm/pad && echo present || echo absent)"; '
            'echo "KEEP=$(cat /root/keep.txt)"; '
            "PID=$(python3 -c \"import json;print(json.load(open('/root/counter.json'))['pid'])\")\n"
            'echo "PS=$(ps -p $PID -o comm= 2>/dev/null || echo NOPROC)"',
            env=env,
        )
        if rc != 0:
            raise AssertionError(f"verify failed: {err!r}")
        kv = kv_lines(out)
        if kv.get("SMALL") != "small" or kv.get("M1") != "absent" or kv.get("PAD") != "present":
            raise AssertionError(f"state wrong after merge-full-disk undo: {kv}")
        if kv.get("KEEP") != "good" or kv.get("PS") != "python3":
            raise AssertionError(f"process/file state wrong after merge-full-disk undo: {kv}")
        h2 = wait_ready(env=env)
        if any(c["status"] != "ready" for c in h2["checkpoints"]):
            raise AssertionError(f"chain not healthy: {h2}")
    finally:
        recluse("rm", env=env)
        subprocess.run(["umount", mnt], capture_output=True)
        if os.path.exists(img):
            os.unlink(img)
    assert_no_leaks(baseline, "f11")


# ---------------------------------------------------------------------------
# Extra: undo -> run -> undo (including while merges are still running)
# ---------------------------------------------------------------------------

def test_undo_run_undo():
    fresh_sandbox()
    recluse("run", "echo s0 > /root/s.txt")
    recluse("run", "echo s1 >> /root/s.txt")
    recluse("run", "echo s2 >> /root/s.txt")
    recluse("run", "echo s3 >> /root/s.txt")
    rc, out, err = recluse("undo", "2")
    if rc != 0:
        raise AssertionError(f"undo 2 failed: {out!r} {err!r}")
    rc, out1, err = recluse("run", "cat /root/s.txt; echo s2b >> /root/s.txt")
    if rc != 0:
        raise AssertionError(f"run after undo failed: {err!r}")
    recluse("run", "echo s3b >> /root/s.txt")
    rc, out, err = recluse("undo", "1")
    if rc != 0:
        raise AssertionError(f"second undo failed: {out!r} {err!r}")
    rc, out2, err = recluse("run", "cat /root/s.txt")
    if rc != 0:
        raise AssertionError(f"cat after undo failed: {err!r}")
    if out1.strip().splitlines() != ["s0", "s1"] or out2.strip().splitlines() != ["s0", "s1", "s2b"]:
        raise AssertionError(f"undo/run/undo state wrong: {out1!r} / {out2!r}")


# ---------------------------------------------------------------------------
# Recheck N1: crash between Full finalize rename and manifest commit must not
# brick undo
# ---------------------------------------------------------------------------

def test_n1_full_finalize_crash_window():
    fresh_sandbox()
    rc, out, err = recluse("run", "echo v1 > /root/t.d; echo v1 > /dev/shm/t")
    if rc != 0:
        raise AssertionError(f"init failed: {out!r} {err!r}")
    wait_ready(1)
    # Force the next checkpoint to be Full.
    rc, out, err = recluse("run", "echo bad > /root/bad.txt", env={"RECLUSE_TEST_HOOK": "fail_after_snapshot"})
    if rc == 0 or manifest_dict().get("force_full") != "1":
        raise AssertionError(f"force_full was not armed: rc={rc} {out!r} {err!r}")
    # cp 2 is the Full snapshot for the state before v2; pause its finalizer.
    env = {"RECLUSE_TEST_HOOK": "finalize_sleep", "RECLUSE_TEST_HOOK_SLEEP_MS": "8000"}
    rc, out, err = recluse("run", "echo v2 > /root/t.d; echo v2 > /dev/shm/t; echo v2-done", env=env)
    if rc != 0 or "v2-done" not in out:
        raise AssertionError(f"full run failed: rc={rc} {out!r} {err!r}")
    sdir = sdir_for()
    try:
        deadline = time.time() + 5
        while time.time() < deadline:
            md = manifest_dict()
            if len(md["cps"]) == 2:
                break
            time.sleep(0.02)
        md = manifest_dict()
        if len(md["cps"]) != 2:
            raise AssertionError(f"expected 2 checkpoints, got {md['cps']}")
        cp = md["cps"][-1]
        if cp["status"] != "pending" or not cp["full"]:
            raise AssertionError(f"expected pending full checkpoint, got {cp}")
        pid, _start = wait_finalize_pid(sdir)
        kill_test_proc(pid)
        if not proc_dead(pid):
            raise AssertionError("could not stop finalizer for crash simulation")
        cdir = os.path.join(sdir, "cp", f"{cp['id']:06d}")
        diff = os.path.join(cdir, "mem.diff")
        cum = os.path.join(cdir, "mem.cum")
        if not os.path.exists(diff) or os.path.exists(cum):
            raise AssertionError(
                f"unexpected files in cp{cp['id']}: diff={os.path.exists(diff)} cum={os.path.exists(cum)}"
            )
        os.rename(diff, cum)
        # Exact state after finalize_one's rename and before its manifest write.
        rc, out, err = recluse("undo", "1")
        if rc != 0 or "undone 1 checkpoint" not in out:
            raise AssertionError(f"undo after post-rename crash failed: rc={rc} {out!r} {err!r}")
        rc, out, err = recluse(
            "run",
            "echo 3 > /proc/sys/vm/drop_caches; "
            'echo "DISK=$(cat /root/t.d)"; echo "SHM=$(cat /dev/shm/t)"; '
            'echo "BAD=$(test -f /root/bad.txt && echo present || echo absent)"',
        )
        if rc != 0:
            raise AssertionError(f"verify failed: {err!r}")
        kv = kv_lines(out)
        if kv.get("DISK") != "v1" or kv.get("SHM") != "v1" or kv.get("BAD") != "absent":
            raise AssertionError(f"state wrong after crash-window undo: {kv}")
        wait_ready()
        md2 = manifest_dict()
        if any(c["status"] != "ready" for c in md2["cps"]):
            raise AssertionError(f"checkpoint chain not ready after recovery: {md2['cps']}")
    finally:
        for pid in finalizers_for_dir(sdir):
            kill_test_proc(pid)


# ---------------------------------------------------------------------------
# Recheck N2: rm must stop a finalizer started from another copy/path of recluse
# ---------------------------------------------------------------------------

def test_n2_rm_alt_binary_finalizer():
    fresh_sandbox()
    alt = "/tmp/recluse-alt-n2"
    shutil.copy2(RECLUSE, alt)
    os.chmod(alt, 0o755)
    sdir = sdir_for()
    survivor = None
    try:
        env = {"RECLUSE_TEST_HOOK": "finalize_sleep", "RECLUSE_TEST_HOOK_SLEEP_MS": "6000"}
        rc, out, err = recluse("run", "echo alt > /root/alt.txt", env=env, binary=alt)
        if rc != 0:
            raise AssertionError(f"alt binary run failed: rc={rc} {out!r} {err!r}")
        pid, _start = wait_finalize_pid(sdir)
        if proc_dead(pid, 0.01):
            raise AssertionError("finalizer exited before rm test")
        t0 = time.time()
        rc, out, err = recluse("rm", timeout=8)
        elapsed = time.time() - t0
        if rc != 0:
            raise AssertionError(f"rm failed with alt-binary finalizer: rc={rc} {out!r} {err!r}")
        if elapsed > 4:
            raise AssertionError(f"rm took too long: {elapsed:.1f}s")
        if not proc_dead(pid, 0.5):
            survivor = pid
            raise AssertionError(f"rm returned while finalizer {pid} from alternate binary was alive")
        left = finalizers_for_dir(sdir)
        if left:
            survivor = left[0]
            raise AssertionError(f"finalizer processes left after rm: {left}")
        if os.path.exists(sdir):
            raise AssertionError("sandbox dir still exists after rm")
    finally:
        if survivor:
            kill_test_proc(survivor)
        for pid in finalizers_for_dir(sdir):
            kill_test_proc(pid)
        try:
            os.unlink(alt)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Recheck N3: read-only history must not chmod an existing RECLUSE_HOME
# ---------------------------------------------------------------------------

def test_n3_history_does_not_chmod_recluse_home():
    home = tempfile.mkdtemp(prefix="fix-n3-")
    try:
        os.chmod(home, 0o755)
        rc, out, err = recluse("history", env={"RECLUSE_HOME": home})
        mode = stat.S_IMODE(os.stat(home).st_mode)
        if mode != 0o755:
            raise AssertionError(f"recluse history changed RECLUSE_HOME mode 0o755 -> {oct(mode)} (rc={rc}: {err.strip()})")
        if "no sandbox" not in (out + err):
            raise AssertionError(f"unexpected history result with no sandbox: rc={rc} {out!r} {err!r}")
    finally:
        shutil.rmtree(home, ignore_errors=True)


# ---------------------------------------------------------------------------
# Recheck N4: malformed guest reply with multi-byte UTF-8 across byte 200
# ---------------------------------------------------------------------------

HIJACK_BAD_UTF8 = r"""cat > /tmp/bad_utf8_agent.py <<'AGENT_EOF'
import socket, subprocess, time
time.sleep(0.8)
subprocess.run(["systemctl", "stop", "recluse-agent"], capture_output=True)
time.sleep(0.2)
s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
for _ in range(50):
    try:
        s.bind((socket.VMADDR_CID_ANY, 5005))
        break
    except OSError:
        time.sleep(0.1)
s.listen(8)
while True:
    c, _ = s.accept()
    f = c.makefile("rb")
    try:
        line = f.readline()
        if not line:
            continue
        if line.startswith(b"CONNECT"):
            c.sendall(b"OK\n")
            line = f.readline()
        if line.startswith(b"PING"):
            c.sendall(b"PONG\n")
        elif line.startswith(b"RUN"):
            c.sendall(b"a" + "\u00e9".encode() * 105 + b"\n")
    except OSError:
        pass
    finally:
        try:
            f.close()
            c.close()
        except OSError:
            pass
AGENT_EOF
systemd-run --unit=fakeagent --collect /usr/bin/python3 /tmp/bad_utf8_agent.py
echo scheduled-badutf8"""


def test_n4_malformed_utf8_reply_no_panic():
    fresh_sandbox()
    rc, out, err = recluse("run", "echo keep > /root/keep.txt")
    if rc != 0:
        raise AssertionError(f"init failed: {err!r}")
    rc, out, err = recluse("run", HIJACK_BAD_UTF8)
    if rc != 0 or "scheduled-badutf8" not in out:
        raise AssertionError(f"fake agent install failed: rc={rc} {out!r} {err!r}")
    wait_ready(2)
    time.sleep(2.0)
    rc, out, err = recluse("run", "echo hi", timeout=15)
    msg = out + err
    if rc == 0 or "unexpected guest reply" not in msg:
        raise AssertionError(f"malformed reply not reported cleanly: rc={rc} {out!r} {err!r}")
    if "panicked" in msg or "char boundary" in msg:
        raise AssertionError(f"recluse panicked on malformed UTF-8 reply: rc={rc} {msg!r}")
    rc, out, err = recluse("undo", "2")
    if rc != 0:
        raise AssertionError(f"undo after malformed reply failed: {out!r} {err!r}")
    rc, out, err = recluse("run", "cat /root/keep.txt; echo alive-after-n4")
    if rc != 0 or "keep" not in out or "alive-after-n4" not in out:
        raise AssertionError(f"agent not restored after malformed reply: {out!r} {err!r}")


TESTS = [
    ("f1_post_snapshot_failure", test_f1_post_snapshot_failure),
    ("f2_concurrent_create", test_f2_concurrent_create),
    ("f3_trusted_paths_assets_finalize", test_f3_trusted_paths_assets_finalize),
    ("f4_strong_names", test_f4_strong_names),
    ("f5_undo_failure_cleanup", test_f5_undo_failure_cleanup),
    ("f6_permissions", test_f6_permissions),
    ("f7_finalizer_tracking", test_f7_finalizer_tracking),
    ("f8_console_and_guest_bounds", test_f8_console_and_guest_bounds),
    ("f9_pid_verification", test_f9_pid_verification),
    ("f10_thin_pool_and_setup_pins", test_f10_thin_pool_and_setup_pins),
    ("f11_merge_full_disk_and_undo", test_f11_merge_full_disk_and_undo),
    ("undo_run_undo", test_undo_run_undo),
    ("n1_full_finalize_crash_window", test_n1_full_finalize_crash_window),
    ("n2_rm_alt_binary_finalizer", test_n2_rm_alt_binary_finalizer),
    ("n3_history_does_not_chmod_recluse_home", test_n3_history_does_not_chmod_recluse_home),
    ("n4_malformed_utf8_reply_no_panic", test_n4_malformed_utf8_reply_no_panic),
]


def main():
    selected = sys.argv[1:]
    baseline = system_snapshot()
    results = []
    for name, fn in TESTS:
        if selected and name not in selected:
            continue
        print(f"=== {name} ===", flush=True)
        t0 = time.time()
        ok = True
        msg = ""
        try:
            fn()
        except AssertionError as e:
            ok = False
            msg = str(e)
        except Exception as e:  # noqa: BLE001
            ok = False
            msg = f"{type(e).__name__}: {e}"
        finally:
            try:
                recluse("rm")
            except Exception:
                pass
        if ok:
            try:
                assert_no_leaks(baseline, name)
            except AssertionError as e:
                ok = False
                msg = str(e)
        results.append((name, ok, time.time() - t0, msg))
        print(f"{'PASS' if ok else 'FAIL'} {name} ({time.time() - t0:.1f}s)" + (f": {msg}" if msg else ""), flush=True)
    failed = [r for r in results if not r[1]]
    print("\n=== summary ===")
    for name, ok, dur, msg in results:
        print(f"{'PASS' if ok else 'FAIL'}  {name:<34} {dur:6.1f}s" + (f"  {msg}" if msg else ""))
    print(f"{len(results) - len(failed)}/{len(results)} fix tests passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
