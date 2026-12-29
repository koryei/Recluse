#!/usr/bin/env python3
"""End-to-end acceptance demo for the `recluse` undo prototype.

Runs on a Linux box with /dev/kvm as root (scripts/demo.sh runs setup first):
  - 20 independent repeats: fresh sandbox, start background process, run a
    command that wrecks files, undo, verify files and process are back.
  - undo 3 across five checkpoints in a row.
  - three quick runs back-to-back while the background merge is still running.
  - undo with no history fails clearly.
  - full disk: checkpoint fails cleanly before running the command.
  - killing the recluse CLI mid-checkpoint recovers.
  - killing Firecracker mid-checkpoint fails clearly and undo restores.
"""
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time

RECLUSE = os.environ.get("RECLUSE_BIN") or "/opt/recluse/bin/recluse"
HOME = os.environ.get("RECLUSE_HOME") or "/var/lib/recluse"
SDIR = os.path.join(HOME, "sandboxes", "default")
MANIFEST = os.path.join(SDIR, "manifest")
FINALIZE_LOG = os.path.join(SDIR, "finalize.log")

COUNTER_PY = r"""cat > /root/counter.py <<'PY'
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
sleep 0.35"""


def recluse(*args, env=None, timeout=180):
    e = os.environ.copy()
    if env:
        e.update(env)
    p = subprocess.run([RECLUSE, *args], capture_output=True, text=True, timeout=timeout, env=e)
    return p.returncode, p.stdout, p.stderr


def manifest_dict(env_home=None):
    path = os.path.join(env_home or HOME, "sandboxes", "default", "manifest")
    d = {}
    cps = []
    with open(path) as f:
        for line in f:
            t = line.split()
            if not t:
                continue
            if t[0] == "cp":
                cps.append({"id": int(t[1]), "tid": int(t[2]), "status": t[3]})
            else:
                d[t[0]] = t[1] if len(t) > 1 else ""
    d["cps"] = cps
    return d


def history_json(env=None):
    rc, out, err = recluse("history", "--json", env=env)
    if rc != 0:
        raise AssertionError(f"history --json failed rc={rc}: {err.strip()}")
    return json.loads(out)


def wait_ready(n=None, env=None, timeout=20.0):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = history_json(env=env)
        cps = last["checkpoints"]
        if all(c["status"] == "ready" for c in cps) and (n is None or len(cps) == n):
            return last
        time.sleep(0.05)
    raise AssertionError(f"timed out waiting for ready checkpoints: {last}")


def wait_manifest_txn(env_home, want, timeout=6.0):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = manifest_dict(env_home)
        if int(last.get("txn_id", "0")) == want:
            return last
        time.sleep(0.02)
    raise AssertionError(f"manifest never reached txn_id={want}: {last}")


def kv_lines(text):
    out = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def system_snapshot():
    dm = subprocess.run(["dmsetup", "ls"], capture_output=True, text=True).stdout
    loops = subprocess.run(["losetup", "-a"], capture_output=True, text=True).stdout
    fcs = subprocess.run(["pgrep", "-af", "firecracker"], capture_output=True, text=True).stdout
    ps = subprocess.run(["ps", "-eo", "pid=,args="], capture_output=True, text=True).stdout
    fin = "\n".join(l.strip() for l in ps.splitlines() if "__finalize" in l and "ps -eo" not in l)
    return {
        "dm": sorted(l.split()[0] for l in dm.splitlines() if l.split()),
        "loops": sorted(l.strip() for l in loops.splitlines() if l.strip()),
        "firecracker": sorted(l.strip() for l in fcs.splitlines() if l.strip()),
        "finalizer": sorted(l.strip() for l in fin.splitlines() if l.strip()),
    }


def check_no_leaks(baseline):
    time.sleep(0.15)
    now = system_snapshot()
    problems = []
    for k in baseline:
        extra = [x for x in now[k] if x not in baseline[k]]
        if extra:
            problems.append(f"{k}: {extra}")
    if problems:
        raise AssertionError("leftover system state: " + "; ".join(problems))


def fresh_sandbox(env=None):
    recluse("rm", env=env)
    rc, out, err = recluse("create", env=env)
    if rc != 0 or "created sandbox" not in out:
        raise AssertionError(f"create failed rc={rc}: {err.strip()}")


# ---------------------------------------------------------------------------
# Test 1: 20 repeats of start process -> wreck -> undo -> files+process back
# ---------------------------------------------------------------------------

def test_repeat_20():
    for i in range(1, 21):
        fresh_sandbox()
        init = (
            COUNTER_PY
            + "\nmkdir -p /root/project\n"
            + "echo good > /root/project/keep.txt\n"
            + "echo v1 > /root/app.txt\n"
            + "rm -f /root/project/wrecked.txt /root/wrecked_only.txt\n"
            + echo_init()
        )
        rc, out, err = recluse("run", init)
        if rc != 0 or "init-ok" not in out:
            raise AssertionError(f"repeat {i}: init failed rc={rc} out={out!r} err={err!r}")
        decayed = (
            'echo "BEFORE $(cat /root/counter.json)"\n'
            "rm -rf /root/project/*\n"
            "echo wrecked > /root/project/keep.txt\n"
            "echo bad > /root/project/wrecked.txt\n"
            "rm -f /root/app.txt\n"
            "echo bad > /root/wrecked_only.txt\n"
            "sleep 1.0\n"
            'echo "AFTER $(cat /root/counter.json)"\n'
            'echo "WRECK=$(cat /root/project/keep.txt)"\n'
            'echo "APPTEST=$(test -f /root/app.txt && echo present || echo absent)"'
        )
        rc, out, err = recluse("run", decayed)
        if rc != 0:
            raise AssertionError(f"repeat {i}: wreck run failed rc={rc} err={err!r}")
        mb = re.search(r"BEFORE (\{.*?\})", out)
        ma = re.search(r"AFTER (\{.*?\})", out)
        if not mb or not ma or "WRECK=wrecked" not in out or "APPTEST=absent" not in out:
            raise AssertionError(f"repeat {i}: wreck output unexpected: {out!r}")
        before = json.loads(mb.group(1))
        after = json.loads(ma.group(1))
        if after["pid"] != before["pid"] or after["i"] < before["i"] + 25:
            raise AssertionError(f"repeat {i}: counter did not run during wreck: {before} -> {after}")

        t0 = time.time()
        rc, out, err = recluse("undo")
        undo_wall_ms = (time.time() - t0) * 1000.0
        if rc != 0 or "undone 1 checkpoint" not in out:
            raise AssertionError(f"repeat {i}: undo failed rc={rc} out={out!r} err={err!r}")

        verify = (
            "echo 3 > /proc/sys/vm/drop_caches\n"
            'echo "KEEP=$(cat /root/project/keep.txt)"\n'
            'echo "APP=$(cat /root/app.txt)"\n'
            'echo "W1=$(test -f /root/project/wrecked.txt && echo present || echo absent)"\n'
            'echo "W2=$(test -f /root/wrecked_only.txt && echo present || echo absent)"\n'
            'echo "C1=$(cat /root/counter.json)"\n'
            "sleep 0.25\n"
            'echo "C2=$(cat /root/counter.json)"\n'
            "PID=$(python3 -c \"import json;print(json.load(open('/root/counter.json'))['pid'])\")\n"
            'echo "PS=$(ps -p $PID -o comm= 2>/dev/null || echo NOPROC)"'
        )
        rc, out, err = recluse("run", verify)
        if rc != 0:
            raise AssertionError(f"repeat {i}: verify failed rc={rc} err={err!r}")
        kv = kv_lines(out)
        try:
            c1 = json.loads(kv["C1"])
            c2 = json.loads(kv["C2"])
        except Exception as e:
            raise AssertionError(f"repeat {i}: cannot parse counter output {out!r}: {e}")
        problems = []
        if kv.get("KEEP") != "good":
            problems.append(f"keep={kv.get('KEEP')}")
        if kv.get("APP") != "v1":
            problems.append(f"app={kv.get('APP')}")
        if kv.get("W1") != "absent" or kv.get("W2") != "absent":
            problems.append(f"wrecked files still present: W1={kv.get('W1')} W2={kv.get('W2')}")
        if c1.get("pid") != before["pid"]:
            problems.append(f"pid changed {before['pid']} -> {c1.get('pid')}")
        if not (c1.get("i", 1 << 40) < after["i"] - 10):
            problems.append(f"counter not rolled back: before={before['i']} after={after['i']} restored={c1.get('i')}")
        if not (c2.get("i", 0) > c1.get("i", 0)) or c2.get("pid") != before["pid"]:
            problems.append(f"counter not running after undo: {c1} -> {c2}")
        if kv.get("PS") != "python3":
            problems.append(f"process not alive: PS={kv.get('PS')}")
        if problems:
            raise AssertionError(f"repeat {i}: " + "; ".join(problems) + f" out={out!r}")
        print(
            f"  repeat {i:2d}/20 PASS  pid={before['pid']} counter {before['i']}->{after['i']}->{c1['i']} "
            f"undo_wall={undo_wall_ms:.0f}ms",
            flush=True,
        )


def echo_init():
    return 'echo "init-ok"'


# ---------------------------------------------------------------------------
# Test 2: five checkpoints in a row, undo 3
# ---------------------------------------------------------------------------

def test_undo3():
    fresh_sandbox()
    rc, out, err = recluse("run", COUNTER_PY + "\necho v0 > /root/log.txt\necho init-ok")
    if rc != 0 or "init-ok" not in out:
        raise AssertionError(f"init failed: {out!r} {err!r}")
    after4 = None
    for k in range(1, 5):
        if k < 4:
            cmd = f"echo step{k} >> /root/log.txt; echo done{k}"
        else:
            cmd = (
                "echo step4 >> /root/log.txt; sleep 0.8; "
                'echo "AFTER4 $(cat /root/counter.json)"'
            )
        rc, out, err = recluse("run", cmd)
        if rc != 0:
            raise AssertionError(f"step {k} failed rc={rc}: {err!r}")
        if k == 4:
            m = re.search(r"AFTER4 (\{.*?\})", out)
            if not m:
                raise AssertionError(f"step4 output unexpected: {out!r}")
            after4 = json.loads(m.group(1))
    h = wait_ready(5)
    if len(h["checkpoints"]) != 5:
        raise AssertionError(f"expected 5 checkpoints, got {len(h['checkpoints'])}")
    rc, out, err = recluse("undo", "3")
    if rc != 0 or "undone 3 checkpoint(s)" not in out:
        raise AssertionError(f"undo 3 failed rc={rc} out={out!r} err={err!r}")
    h2 = history_json()
    if len(h2["checkpoints"]) != 2 or any(c["status"] != "ready" for c in h2["checkpoints"]):
        raise AssertionError(f"history after undo 3 unexpected: {h2}")
    verify = (
        "echo 3 > /proc/sys/vm/drop_caches\n"
        "echo LOG_START\ncat /root/log.txt\necho LOG_END\n"
        'echo "C1=$(cat /root/counter.json)"\n'
        "sleep 0.2\n"
        'echo "C2=$(cat /root/counter.json)"\n'
        "PID=$(python3 -c \"import json;print(json.load(open('/root/counter.json'))['pid'])\")\n"
        'echo "PS=$(ps -p $PID -o comm= 2>/dev/null || echo NOPROC)"'
    )
    rc, out, err = recluse("run", verify)
    if rc != 0:
        raise AssertionError(f"verify failed rc={rc}: {err!r}")
    m = re.search(r"LOG_START\n(.*?)LOG_END", out, re.S)
    if not m:
        raise AssertionError(f"cannot parse log output: {out!r}")
    log = [l.strip() for l in m.group(1).strip().splitlines() if l.strip()]
    kv = kv_lines(out)
    c1 = json.loads(kv["C1"])
    c2 = json.loads(kv["C2"])
    if log != ["v0", "step1"]:
        raise AssertionError(f"log after undo 3 should be [v0, step1], got {log}")
    if c1["pid"] != after4["pid"] or kv.get("PS") != "python3":
        raise AssertionError(f"process not preserved: before={after4} after={c1} PS={kv.get('PS')}")
    if not (c1["i"] < after4["i"] - 15) or c2["i"] <= c1["i"]:
        raise AssertionError(f"counter not rolled back: step4={after4} restored={c1} later={c2}")


# ---------------------------------------------------------------------------
# Test 3: quick runs overlapping the background merge
# ---------------------------------------------------------------------------

def test_quick_runs():
    fresh_sandbox()
    init_cmd = (
        COUNTER_PY
        + "\nmkdir -p /root/project\necho good > /root/project/keep.txt\n"
        + 'echo "INIT $(cat /root/counter.json)"'
    )
    rc, out, err = recluse("run", init_cmd)
    if rc != 0:
        raise AssertionError(f"init failed: {err!r}")
    m = re.search(r"INIT (\{.*?\})", out)
    if not m:
        raise AssertionError(f"init output unexpected: {out!r}")
    init_pid = json.loads(m.group(1))["pid"]

    for k in (1, 2, 3):
        rc, out, err = recluse("run", f"echo q{k} > /root/q{k}.txt; echo q{k}-done")
        if rc != 0 or f"q{k}-done" not in out:
            raise AssertionError(f"quick run {k} failed rc={rc} out={out!r} err={err!r}")
    h = wait_ready(4)
    if any(c["status"] != "ready" for c in h["checkpoints"]):
        raise AssertionError(f"checkpoint chain not healthy: {h}")

    # Prove at least one checkpoint snapshot started while the previous
    # checkpoint's merge was still running.
    done_times = {}
    try:
        with open(FINALIZE_LOG) as f:
            for line in f:
                m = re.match(r"(\d+) done cp (\d+) ", line)
                if m:
                    done_times[int(m.group(2))] = int(m.group(1))
    except FileNotFoundError:
        pass
    overlaps = []
    cps = h["checkpoints"]
    for a, b in zip(cps, cps[1:]):
        start_b = int(b["created_ms"] - b["pause_ms"])
        done_a = done_times.get(a["id"])
        if done_a is not None and start_b < done_a:
            overlaps.append((a["id"], b["id"], done_a - start_b))
    if not overlaps:
        raise AssertionError(f"no overlap between quick snapshot and merge: {done_times} cps={cps}")

    rc, out, err = recluse("undo", "1")
    if rc != 0 or "undone 1 checkpoint" not in out:
        raise AssertionError(f"first undo failed rc={rc} out={out!r} err={err!r}")
    rc, out, err = recluse("undo", "1")
    if rc != 0 or "undone 1 checkpoint" not in out:
        raise AssertionError(f"second undo failed rc={rc} out={out!r} err={err!r}")
    h2 = history_json()
    if len(h2["checkpoints"]) != 2:
        raise AssertionError(f"expected 2 checkpoints after two undos, got {h2}")

    verify = (
        "echo 3 > /proc/sys/vm/drop_caches\n"
        'echo "Q1=$(test -f /root/q1.txt && echo present || echo absent)"\n'
        'echo "Q2=$(test -f /root/q2.txt && echo present || echo absent)"\n'
        'echo "Q3=$(test -f /root/q3.txt && echo present || echo absent)"\n'
        'echo "KEEP=$(cat /root/project/keep.txt)"\n'
        'echo "C1=$(cat /root/counter.json)"\n'
        "sleep 0.25\n"
        'echo "C2=$(cat /root/counter.json)"'
    )
    rc, out, err = recluse("run", verify)
    if rc != 0:
        raise AssertionError(f"verify failed rc={rc}: {err!r}")
    kv = kv_lines(out)
    if kv.get("Q1") != "present" or kv.get("Q2") != "absent" or kv.get("Q3") != "absent":
        raise AssertionError(f"unexpected quick-run state: {kv}")
    if kv.get("KEEP") != "good":
        raise AssertionError(f"keep file not restored: {kv}")
    c1 = json.loads(kv["C1"])
    c2 = json.loads(kv["C2"])
    if c1["pid"] != init_pid or c2["pid"] != init_pid:
        raise AssertionError(f"process pid changed: {init_pid} -> {c1} -> {c2}")
    if c2["i"] <= c1["i"]:
        raise AssertionError(f"background process not advancing after undo: {c1} -> {c2}")
    print(
        f"  overlap proof: checkpoint {overlaps[0][1]} snapshot started {overlaps[0][2]} ms "
        f"before checkpoint {overlaps[0][0]} merge finished ({len(overlaps)} overlapping pairs)"
    )


# ---------------------------------------------------------------------------
# Test 4: undo with no history
# ---------------------------------------------------------------------------

def test_no_history():
    fresh_sandbox()
    rc, out, err = recluse("undo")
    if rc == 0 or "no checkpoints to undo" not in (out + err):
        raise AssertionError(f"undo with no history not rejected: rc={rc} out={out!r} err={err!r}")
    rc, out, err = recluse("undo", "2")
    if rc == 0 or "no checkpoints" not in (out + err):
        raise AssertionError(f"undo 2 with no history not rejected: rc={rc} out={out!r} err={err!r}")
    rc, out, err = recluse("run", "echo alive")
    if rc != 0 or "alive" not in out:
        raise AssertionError(f"sandbox unhealthy after refused undo: rc={rc} out={out!r} err={err!r}")
    rc, out, err = recluse("undo", "0")
    if rc == 0 or "at least 1" not in (out + err):
        raise AssertionError(f"undo 0 not rejected clearly: rc={rc} out={out!r} err={err!r}")
    rc, out, err = recluse("undo", "999")
    if rc == 0 or "only 1 checkpoint" not in (out + err):
        raise AssertionError(f"undo 999 not rejected clearly: rc={rc} out={out!r} err={err!r}")


# ---------------------------------------------------------------------------
# Test 5: full disk
# ---------------------------------------------------------------------------

def test_full_disk():
    mnt = "/mnt/recluse-full-disk"
    img = "/tmp/recluse-full-disk.img"
    env = {"RECLUSE_HOME": os.path.join(mnt, "recluse")}
    home = env["RECLUSE_HOME"]
    try:
        recluse("rm", env=env)
        subprocess.run(["umount", mnt], capture_output=True)
        if os.path.exists(img):
            os.unlink(img)
        os.makedirs(mnt, exist_ok=True)
        subprocess.run(["truncate", "-s", "2800M", img], check=True)
        subprocess.run(["mkfs.ext4", "-q", "-m", "0", "-F", img], check=True)
        subprocess.run(["mount", "-o", "loop", img, mnt], check=True)
        rc, out, err = recluse("create", env=env)
        if rc != 0:
            raise AssertionError(f"create on small fs failed: {err!r}")
        rc, out, err = recluse(
            "run",
            COUNTER_PY + "\necho good > /root/keep.txt\necho init-ok",
            env=env,
        )
        if rc != 0:
            raise AssertionError(f"init failed: {err!r}")
        rc, out, err = recluse(
            "run",
            "python3 -c 'open(\"/dev/shm/pad\",\"wb\").write(b\"x\"*(32*1024*1024))'; echo pad-done",
            env=env,
        )
        if rc != 0 or "pad-done" not in out:
            raise AssertionError(f"pad command failed: rc={rc} out={out!r} err={err!r}")
        h0 = wait_ready(2, env=env)
        st = os.statvfs(mnt)
        avail = st.f_bavail * st.f_frsize
        fill = avail - 5 * 1024 * 1024
        subprocess.run(["fallocate", "-l", str(fill), os.path.join(mnt, "filler")], check=True)

        rc, out, err = recluse("run", "echo should-not-run > /root/ran.txt; echo RAN", env=env)
        if rc == 0:
            raise AssertionError(f"checkpoint should have failed on full disk: out={out!r} err={err!r}")
        msg = out + err
        if "checkpoint failed" not in msg or "No space left on device" not in msg:
            raise AssertionError(f"unclear full-disk error: {msg!r}")
        if "command was not run" not in msg or "still running" not in msg:
            raise AssertionError(f"full-disk error does not explain safety: {msg!r}")
        md = manifest_dict(home)
        if md.get("txn_id") != "0" or md.get("txn_tid") != "0":
            raise AssertionError(f"txn not cleared after failure: {md}")
        if [c["id"] for c in md["cps"]] != [1, 2]:
            raise AssertionError(f"history changed after failed checkpoint: {md['cps']}")
        cp_entries = sorted(os.listdir(os.path.join(home, "sandboxes", "default", "cp")))
        if cp_entries != ["000001", "000002"]:
            raise AssertionError(f"partial checkpoint directory left behind: {cp_entries}")

        os.unlink(os.path.join(mnt, "filler"))
        verify = (
            "echo 3 > /proc/sys/vm/drop_caches\n"
            'echo "KEEP=$(cat /root/keep.txt)"\n'
            'echo "RAN=$(test -f /root/ran.txt && echo present || echo absent)"\n'
            'echo "PAD=$(test -f /dev/shm/pad && echo present || echo absent)"\n'
            'echo "C=$(cat /root/counter.json)"\n'
            "PID=$(python3 -c \"import json;print(json.load(open('/root/counter.json'))['pid'])\")\n"
            'echo "PS=$(ps -p $PID -o comm= 2>/dev/null || echo NOPROC)"'
        )
        rc, out, err = recluse("run", verify, env=env)
        if rc != 0:
            raise AssertionError(f"sandbox broken after full-disk failure: rc={rc} err={err!r}")
        kv = kv_lines(out)
        if kv.get("KEEP") != "good" or kv.get("RAN") != "absent" or kv.get("PAD") != "present":
            raise AssertionError(f"state wrong after full-disk failure: {kv}")
        if kv.get("PS") != "python3":
            raise AssertionError(f"background process lost after full-disk failure: {kv}")
        h1 = wait_ready(3, env=env)
        if [c["status"] for c in h1["checkpoints"]] != ["ready"] * 3:
            raise AssertionError(f"checkpoint chain bad after recovery: {h1}")
        rc, out, err = recluse("undo", "1", env=env)
        if rc != 0 or "undone 1 checkpoint" not in out:
            raise AssertionError(f"undo after full-disk failure failed: rc={rc} out={out!r} err={err!r}")
        rc, out, err = recluse("run", verify, env=env)
        if rc != 0:
            raise AssertionError(f"verify after full-disk undo failed: rc={rc} err={err!r}")
        kv = kv_lines(out)
        if kv.get("KEEP") != "good" or kv.get("RAN") != "absent" or kv.get("PAD") != "present":
            raise AssertionError(f"state wrong after full-disk undo: {kv}")
        if kv.get("PS") != "python3":
            raise AssertionError(f"background process lost after full-disk undo: {kv}")
        wait_ready(3, env=env)
        _ = h0
    finally:
        recluse("rm", env=env)
        subprocess.run(["umount", mnt], capture_output=True)
        if os.path.exists(img):
            os.unlink(img)


# ---------------------------------------------------------------------------
# Test 6: kill the recluse CLI mid-checkpoint
# ---------------------------------------------------------------------------

def test_kill_cli_mid_checkpoint():
    fresh_sandbox()
    rc, out, err = recluse("run", "echo A > /root/a.txt; echo A-done")
    if rc != 0:
        raise AssertionError(f"run A failed: {err!r}")
    env = os.environ.copy()
    env["RECLUSE_TEST_HOOK"] = "checkpoint_pause"
    env["RECLUSE_TEST_HOOK_SLEEP_MS"] = "4000"
    proc = subprocess.Popen(
        [RECLUSE, "run", "echo BAD > /root/bad.txt; echo BAD"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    wait_manifest_txn(HOME, 2)
    os.kill(proc.pid, signal.SIGKILL)
    proc.wait()
    md = manifest_dict(HOME)
    if md.get("txn_id") != "2":
        raise AssertionError(f"expected in-progress txn after kill: {md}")
    # The VM is paused and Firecracker is alive; next recluse command recovers.
    rc, out, err = recluse(
        "run",
        "echo 3 > /proc/sys/vm/drop_caches; echo recovered; "
        'echo "A=$(cat /root/a.txt)"; '
        'echo "BAD=$(test -f /root/bad.txt && echo present || echo absent)"',
    )
    if rc != 0:
        raise AssertionError(f"recovery run failed rc={rc} err={err!r}")
    if "recovered an interrupted checkpoint" not in err:
        raise AssertionError(f"recovery notice missing: err={err!r}")
    kv = kv_lines(out)
    if kv.get("A") != "A" or kv.get("BAD") != "absent":
        raise AssertionError(f"unexpected state after CLI kill: {out!r}")
    h = wait_ready(2)
    ids = [c["id"] for c in h["checkpoints"]]
    if 2 in ids or ids != [1, 3]:
        raise AssertionError(f"history after recovery unexpected: {ids}")
    if not h["vm_running"] or h["txn_id"] != 0:
        raise AssertionError(f"manifest state after recovery unexpected: {h}")
    if not h["checkpoints"][-1].get("full"):
        raise AssertionError(f"checkpoint after recovered txn was not Full: {h['checkpoints']}")
    rc, out, err = recluse("undo", "1")
    if rc != 0 or "undone 1 checkpoint" not in out:
        raise AssertionError(f"undo after CLI-kill recovery failed: rc={rc} out={out!r} err={err!r}")
    rc, out, err = recluse(
        "run",
        "echo 3 > /proc/sys/vm/drop_caches; "
        'echo "A=$(cat /root/a.txt)"; '
        'echo "BAD=$(test -f /root/bad.txt && echo present || echo absent)"',
    )
    if rc != 0:
        raise AssertionError(f"verify after recovery undo failed: rc={rc} err={err!r}")
    kv = kv_lines(out)
    if kv.get("A") != "A" or kv.get("BAD") != "absent":
        raise AssertionError(f"state wrong after recovery undo: {out!r}")


# ---------------------------------------------------------------------------
# Test 7: kill Firecracker mid-checkpoint
# ---------------------------------------------------------------------------

def test_kill_firecracker_mid_checkpoint():
    fresh_sandbox()
    init = (
        COUNTER_PY
        + "\necho good > /root/keep.txt\n"
        + 'sleep 0.1\necho "INIT $(cat /root/counter.json)"'
    )
    rc, out, err = recluse("run", init)
    if rc != 0:
        raise AssertionError(f"init failed: {err!r}")
    m = re.search(r"INIT (\{.*?\})", out)
    if not m:
        raise AssertionError(f"init output unexpected: {out!r}")
    init_counter = json.loads(m.group(1))
    rc, out, err = recluse(
        "run",
        "echo marker > /root/marker.txt; sleep 0.8; "
        'echo "MARKER $(cat /root/counter.json)"',
    )
    if rc != 0:
        raise AssertionError(f"marker run failed: {err!r}")
    m = re.search(r"MARKER (\{.*?\})", out)
    if not m:
        raise AssertionError(f"marker output unexpected: {out!r}")
    after_marker = json.loads(m.group(1))
    wait_ready(2)
    md = manifest_dict(HOME)
    fc_pid = int(md["fc_pid"])

    env = os.environ.copy()
    env["RECLUSE_TEST_HOOK"] = "checkpoint_pause"
    env["RECLUSE_TEST_HOOK_SLEEP_MS"] = "4000"
    proc = subprocess.Popen(
        [RECLUSE, "run", "echo BAD > /root/bad.txt"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    wait_manifest_txn(HOME, 3)
    os.kill(fc_pid, signal.SIGKILL)
    out, err = proc.communicate(timeout=20)
    if proc.returncode == 0:
        raise AssertionError(f"hooked run should fail after Firecracker kill: out={out!r} err={err!r}")
    msg = out + err
    if "Firecracker is no longer running" not in msg or "checkpoints are intact" not in msg:
        raise AssertionError(f"unclear error after Firecracker kill: {msg!r}")

    rc, out, err = recluse("run", "echo should-fail")
    if rc == 0 or "sandbox VM is not running" not in (out + err):
        raise AssertionError(f"run on dead VM not rejected clearly: rc={rc} out={out!r} err={err!r}")
    h = history_json()
    if h["vm_running"] or [c["id"] for c in h["checkpoints"]] != [1, 2]:
        raise AssertionError(f"history on dead VM unexpected: {h}")
    if any(c["status"] != "ready" for c in h["checkpoints"]):
        raise AssertionError(f"checkpoints not intact: {h}")

    rc, out, err = recluse("undo")
    if rc != 0 or "undone 1 checkpoint" not in out or "restored state before" not in out:
        raise AssertionError(f"undo on dead VM failed: rc={rc} out={out!r} err={err!r}")
    verify = (
        "echo 3 > /proc/sys/vm/drop_caches\n"
        'echo "KEEP=$(cat /root/keep.txt)"\n'
        'echo "MARKER=$(test -f /root/marker.txt && echo present || echo absent)"\n'
        'echo "BAD=$(test -f /root/bad.txt && echo present || echo absent)"\n'
        'echo "C1=$(cat /root/counter.json)"\n'
        "sleep 0.2\n"
        'echo "C2=$(cat /root/counter.json)"\n'
        "PID=$(python3 -c \"import json;print(json.load(open('/root/counter.json'))['pid'])\")\n"
        'echo "PS=$(ps -p $PID -o comm= 2>/dev/null || echo NOPROC)"'
    )
    rc, out, err = recluse("run", verify)
    if rc != 0:
        raise AssertionError(f"verify after undo failed: rc={rc} err={err!r}")
    kv = kv_lines(out)
    c1 = json.loads(kv["C1"])
    c2 = json.loads(kv["C2"])
    if kv.get("KEEP") != "good" or kv.get("MARKER") != "absent" or kv.get("BAD") != "absent":
        raise AssertionError(f"files not restored: {kv}")
    if c1["pid"] != init_counter["pid"] or kv.get("PS") != "python3":
        raise AssertionError(f"process not restored: init={init_counter} now={c1} PS={kv.get('PS')}")
    if not (c1["i"] < after_marker["i"] - 15) or c2["i"] <= c1["i"]:
        raise AssertionError(
            f"counter not rolled back/running: init={init_counter} marker={after_marker} c1={c1} c2={c2}"
        )


TESTS = [
    ("repeat_20", test_repeat_20),
    ("undo_3", test_undo3),
    ("quick_runs_overlapping_merge", test_quick_runs),
    ("undo_no_history", test_no_history),
    ("full_disk", test_full_disk),
    ("kill_recluse_cli_mid_checkpoint", test_kill_cli_mid_checkpoint),
    ("kill_firecracker_mid_checkpoint", test_kill_firecracker_mid_checkpoint),
]


def main():
    selected = sys.argv[1:]
    results = []
    baseline = system_snapshot()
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
                check_no_leaks(baseline)
            except AssertionError as e:
                ok = False
                msg = str(e)
        results.append((name, ok, time.time() - t0, msg))
        print(f"{'PASS' if ok else 'FAIL'} {name} ({time.time() - t0:.1f}s)" + (f": {msg}" if msg else ""), flush=True)
    failed = [r for r in results if not r[1]]
    print("\n=== summary ===")
    for name, ok, dur, msg in results:
        print(f"{'PASS' if ok else 'FAIL'}  {name:<34} {dur:6.1f}s" + (f"  {msg}" if msg else ""))
    print(f"{len(results) - len(failed)}/{len(results)} tests passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
