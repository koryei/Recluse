#!/usr/bin/env python3
"""Measure checkpoint pause, bytes written, and rewind time for `recluse`.

Run on a Linux host with /dev/kvm after scripts/setup.sh (as root):
    python3 scripts/bench.py [output.json]

For each typical command (file edits, test run, 32 MiB tmpfs write) it runs
BENCH_ROUNDS rounds and records, from `recluse history --json`:
  - pause: guest pause time in ms (pause -> diff snapshot -> dm-thin snapshot -> resume)
  - bytes: allocated diff memory snapshot + vmstate + dm-thin disk change
For rewind it runs BENCH_REWIND_ROUNDS rounds of: `recluse run <wreck>` then
`recluse undo`, checking files and a running process come back each time.
Reports median and worst (max).
"""
import json
import os
import re
import statistics
import subprocess
import sys
import time

RECLUSE = os.environ.get("RECLUSE_BIN") or "/opt/recluse/bin/recluse"
OUT = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("RECLUSE_BENCH_OUT", "/tmp/recluse-bench.json")
ROUNDS = int(os.environ.get("BENCH_ROUNDS", "10"))
REWIND_ROUNDS = int(os.environ.get("BENCH_REWIND_ROUNDS", "10"))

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

SCENARIOS = {
    "file_edits": r"""cd /root/project && python3 - <<'PY'
import os
n = int(open('/tmp/edit_round').read()) + 1 if os.path.exists('/tmp/edit_round') else 1
open('/tmp/edit_round','w').write(str(n))
s = open('app.py').read()
if '\n# edit' in s: s = s.split('\n# edit')[0]
open('app.py','w').write(s + f'\n# edit {n}: ' + 'x'*2000 + '\n')
for i in range(8):
    open(f'notes_{i}.md','w').write((f'round {n} line {i} ' + 'abc '*20 + '\n')*200)
open('tmp_generated.txt','w').write('temp data '*5000)
for i in range(2):
    open(f'cache_{i}.json','w').write('[' + ','.join(['%d'%j for j in range(2000)]) + ']')
print('edited', n)
PY""",
    "test_run": r"""cd /root/project && python3 -m unittest -q 2>&1 | tail -2; echo "rc=${PIPESTATUS[0]}"; python3 -c "import hashlib; print(hashlib.sha256(open('data.bin','rb').read()).hexdigest()[:12])" """,
    "tmpfs_write_32m": r"""python3 -c "open('/dev/shm/benchpad','wb').write(b'x'*(32*1024*1024))"; echo wrote-32m""",
}


def recluse(*args, timeout=300):
    p = subprocess.run([RECLUSE, *args], capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def history():
    rc, out, err = recluse("history", "--json")
    if rc != 0:
        raise RuntimeError(f"history failed: {err.strip()}")
    return json.loads(out)


def wait_ready(timeout=30.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        h = history()
        if all(c["status"] == "ready" for c in h["checkpoints"]) and h["txn_id"] == 0:
            return h
        time.sleep(0.02)
    raise RuntimeError(f"timed out waiting for finalizer: {history()}")


def kv_lines(text):
    out = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def stats(xs):
    return {
        "n": len(xs),
        "median": statistics.median(xs),
        "worst": max(xs),
        "min": min(xs),
    }


def run_scenarios():
    recluse("rm")
    rc, out, err = recluse("create")
    if rc != 0:
        raise RuntimeError(f"create failed: {err}")
    raw = []
    summary = {}
    for name, cmd in SCENARIOS.items():
        rows = []
        # Warm-up round (not measured): `recluse run` checkpoints the state left
        # by the previous command, so without this, measured round 1 of every
        # scenario would attribute the previous scenario's dirty pages to it.
        wait_ready()
        rc, out, err = recluse("run", cmd)
        if rc != 0:
            raise RuntimeError(f"scenario {name} warmup failed rc={rc} out={out!r} err={err!r}")
        for r in range(1, ROUNDS + 1):
            wait_ready()
            t0 = time.perf_counter()
            rc, out, err = recluse("run", cmd)
            wall_ms = (time.perf_counter() - t0) * 1000.0
            if rc != 0:
                raise RuntimeError(f"scenario {name} round {r} failed rc={rc} out={out!r} err={err!r}")
            h = history()
            cp = h["checkpoints"][-1]
            row = {
                "scenario": name,
                "round": r,
                "pause_ms": cp["pause_ms"],
                "mem_bytes": cp["mem_bytes"],
                "disk_bytes": cp["disk_bytes"],
                "written_bytes": cp["mem_bytes"] + cp["disk_bytes"],
                "run_wall_ms": wall_ms,
            }
            rows.append(row)
            raw.append({"kind": "checkpoint", **row})
        summary[name] = {
            "rounds": ROUNDS,
            "pause_ms": stats([x["pause_ms"] for x in rows]),
            "mem_bytes": stats([x["mem_bytes"] for x in rows]),
            "disk_bytes": stats([x["disk_bytes"] for x in rows]),
            "written_bytes": stats([x["written_bytes"] for x in rows]),
            "run_wall_ms": stats([x["run_wall_ms"] for x in rows]),
        }
        s = summary[name]
        print(
            f"scenario {name:<16} rounds={ROUNDS} (plus 1 warmup)  "
            f"pause median={s['pause_ms']['median']:6.1f} ms worst={s['pause_ms']['worst']:6.1f} ms  "
            f"written median={s['written_bytes']['median']/1e6:6.2f} MB worst={s['written_bytes']['worst']/1e6:6.2f} MB",
            flush=True,
        )
    return summary, raw


def run_rewind():
    recluse("rm")
    rc, out, err = recluse("create")
    if rc != 0:
        raise RuntimeError(f"create failed: {err}")
    init = (
        COUNTER_PY
        + "\necho good > /root/rewind_keep.txt\n"
        + "echo v1 > /root/rewind_app.txt\n"
        + "rm -f /root/rewind_mut.txt\n"
        + 'echo "INIT $(cat /root/counter.json)"'
    )
    rc, out, err = recluse("run", init)
    if rc != 0:
        raise RuntimeError(f"rewind init failed: {err}")
    m = re.search(r"INIT (\{.*?\})", out)
    if not m:
        raise RuntimeError(f"rewind init output unexpected: {out!r}")
    init_counter = json.loads(m.group(1))
    wait_ready()

    rows = []
    for it in range(1, REWIND_ROUNDS + 1):
        wreck = (
            "rm -f /root/rewind_mut.txt\n"
            "echo wrecked > /root/rewind_keep.txt\n"
            "rm -f /root/rewind_app.txt\n"
            "echo mut > /root/rewind_mut.txt\n"
            "sleep 0.6\n"
            'echo "M $(cat /root/counter.json)"'
        )
        rc, out, err = recluse("run", wreck)
        if rc != 0:
            raise RuntimeError(f"rewind round {it}: wreck failed: {err}")
        m = re.search(r"M (\{.*?\})", out)
        if not m:
            raise RuntimeError(f"rewind round {it}: wreck output unexpected {out!r}")
        mut_counter = json.loads(m.group(1))

        t0 = time.perf_counter()
        rc, uout, uerr = recluse("undo")
        undo_wall_ms = (time.perf_counter() - t0) * 1000.0
        if rc != 0 or "undone 1 checkpoint" not in uout:
            raise RuntimeError(f"rewind round {it}: undo failed rc={rc} out={uout!r} err={uerr!r}")
        rm = re.search(r"\(restore (\d+) ms\)", uout)
        if not rm:
            raise RuntimeError(f"rewind round {it}: no restore time in undo output: {uout!r}")
        restore_ms = float(rm.group(1))

        verify = (
            "echo 3 > /proc/sys/vm/drop_caches\n"
            'echo "KEEP=$(cat /root/rewind_keep.txt)"\n'
            'echo "APP=$(cat /root/rewind_app.txt)"\n'
            'echo "MUT=$(test -f /root/rewind_mut.txt && echo present || echo absent)"\n'
            'echo "C1=$(cat /root/counter.json)"\n'
            "sleep 0.2\n"
            'echo "C2=$(cat /root/counter.json)"\n'
            "PID=$(python3 -c \"import json;print(json.load(open('/root/counter.json'))['pid'])\")\n"
            'echo "PS=$(ps -p $PID -o comm= 2>/dev/null || echo NOPROC)"'
        )
        rc, vout, verr = recluse("run", verify)
        if rc != 0:
            raise RuntimeError(f"rewind round {it}: verify failed: {verr}")
        kv = kv_lines(vout)
        c1 = json.loads(kv["C1"])
        c2 = json.loads(kv["C2"])
        ok = (
            kv.get("KEEP") == "good"
            and kv.get("APP") == "v1"
            and kv.get("MUT") == "absent"
            and kv.get("PS") == "python3"
            and c1["pid"] == init_counter["pid"]
            and c2["pid"] == init_counter["pid"]
            and c1["i"] < mut_counter["i"] - 10
            and c2["i"] > c1["i"]
        )
        if not ok:
            raise RuntimeError(
                f"rewind round {it}: verification failed: init={init_counter} mut={mut_counter} "
                f"c1={c1} c2={c2} kv={kv}"
            )
        row = {
            "iter": it,
            "restore_ms": restore_ms,
            "undo_wall_ms": undo_wall_ms,
            "wreck_counter": mut_counter["i"],
            "restored_counter": c1["i"],
        }
        rows.append(row)
        wait_ready()
        print(
            f"  rewind {it:2d}/{REWIND_ROUNDS} restore={restore_ms:.0f}ms undo_wall={undo_wall_ms:.0f}ms "
            f"counter {mut_counter['i']}->{c1['i']} pid={c1['pid']}",
            flush=True,
        )
    summary = {
        "rounds": REWIND_ROUNDS,
        "restore_ms": stats([x["restore_ms"] for x in rows]),
        "undo_wall_ms": stats([x["undo_wall_ms"] for x in rows]),
    }
    print(
        f"rewind rounds={REWIND_ROUNDS}  restore median={summary['restore_ms']['median']:.1f} ms "
        f"worst={summary['restore_ms']['worst']:.1f} ms  "
        f"undo wall median={summary['undo_wall_ms']['median']:.1f} ms worst={summary['undo_wall_ms']['worst']:.1f} ms",
        flush=True,
    )
    return summary, rows


def main():
    print(f"bench: rounds={ROUNDS} rewind_rounds={REWIND_ROUNDS} recluse={RECLUSE}", flush=True)
    scen_summary, scen_raw = run_scenarios()
    rewind_summary, rewind_raw = run_rewind()
    recluse("rm")
    out = {
        "generated_unix_ms": int(time.time() * 1000),
        "rounds": ROUNDS,
        "rewind_rounds": REWIND_ROUNDS,
        "scenarios": scen_summary,
        "rewind": rewind_summary,
        "raw": {"checkpoints": scen_raw, "rewinds": rewind_raw},
    }
    with open(OUT, "w") as f:
        json.dump(out, f, indent=2)
    print(f"wrote {OUT}", flush=True)


if __name__ == "__main__":
    main()
