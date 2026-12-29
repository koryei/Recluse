#!/usr/bin/env python3
"""Run as root after setup.sh on a dedicated KVM host (replaces default sandbox)."""
import ipaddress
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

from fix_tests import (fresh_sandbox, manifest_dict, recluse, proc_starttime, sdir_for,
                       system_snapshot as base_snapshot, wait_ready)

CG = Path('/sys/fs/cgroup/recluse')
JAIL = Path(sdir_for()) / 'jail'
ADDR = 'ip -4 -o addr show dev eth0'


def host(*args):
    return subprocess.check_output(args, text=True, timeout=10)


def checked(*args, timeout=180):
    rc, out, err = recluse(*args, timeout=timeout)
    assert rc == 0, (args, rc, out, err)
    return out + err


def guest(cmd, timeout=180):
    return checked('run', cmd, timeout=timeout)


def undo(n):
    out = checked('undo', str(n))
    assert f'undone {n} checkpoint' in out, out


def taps():
    return {p.name for p in Path('/sys/class/net').glob('rt*')}


def system_snapshot():
    return dict(base_snapshot(), taps=taps(),
                groups={p.name for p in CG.glob('*') if p.is_dir()},
                chains={l for l in host('iptables', '-S').splitlines() if l.startswith('-N RECLUSE-')},
                mounts={l for l in Path('/proc/self/mountinfo').read_text().splitlines()
                        if '/jail/' in l.split()[4]})


def assert_no_leaks(before, groups, interfaces):
    deadline = time.monotonic() + 3
    while True:
        now = system_snapshot()
        extra = {k: set(v).difference(before[k]) for k, v in now.items()}
        extra['groups'].update(groups & now['groups'])
        extra['taps'].update(interfaces & now['taps'])
        leaks = {k: v for k, v in extra.items() if v}
        if JAIL.exists():
            leaks['jail'] = str(JAIL)
        if not leaks:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f'leftovers: {leaks}')
        time.sleep(.1)


def field(status, key):
    return next(line.split()[1:] for line in status.splitlines() if line.startswith(key + ':'))


def jailed(pid, groups):
    proc = Path('/proc') / pid
    status = (proc / 'status').read_text()
    assert field(status, 'Uid') == ['30001'] * 4, status
    assert field(status, 'Gid') == ['30001'] * 4, status
    assert field(status, 'CapEff') == ['0000000000000000'], status
    membership = (proc / 'cgroup').read_text()
    match = re.fullmatch(r'0::/recluse/([^/\s]+)\n?', membership)
    assert match, membership
    name = match[1]
    groups.add(name)
    cg = CG / name
    assert cg.is_dir()
    assert (cg / 'memory.max').read_text().strip() == '805306368'
    assert (cg / 'pids.max').read_text().strip() == '256'
    assert (cg / 'cpu.max').read_text().strip() == '200000 100000'
    assert pid in (cg / 'cgroup.procs').read_text().split()
    return proc, name


def jailer_containment(groups, interfaces):
    m = manifest_dict()
    pid = m['fc_pid']
    assert proc_starttime(pid) == int(m['fc_start']) and m['active_dev'], m
    proc, name = jailed(pid, groups)
    assert os.readlink(proc / 'exe') == '/firecracker'
    args = (proc / 'cmdline').read_bytes().split(b'\0')
    assert args[0] == b'/firecracker' and b'--api-sock' in args and b'/vm/fc.sock' in args, args
    root = proc / 'root'
    assert (root / 'firecracker.pid').samefile(JAIL / 'firecracker' / name / 'root/firecracker.pid')
    for path in ('opt', 'home', 'etc'):
        assert not (root / path).exists(), path
    for path in proc.glob('task/*/status'):
        status = path.read_text()
        if field(status, 'Seccomp') == ['2'] and int(field(status, 'Seccomp_filters')[0]) >= 1:
            break
    else:
        raise AssertionError('no filtered thread')
    assert 'jailed-ok' in guest('echo jailed-ok')
    guest('echo v1 > /root/j.txt; echo one')
    guest('echo v2 > /root/j.txt; echo two')
    wait_ready(3)
    old = manifest_dict()['fc_pid']
    undo(1)
    new = manifest_dict()['fc_pid']
    assert new != old
    jailed(new, groups)
    assert re.search(r'(?m)^v1$', guest('cat /root/j.txt'))


def network_outbound_npm_and_undo(groups, interfaces):
    out = guest(ADDR + '; ip route; cat /etc/resolv.conf')
    assert 'inet 172.31.' in out and 'default via 172.31.' in out and 'nameserver 1.1.1.1' in out, out
    out = guest('''set -e
mkdir /root/netproj
cd /root/netproj
cat >package.json <<'EOF'
{"name":"netproj","version":"1.0.0","private":true,"dependencies":{"is-number":"^7.0.0"},"scripts":{"test":"node --test"}}
EOF
cat >test.js <<'EOF'
const test = require('node:test');
const assert = require('node:assert');
const isNumber = require('is-number');
test('numbers', () => {
  assert.strictEqual(isNumber(5), true);
  assert.strictEqual(isNumber('x'), false);
});
EOF
echo project-ready''')
    assert 'project-ready' in out, out
    out = guest('cd /root/netproj && npm install --no-audit --no-fund && npm test && '
                'test -f node_modules/is-number/package.json && echo NODE_MODULES_PRESENT', 240)
    assert 'NODE_MODULES_PRESENT' in out and re.search(r'pass\s+1\b', out), out
    wait_ready(3)
    undo(1)
    out = guest('test -f /root/netproj/package.json && echo PKG=present; '
                'test -d /root/netproj/node_modules && echo NM=present || echo NM=absent')
    assert 'PKG=present' in out and 'NM=absent' in out, out


def guest_ip(out):
    match = re.search(r'inet (172\.31\.\d+\.\d+)/30\b', out)
    assert match, out
    addr = ipaddress.IPv4Address(match[1])
    assert addr in ipaddress.ip_network('172.31.0.0/16'), out
    assert int(addr) % 4 == 2, out  # Guest is the /30 network address plus two.
    return match[1]


def network_isolation(groups, interfaces):
    ip = guest_ip(guest(ADDR))
    subnet = ipaddress.ip_network(ip + '/30', strict=False)
    addresses = re.findall(r'inet ([\d.]+)/', host('ip', '-4', '-o', 'addr', 'show'))
    targets = [(a, 18080) for a in set(addresses) if not ipaddress.ip_address(a).is_loopback
               and ipaddress.ip_address(a) not in subnet]
    targets += [('192.168.122.1', 80),
                ('172.17.0.1', 80), ('169.254.169.254', 80), ('10.0.0.1', 443),
                ('172.16.0.1', 443), ('192.168.1.1', 443), ('100.64.0.1', 443), ('1.1.1.1', 22)]
    with tempfile.TemporaryDirectory() as empty:
        server = subprocess.Popen(['python3', '-m', 'http.server', '18080', '--bind', '0.0.0.0'],
                                  cwd=empty, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            time.sleep(.5)
            assert server.poll() is None, 'host listener failed'
            out = guest(f'''python3 - <<'PY'
import socket, concurrent.futures
def probe(target):
    with socket.socket() as s:
        s.settimeout(1.5)
        rc = s.connect_ex(target)
        return ('BLOCKED ' if rc else 'REACHED ') + '%s:%d' % target
with concurrent.futures.ThreadPoolExecutor(8) as recluse:
    for result in recluse.map(probe, {targets!r}):
        print(result)
PY''', 20)
            assert 'REACHED' not in out and out.count('BLOCKED ') == len(targets), out
        finally:
            server.terminate()
            server.wait(timeout=5)
    out = guest("curl -sS -m 10 -o /dev/null -w '%{http_code}' http://1.1.1.1/")
    assert re.search(r'\b[23]\d\d\b', out), out
    tap, = interfaces
    rules = host('iptables', '-S').splitlines()
    chains = [l.split()[1] for l in rules if l.startswith('-N RECLUSE-')]
    assert f'-A INPUT -i {tap} -j DROP' in rules, rules
    assert f'-A OUTPUT -o {tap} -j DROP' in rules, rules
    assert any(f'-A FORWARD -i {tap} -j {chain}' in rules
               and f'-A FORWARD -o {tap} -j {chain}' in rules
               and any(line.startswith(f'-A {chain} ') and f' -i {tap} ' in line for line in rules)
               for chain in chains), rules
    disable_ipv6 = Path(f'/proc/sys/net/ipv6/conf/{tap}/disable_ipv6')
    assert disable_ipv6.exists(), f'Missing IPv6 sysctl: {disable_ipv6}'
    assert disable_ipv6.read_text().strip() == '1', f'IPv6 enabled on {tap}'
    nat = host('iptables', '-t', 'nat', '-S')
    assert any(l.startswith('-A POSTROUTING ') and f' -s {ip}/32 ' in l and '-j MASQUERADE' in l
               for l in nat.splitlines()), nat
    out = guest('cd /root && (setsid python3 -m http.server 18081 --bind 0.0.0.0 >/dev/null 2>&1 </dev/null &); '
                'sleep 0.6; curl -fsS -m 2 -o /dev/null http://127.0.0.1:18081/ && echo guest-listening')
    assert 'guest-listening' in out, out
    p = subprocess.run(['curl', '--noproxy', '*', '-sS', '-m', '2', '-o', '/dev/null', f'http://{ip}:18081/'])
    assert p.returncode != 0, 'host reached guest'


CONNECTOR = r'''import os, socket, time
s = socket.create_connection(('1.1.1.1', 443), timeout=5)
s.settimeout(1.0)
with open('/root/conn.log', 'a', buffering=1) as log:
    print('CONNECTED', s.getsockname()[1], file=log)
    for n in range(480):
        print('TICK', n, file=log)
        if os.path.exists('/root/trigger'):
            try:
                s.sendall(b'\x00')
                result = 'data' if s.recv(1) else 'closed'
            except (TimeoutError, socket.timeout):
                result = 'timeout'
            except ConnectionResetError:
                result = 'reset'
            except OSError as e:
                result = 'error ' + type(e).__name__
            print('PROBE', result, file=log)
            break
        time.sleep(.5)
'''


def undo_with_live_connections(groups, interfaces):
    out = guest("cat >/root/conn.py <<'PY'\n" + CONNECTOR + 'PY\n' + ADDR + '\n'
                'setsid python3 /root/conn.py >/dev/null 2>&1 </dev/null & sleep 1; cat /root/conn.log')
    assert 'CONNECTED ' in out, out
    ip = guest_ip(out)
    guest('echo a')
    guest('echo b')
    wait_ready(3)
    ct = shutil.which('conntrack')
    assert ct is not None, 'conntrack is required to verify connection cleanup on undo'
    assert host(ct, '-L', '-s', ip).strip(), 'missing live connection'
    undo(2)
    entries = host(ct, '-L', '-s', ip)
    assert not entries.strip(), entries
    guest('touch /root/trigger')
    log = guest('sleep 2; cat /root/conn.log')
    assert re.search(r'TICK \d+\s+PROBE (timeout|closed|reset|error)', log) and 'PROBE data' not in log, log
    out = guest("curl -sS -m 10 -o /dev/null -w '%{http_code}' https://registry.npmjs.org/")
    assert '200' in out, out


TESTS = [jailer_containment, network_outbound_npm_and_undo, network_isolation, undo_with_live_connections]


def run_test(test):
    before = system_snapshot()
    groups, interfaces = set(), set()
    try:
        fresh_sandbox()
        interfaces.update(taps() - before['taps'])
        assert len(interfaces) == 1, interfaces
        test(groups, interfaces)
    finally:
        checked('rm')
        assert_no_leaks(before, groups, interfaces)


def main():
    if os.geteuid() != 0 or not __debug__:
        sys.exit('Run as root with Python assertions enabled')
    selected = [t for t in TESTS if not sys.argv[1:] or t.__name__ in sys.argv[1:]]
    passed = 0
    for test in selected:
        print(f'=== {test.__name__} ===', flush=True)
        try:
            run_test(test)
        except Exception as exc:
            print(f'FAIL {test.__name__}: {exc!r}', flush=True)
        else:
            passed += 1
            print(f'PASS {test.__name__}', flush=True)
    print(f'{passed}/{len(selected)} jailer/network tests passed')
    return 0 if selected and passed == len(selected) else 1


if __name__ == '__main__':
    sys.exit(main())
