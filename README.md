<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.png">
    <img src="assets/banner-light.png" alt="Recluse. Run your agents and CI, on your own compute." width="100%">
  </picture>
</p>

# Recluse

**Run your agents and CI, on your own compute.**

Today Recluse runs one sandbox on one Linux machine. CI, several machines and Mac are planned.

Recluse is open-source, self-hosted sandbox software for agents and CI. It runs
a Linux microVM with Firecracker on your own Linux host, so commands run away
from your main machine. Before each command sent through `recluse run`, it
checkpoints the guest's disk and memory. `recluse undo` restores both: files go
back to their earlier contents, and background processes continue from the
checkpoint with their old PIDs and in-memory state.

This is early software. It works, but it is a first public release. See
[Not ready yet](#not-ready-yet) before using it for anything important.

## Install and try it

You need an x86_64 Linux host with KVM (`/dev/kvm`) and root access. Rust and
Python 3 are needed on the host; `scripts/setup.sh` installs the other
dependencies when they are missing.

No package is published on npm, crates.io or PyPI; build it from source:

```sh
git clone https://github.com/koryei/Recluse.git
cd Recluse
sudo bash scripts/demo.sh
```

`scripts/demo.sh` downloads the pinned Firecracker v1.19.0 release, kernel and
Ubuntu 24.04 guest image, verifies their SHA-256 hashes, builds the guest image
and the Rust binary under `/opt/recluse`, and runs the acceptance tests.

After setup, use it by hand:

```sh
sudo recluse create
sudo recluse run 'echo hello > /root/hello.txt; echo "pid $$"'
sudo recluse run 'rm /root/hello.txt; echo clobbered'
sudo recluse history
sudo recluse undo
sudo recluse run 'cat /root/hello.txt'
sudo recluse rm
```

### Commands

| Command | What it does |
| --- | --- |
| `recluse create` | Create sandbox `default`: a 512 MiB / 2 vCPU Firecracker VM with a 2 GiB disk, and save its base snapshot. |
| `recluse run <command>` | Checkpoint the sandbox, then run `<command>` with `bash` in the guest and print its output. Exits with the command's exit code. If the checkpoint fails, the command is not run. |
| `recluse history [--json]` | List checkpoints that are still available to undo, with their status, pause time, sizes and the command each checkpoint is the state before. |
| `recluse undo [n]` | Restore the sandbox to the state before the command run `n` checkpoints ago (default 1). Files and running processes are restored. Old checkpoints are dropped; there is no redo. |
| `recluse rm` | Stop the VM, remove devices and mounts, and delete the sandbox and its checkpoints. |

Configuration is through environment variables:

- `RECLUSE_HOME`: state directory, default `/var/lib/recluse`.
- `RECLUSE_ASSETS`: guest image and Firecracker binaries, default `/opt/recluse`.
- `RECLUSE_RUN_TIMEOUT_SECS`: guest command timeout in seconds, default 300.

## How undo works

- **Memory:** each checkpoint pauses the VM briefly and takes a Firecracker
  `Diff` memory snapshot with dirty-page tracking. A detached background
  finalizer rebases that diff onto the previous cumulative memory image using
  Firecracker's `snapshot-editor`, so the next checkpoint stays small and the
  merge overlaps the next command. If anything fails after a diff snapshot, the
  next checkpoint falls back to a full memory snapshot.
- **Disk:** the guest disk is a device-mapper thin volume over two sparse files
  on plain ext4, with `error_if_no_space` so a full pool fails writes clearly.
  Each checkpoint is a cheap thin snapshot; undo switches back to an earlier
  thin volume.
- **Restore:** `recluse undo` creates a snapshot of the requested disk volume,
  loads the matching memory image and VM state into a new Firecracker process,
  and points the sandbox at it. A manifest with file locks records each
  transaction and checkpoint as `pending`, `ready` or `failed`, so an
  interrupted checkpoint or undo can be cleaned up on the next command.
- **Isolation:** Firecracker runs under the official jailer as uid/gid 30001
  in its own cgroups with seccomp filtering. The guest has its own TAP device,
  outbound network is restricted to TCP 80/443 and DNS, and the host firewall
  blocks private and link-local destinations from the guest.

## Tests and benchmarks

Run these on a host where `scripts/setup.sh` has completed:

```sh
sudo python3 scripts/demo.py
sudo python3 scripts/fix_tests.py
sudo python3 scripts/jailer_net_tests.py
sudo python3 scripts/bench.py /tmp/recluse-bench.json
```

The tests exercise the real `recluse` binary end to end and check for leaked
processes, devices, mounts, cgroups and firewall rules. The benchmark measures
pause time, bytes written and rewind time. Earlier measurements were taken
inside nested virtual machines, which is slower and noisier than bare metal;
treat speed figures as rough, and measure on your own host if it matters.

## Not ready yet

- Early software. Interfaces, the manifest format and behavior can change.
- x86_64 Linux with KVM only.
- Setup needs root, because it uses device-mapper, loop devices, network setup
  and the jailer.
- One sandbox per state directory (`RECLUSE_HOME`).
- Outbound network is limited to web ports 80 and 443, plus DNS.
- A command run inside the sandbox by an agent is not yet checkpointed unless
  it is sent through `recluse run`.
- Not yet adversarially security-reviewed. Do not run code you do not trust in
  it.

Starter issues for contributors are listed in the
[issue tracker](https://github.com/koryei/Recluse/issues). See
[CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
