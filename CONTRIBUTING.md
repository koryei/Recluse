# Contributing to recluse

Thanks for helping. This project is early, so small, focused changes with
tests are easiest to review.

## Development setup

You need an x86_64 Linux host with `/dev/kvm` and root access. From the
repository root:

```sh
sudo bash scripts/setup.sh
```

This installs the pinned Firecracker binaries and guest image under
`/opt/recluse` and builds the `recluse` binary. Re-run it after changing
`guest/` or `src/`.

## Tests

The test suites run as root after setup:

```sh
sudo python3 scripts/demo.py
sudo python3 scripts/fix_tests.py
sudo python3 scripts/jailer_net_tests.py
```

They create and remove the `default` sandbox and check the host for leaked
processes, device-mapper devices, loop devices, mounts, cgroups and firewall
rules. `scripts/jailer_net_tests.py` needs outbound internet access from the
guest and access to the public npm registry and 1.1.1.1. `scripts/bench.py`
measures pause, bytes written and rewind time; run it when changing the
checkpoint path.

If you only change the Rust code, `cargo build --release --offline` should
succeed without external crates. Python scripts should run with the system
Python 3 and the standard library only.

## Pull requests

- Keep each pull request to one change or one related group of changes.
- Explain what you tested, including the commands above if relevant.
- Add or update a test when fixing a bug or changing behavior.
- Match the existing style in `src/main.rs` and `scripts/`.
- Do not commit secrets, tokens, logs from your own machines, or personal
  paths.
- By contributing, you agree that your contribution is licensed under
  Apache-2.0, the license in [LICENSE](LICENSE).

## Starter issues

The issue tracker has a few small, well-scoped starter issues. If you want to
work on one, comment on the issue first so we do not duplicate work. If you
have an idea that is not listed, open an issue and describe the problem and
the behavior you want before sending a large patch.
