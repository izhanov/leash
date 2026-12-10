# leash

eBPF sensor that watches what AI agents do on a Linux host: the processes they
spawn, the files they touch, the connections they open, and the LLM calls behind
those actions.

Status: early development. See [docs/PLAN.md](docs/PLAN.md).

## Development

eBPF needs Linux. On macOS, run what needs it in a container, on the kernel
of the Docker VM (Docker Desktop, OrbStack, Colima):

```sh
make docker-generate  # regenerate BPF objects and protobuf code, with the clang of CI
make docker-test      # run all tests as root, the BPF ones included
make build            # cross-compile bin/leashd for linux
```

Any Makefile target runs this way as `make docker-<target>`.

## Protecting leash itself

`--protect` is on by default. It keeps the processes of agent sessions,
root included, from undoing leash:

- reading or changing its own files: the pins in `--pin`, the rules file
  of `--policy`, the key of `--cloud-key-file`, `/etc/leash` and the leashd
  binary;
- `bpf(2)`: loading programs, reading or changing maps and links;
- signals to leashd;
- ptrace and `/proc/<pid>/mem` of processes outside their own session;
- raw disks and the memory of the machine (`/dev/mem`, `/dev/kmem`,
  `/dev/port`), which go past every rule on files;
- unmounting bpffs, loading kernel modules and kexec images.

Only agent sessions are held back: an admin on the host, or whoever can
exec into the leashd pod, is not. With BPF LSM the attempt fails with
`EPERM`. Without it only the file rules work, and by killing the process
after the fact; `bpf(2)`, signals and raw disks are not stopped, and
leashd says so in its log at start. `--protect=false` turns all of it off.

To check it on a host, run the `leash-protect-check` skill in Claude Code
there: the session is an agent session, and the skill tries each of these
and reports what was stopped.

## Linux (systemd)

To ship a self-contained bundle (static Linux binary, systemd unit, config
template, and installer):

```sh
make bundle GOARCH=amd64   # or GOARCH=arm64
```

Copy the archive from `dist/` to the target Linux host, unpack it, and run:

```sh
tar -xzf leashd-*-linux-*.tar.gz
cd leashd-*-linux-*
sudo ./install.sh
```

This installs `/usr/local/bin/leashd`, `/etc/systemd/system/leashd.service`,
and `/etc/leash/leashd.env`, then enables and starts the service. Because
`leashd` implements `sd_notify`, `systemctl start leashd` waits until the BPF
hooks and rules are loaded.

Configure flags as `LEASH_<FLAG>` variables in `/etc/leash/leashd.env` (see
[deploy/systemd/leashd.env](deploy/systemd/leashd.env) and `leashd --help`).
For a collector, put the ingest key in `/etc/leash/key` (`chmod 600`) and set
`LEASH_CLOUD`, then restart:

```sh
sudo systemctl restart leashd
sudo systemctl status leashd
journalctl -u leashd -f
```

The host needs kernel BTF (`/sys/kernel/btf/vmlinux`) and bpffs mounted at
`/sys/fs/bpf`. As in Kubernetes, hooks and rules stay pinned in
`/sys/fs/bpf/leash` across restarts so updates leave no gap. To remove leashd
and detach all hooks cleanly:

```sh
sudo ./install.sh --uninstall
```

(Or manually: `sudo systemctl disable --now leashd && sudo leashd unpin`.)

## Kubernetes

leashd runs as a DaemonSet: one privileged pod per node, with the host's
pids, watches every process on the node, the agents in other pods included.
[deploy/k8s/daemonset.yaml](deploy/k8s/daemonset.yaml) says what the pod
takes from the node and why.

Build the image and push it to a registry the cluster pulls from:

```sh
make image IMAGE=registry.example.com/leashd:v0.1.0 PLATFORM=linux/amd64
docker push registry.example.com/leashd:v0.1.0
```

Set it in the manifests and apply:

```sh
cd deploy/k8s
kustomize edit set image leashd=registry.example.com/leashd:v0.1.0
kubectl apply -k .
kubectl -n leash logs ds/leashd
```

Settings are the flags as environment variables, `LEASH_<FLAG>`: see
`leashd --help` and the `env` of the DaemonSet. To send sessions to a
collector, set `LEASH_CLOUD` and put the ingest key in a Secret:

```sh
kubectl -n leash create secret generic leash-key --from-file=key=./key
```

The nodes need kernel BTF (`/sys/kernel/btf/vmlinux`) and bpffs mounted at
`/sys/fs/bpf`. Rules fail the call with `EPERM` only where BPF LSM is on
(`bpf` in `/sys/kernel/security/lsm`); elsewhere they kill the process.

The hooks and rules are pinned in `/sys/fs/bpf/leash` on the node and stay
there when the pod stops, so a restart or an update leaves no gap. Deleting
the DaemonSet does not remove them: after it, run `leashd unpin` on each
node, for example from a privileged debug pod with `/sys/fs/bpf` mounted.

Rule paths resolve in the leashd container, so for now they cover files of
the node and of leashd, not those inside other pods' containers.

## API Contracts & Custom Collector / Admin UI

All integration contracts live in [api/v1/](api/v1/README.md):

- [api/v1/ingest.proto](api/v1/ingest.proto) — gRPC contract between `leashd` and any collector/admin backend (`Push`, `GetPolicy`).
- [api/v1/event.schema.json](api/v1/event.schema.json) — JSON Schema for `leashd` JSONL events on `stdout`.
- [api/v1/policy.schema.json](api/v1/policy.schema.json) — JSON Schema for local `policy.yaml` files.
