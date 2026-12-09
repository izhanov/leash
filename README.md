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
