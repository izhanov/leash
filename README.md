# leash

eBPF sensor that watches what AI agents do on a Linux host: the processes they
spawn, the files they touch, the connections they open, and the LLM calls behind
those actions.

Status: early development. See [docs/PLAN.md](docs/PLAN.md).

## Development

eBPF needs Linux. On macOS, use the Lima VMs:

```sh
limactl start --name=leash-dev deploy/lima/leash-dev.yaml   # Ubuntu 24.04, kernel 6.8
limactl start --name=leash-515 deploy/lima/leash-515.yaml   # Ubuntu 22.04, kernel 5.15

make vm-generate            # regenerate BPF objects and protobuf code (leash-dev only)
make build                  # cross-compile bin/leashd and bin/leash for linux
make vm-vmtest VM=leash-515 # run all tests as root on kernel 5.15
```
