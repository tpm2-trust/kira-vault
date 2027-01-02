# Building, testing, installing

The Makefile's targets. A release build always builds the pinned core (the
submodule `kira/`, `GOWORK=off`), never a `go.work` around the checkout.

## Build

```
git clone --recurse-submodules ...   # or: git submodule update --init --recursive
make build              # ./kira-vault, no cgo, the pinned core (GOWORK=off)
make test               # unit tests, no TPM
make test-integration   # with swtpm
sudo make install       # /usr/bin and the systemd unit
make container          # the image, the release binary alone (podman or docker)
make test-container     # it builds, locks its memory; with VAULT_TEST_TPM=1 and a TPM, is made
sudo make install-container   # the Quadlet for podman, with this host's tss group
```
