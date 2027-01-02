# kira-vault

kira-vault is a small network service that holds one part of a disk's encryption key
and hands it out only to a machine that proves it booted as expected. A machine
protected by [kira](https://github.com/tpm2-trust/kira) asks the vault at boot; the
vault checks a fresh, signed statement from the machine's **TPM** (the Trusted
Platform Module, the security chip on the mainboard) about what was booted - a
*TPM quote* - and only then releases its part, over TLS.

What this gives you on top of a key kept in the machine alone:

- a stolen machine can be **revoked**: it no longer unlocks, even if it boots normally;
- a machine carried away from the network that reaches the vault does not unlock;
- optionally, an **operator approves** each unlock, and may add a secret of their own
  (a *pepper*) that no machine stores.

It is for people who run kira on servers or workstations and want unattended but
revocable disk unlocking. The vault never sees the key itself and cannot open a disk.

## How it fits

kira-vault is one part of [tpm2-trust](https://github.com/tpm2-trust): the machine's
side is [kira](https://github.com/tpm2-trust/kira); both speak the protocol in kira's
core (`kira/core/vaultproto`), pinned here as the git submodule `kira/`.

```mermaid
flowchart LR
  M["machine with kira<br/>(its boot image)"] -->|"TPM quote, over TLS"| V["kira-vault<br/>(a TPM of its own)"]
  V -->|"its key part, wrapped for that machine's TPM"| M
  O["operator (optional)"] -->|"approve, pepper"| V
```

## Status

Experimental. Arch Linux and Debian. The design, its threats and its known limits are
in kira's [docs/VAULT.md](https://github.com/tpm2-trust/kira/blob/dev/docs/VAULT.md).

## Requirements

- A Linux host for the vault with a **TPM 2.0**, Secure Boot on, and its state
  directory (`/var/lib/kira-vault`) on an encrypted volume measured into PCR 15
  (a PCR is a TPM register that records what was booted).
- Go 1.26 to build; `swtpm` for the integration tests; podman or docker for the container.
- TCP 8443 reachable from the machines (8444 for the optional operator interface).
- The machines run [kira](https://github.com/tpm2-trust/kira) with network in their boot image.

## Install

```
git clone --recurse-submodules https://github.com/tpm2-trust/kira-vault.git
cd kira-vault
make build              # ./kira-vault, static, built from the pinned core
sudo make install       # /usr/bin/kira-vault and the systemd unit
```

Or as a container (podman, Quadlet): `make container` and `sudo make install-container`.
All targets: [docs/BUILD.md](docs/BUILD.md).

## Quick start

On the vault host, as root:

```
kira-vault control                                  # the guided control panel; or by hand:
kira-vault init --url https://vault.example:8443    # asks the approval PIN twice, shows the backup
systemctl enable --now kira-vault
kira-vault token create --name db-03                # prints the exact command for the machine
kira-vault tls root > vault-ca.pem                  # the vault's TLS root, no secret: copy it to the machine
```

On the machine, run the line `token create` printed, for example:

```
kira luks enrol /dev/sda2 --password tpm --salt vault --url … --pin … --token … --ca vault-ca.pem
```

Then rebuild the machine's boot image; the next boot unlocks through the vault.
More commands (requests, approvals, revocation, restore, the operator interface):
[docs/USAGE.md](docs/USAGE.md). `kira-vault help` lists every command.

## Security notes

- **Write down the backup** `init` shows once, and keep it offline: it is the vault's
  only recovery secret if its TPM is lost (`kira-vault init --restore`).
- The vault's records are encrypted under a key in its own TPM that works only in the
  vault's approved boot state; a copy of its disk opens nothing. After a firmware or
  Secure Boot update, run `kira-vault approve` (asks the approval PIN).
- The vault refuses every machine whose Secure Boot is not on.
- A pepper passes through the running vault's memory at each approval; the operator
  interface has no roles. All known limits: kira's
  [docs/VAULT.md §13](https://github.com/tpm2-trust/kira/blob/dev/docs/VAULT.md#13-known-limits).

## Documentation

- [docs/DESIGN.md](docs/DESIGN.md) - what the vault keeps, how it releases it, its TLS keys, where the full design is
- [docs/USAGE.md](docs/USAGE.md) - the commands in short, the operator REST interface, the one-time keyboard
- [docs/BUILD.md](docs/BUILD.md) - the Makefile: build, tests, install, container
- kira's [docs/VAULT.md](https://github.com/tpm2-trust/kira/blob/dev/docs/VAULT.md) - the full documentation: design, threat model, protocol, setup of both sides, recovery, tests

## Testing and contributing

`make test` (unit tests), `make test-integration` (swtpm), `make test-container`;
the end-to-end vault scenarios run in kira's `tools/vmtest.py`
([docs/BUILD.md](docs/BUILD.md), kira's docs/VAULT.md §11).

## License

No license file in this repository yet.
