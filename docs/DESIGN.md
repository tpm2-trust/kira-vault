# Design in brief

What the vault keeps, how it decides to release it, and where its own keys are.
The full design, threat model and protocol are kira's
[docs/VAULT.md](https://github.com/tpm2-trust/kira/blob/dev/docs/VAULT.md).

## What the vault is

The vault of [kira](https://github.com/tpm2-trust/kira)'s keyslots with the vault's salt. Such
a keyslot's key is made from a password - held by the machine's TPM
(unattended) or typed at the machine - and a salt kept here, wrapped so
that only that machine's TPM opens it. At boot the machine's initrd asks
for it, and the vault releases it only to a fresh TPM quote of a boot
state that the machine's own signing key approved - at once, or once an
operator approves, with a pepper if the keyslot was enrolled with one. Each
record is encrypted under a key derived from one master in this vault's TPM,
which works only under an approval of the vault's own boot state, signed in the
same TPM behind the approval PIN; the master's backup, shown once at `init`, is the
vault's only recovery secret.

## Where the documentation is

**The documentation is kira's
[docs/VAULT.md](https://github.com/tpm2-trust/kira/blob/dev/docs/VAULT.md)**: the design and
threat model, setting up both sides, the protocol, the release rules (§6.1),
keys at rest and their approval (§6.2), the admin interface, the state directory,
recovery (§6.5), the commands (§6.6), the control panel (§6.7) and the tests. The contract with kira is its core's Go
package `github.com/tpm2-trust/kira/core/vaultproto`; this module requires
the core module alone, pinned by the git submodule `kira/` (`replace`
to `./kira/core` in go.mod).

## TLS keys

No TLS private key is a file: the root's key - the pin's - follows from the master and
is in the vault's TPM beside it, and the leaf's key is made in memory at every start. A
copy or a backup of the state directory cannot play the vault, and a restore of the
master's backup keeps the pin (kira's `docs/VAULT.md`, §6.2).
