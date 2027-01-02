# Using the vault

The commands of a vault's life, the operator interface and the one-time keyboard.
Every command in detail: kira's [docs/VAULT.md](https://github.com/tpm2-trust/kira/blob/dev/docs/VAULT.md) §6.6;
the control panel §6.7.

## In short

```
vault#    kira-vault control                                          # the guided way; or by hand:
vault#    kira-vault init --url https://vault.example:8443            # the PIN twice; write down the backup
vault#    systemctl enable --now kira-vault                           # and open TCP 8443
vault#    kira-vault token create --name db-03                        # prints the machine's command
vault#    kira-vault tls root > vault-ca.pem                          # the machines' and operators' copy, no secret
machine#  kira luks enrol /dev/sda2 --password tpm --salt vault --url … --pin … --token … --ca vault-ca.pem
vault#    kira-vault status | devices | requests | audit
vault#    kira-vault requests answer                                  # approve, deny or skip; asks a pepper
vault#    kira-vault approve                                          # after a firmware or Secure Boot update
vault#    kira-vault device revoke db-03                              # a machine reported stolen: for good
vault#    kira-vault init --restore                                   # the TPM lost: the backup into another
```

`kira-vault help` lists every command.

## The operator interface

The operator interface (off by default) lets operators approve releases
over the network, with the pepper of a device enrolled with one:

```
vault#    kira-vault config set operator-listen :8444    # serve stopped; or init --operator-listen :8444
vault#    kira-vault operator add alice                  # prints the bearer token once, and a curl example
anywhere$ curl --cacert vault-ca.pem -H "Authorization: Bearer $TOKEN" https://vault.example:8444/v1/requests
anywhere$ curl --cacert vault-ca.pem -H "Authorization: Bearer $TOKEN" \
            -d '{"pepper":"…"}' https://vault.example:8444/v1/requests/ID/approve
```

It serves `GET /v1/requests`, `POST /v1/requests/{id}/approve` (body `{}`
or `{"pepper":"…"}`), `POST /v1/requests/{id}/deny`, `GET /v1/devices` and
`GET /v1/devices/{id}`, nothing else, over TLS with the vault's own root
(`tls root`), which machines and operators verify the vault against.

## The one-time keyboard

A keyslot enrolled with `--keyboard-pepper` takes a pepper of the person's that no device keeps: with
every release the vault sends a seed for that boot, wrapped for the machine's TPM, and shows its
one-time keyboard layout, in `kira-vault requests` (a request in state `released`) and in
`layout` of `GET /v1/requests`, for 15 minutes, never in the audit. The person types the pepper at
the machine through it (kira's [docs/VAULT.md §12a](https://github.com/tpm2-trust/kira/blob/dev/docs/VAULT.md#12a-the-one-time-keyboard)).
