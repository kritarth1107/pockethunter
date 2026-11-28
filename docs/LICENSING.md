# Issuing PocketHunter licences (vendor guide)

Release builds of PocketHunter check a signed licence file, `pockethunter.lic`. There are two kinds:

| | **Device licence** (recommended) | **Pen-drive licence** (older kits) |
|---|---|---|
| Bound to | the collector devices' built-in public keys | pen drives' volume serials |
| Collector runs when | a listed device is attached **and** answers a fresh challenge with its chip-held key | it runs from a listed pen drive |
| Analyzer imports | only collections **signed by a listed device** | any collection |
| Copying the files to another stick | useless: the copy cannot sign | works if the serial is cloned too, so weaker |

In both cases the **analyzer** needs a valid licence to **import new collections**; existing collections always open, so evidence
stays available for court.

Licences are JSON files signed with the vendor's **Ed25519 private key**. The matching public key is
[`license/public.key`](../license/public.key) and is built into release binaries (`ENFORCE_LICENSE=1 scripts/build.sh`). The device
firmware also carries this public key, to check `UNLOCK` tokens for system updates. Builds made from source without that flag do
not check licences.

## One-time setup

```sh
go run ./cmd/phlicense keygen -dir ~/.config/pockethunter
cp ~/.config/pockethunter/public.key license/public.key   # commit this
```

Keep `private.key` **secret and backed up offline**. Anyone with it can issue licences and unlock devices; losing it means you
cannot issue licences that existing releases accept.

## Device licence

1. Provision the device (firmware, keys, system image: [firmware/tools/PROVISIONING.md](../firmware/tools/PROVISIONING.md)), plug it
   into the vendor PC and read its identity. The command also checks that the device really holds the private key:
   ```sh
   go run ./cmd/phlicense device-info
   # device ID   3F9A0C11D2E4B758
   # key source  efuse
   # public key  04ab…(130 hex characters)
   ```
2. Issue one licence for all devices in the kit (36 months by default):
   ```sh
   go run ./cmd/phlicense issue -key ~/.config/pockethunter/private.key \
     -licensee "Bihar Police" -agency "Cyber Cell, Patna" -months 36 \
     -devices 04ab…,04cd…,… -out pockethunter.lic
   ```
   Prototype boards whose key is kept in software (`key source dev`) are only accepted with `-allow-dev-keys`. Never use it for
   field kits.
3. Put `pockethunter.lic` on each device's `PH-SYSTEM` partition: add it to the system image before writing it (`mcopy -i
   system.img pockethunter.lic ::/`), or include it in `phimage -stick`. Also put it next to the analyzer on the investigator PCs.

## Pen-drive licence

1. Format each pen drive (exFAT) and read its serial:
   ```sh
   go run ./cmd/phlicense drive-serial /media/$USER/PENDRIVE     # e.g. 1A2B-3C4D
   ```
   On Windows the same serial is shown by `vol E:`.
2. Issue the licence with `-drives 1A2B-3C4D,5E6F-7A8B,…` instead of `-devices`.
3. Copy it to the root of every pen drive in the kit and next to the analyzer.

`-drives ANY` issues a licence for any pen drive or boot stick (demos, internal testing). Keep such licences private.

## Check a licence

```sh
go run ./cmd/phlicense verify -pub license/public.key -lic pockethunter.lic [-drive 1A2B-3C4D]
```

## What is checked

| Check | Collector | Boot system | Analyzer |
|---|---|---|---|
| Signature matches the built-in public key | ✓ | ✓ | ✓ |
| Today is between issue and expiry date | ✓ | ✓ | ✓ |
| PC clock is not earlier than the issue date | ✓ | ✓ | ✓ |
| Device licence: a listed device answers the challenge | ✓ | ✓ | — |
| Device licence: collection signed by a listed device (`DEVICE-SEAL.json`) | — | — | ✓ (import) |
| Device licence: production key (`efuse`), unless `allow_dev_keys` | ✓ | ✓ | ✓ |
| Pen-drive licence: pen drive serial is in the licence | ✓ | — | — |

The licence ID, licensee, expiry, device ID or pen drive serial are stored in every collection (`case.json`) and printed in the
reports, together with the result of the device-signature check.
