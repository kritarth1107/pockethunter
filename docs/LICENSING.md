# Issuing PocketHunter licences (vendor guide)

Release builds of PocketHunter check a signed licence file, `pockethunter.lic`:

- **Collector:** needs a valid, unexpired licence issued for the **pen drive it runs from** (bound to the drive's volume serial).
- **Analyzer:** needs a valid licence to **import new collections**. Existing collections always open, so evidence stays available for court.

Licences are JSON files signed with the vendor's **Ed25519 private key**. The matching public key is [`license/public.key`](../license/public.key) and is built into release binaries (`ENFORCE_LICENSE=1 scripts/build.sh`). Builds made from source without that flag do not check licences.

## One-time setup

```sh
go run ./cmd/phlicense keygen -dir ~/.config/pockethunter
cp ~/.config/pockethunter/public.key license/public.key   # commit this
```

Keep `private.key` **secret and backed up offline**. Anyone with it can issue licences; losing it means you cannot issue licences that existing releases accept.

## Issue a licence for a kit of pen drives

1. Format each pen drive (exFAT) and read its serial:
   ```sh
   go run ./cmd/phlicense drive-serial /media/$USER/PENDRIVE     # e.g. 1A2B-3C4D
   ```
   On Windows the same serial is shown by `vol E:`.
2. Issue one licence for all drives in the kit (36 months by default):
   ```sh
   go run ./cmd/phlicense issue -key ~/.config/pockethunter/private.key \
     -licensee "Bihar Police" -agency "Cyber Cell, Patna" -months 36 \
     -drives 1A2B-3C4D,5E6F-7A8B,... -out pockethunter.lic
   ```
3. Copy `pockethunter.lic` to the root of every pen drive in the kit, and next to the analyzer on the investigator PCs.
4. Check a licence:
   ```sh
   go run ./cmd/phlicense verify -pub license/public.key -lic pockethunter.lic -drive 1A2B-3C4D
   ```

`-drives ANY` issues a licence for any pen drive (demos, internal testing). Keep such licences private.

## What is checked

| Check | Collector | Analyzer |
|---|---|---|
| Signature matches the built-in public key | ✓ | ✓ |
| Today is between issue and expiry date | ✓ | ✓ |
| PC clock is not earlier than the issue date | ✓ | ✓ |
| Pen drive serial is in the licence | ✓ | — |

The licence ID, licensee, expiry and pen drive serial are stored in every collection (`case.json`) and printed in the reports.
