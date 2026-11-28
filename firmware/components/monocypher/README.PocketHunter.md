# Vendored Monocypher

* Version: 4.0.3 (released 2026-06-15)
* Source: https://monocypher.org/download/monocypher-4.0.3.tar.gz
  (byte-identical to the GitHub release asset
  https://github.com/LoupVaillant/Monocypher/releases/download/4.0.3/monocypher-4.0.3.tar.gz)
* SHA-512 of the tarball (matches https://monocypher.org/download/monocypher-4.0.3.tar.gz.sha512):
  `40904ada5c7ee4f7741733e38b69a30a4b0561cbffba5ffe7c2dce16136d540251ec0d9056ff606510d3b5b708fb8a40db7e0870d4a0b2dc17ba2bfb880f8965`
* Files copied unmodified: `src/monocypher.{c,h}`, `src/optional/monocypher-ed25519.{c,h}`,
  `LICENCE.md`, `AUTHORS.md`.
* Licence: dual BSD-2-Clause / CC0-1.0 (see `LICENCE.md`). PocketHunter uses it under BSD-2-Clause;
  the notice must be kept in source and binary distributions.

Used only for `crypto_ed25519_check()` (RFC 8032 Ed25519 with SHA-512) to verify vendor-signed
`UNLOCK` tokens.
