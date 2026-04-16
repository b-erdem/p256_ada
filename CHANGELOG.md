# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-04-16

Initial public release.

### Added
- NIST P-256 (secp256r1) field arithmetic (`P256.Field`) with Solinas
  reduction, constant-time `CT_Move` / `CT_Swap`, and canonical
  `From_Bytes_Checked`.
- Scalar arithmetic mod n (`P256.Scalar`) with schoolbook multiply +
  fold reduction and constant-time Fermat inverse.
- Jacobian point operations (`P256.Point`): `Double_Point`, `Add_Points`,
  4-bit window `Scalar_Mult`, `Base_Mult`, `Double_Mult`, `To_Affine`.
  All selection paths are branchless (mask-based `CT_Move`/`CT_Swap`).
- RFC 6979 HMAC-SHA-256 DRBG (`P256.RFC6979`) with `bits2octets` and
  retry `Update`, plus `Wipe` for state zeroization.
- ECDSA sign/verify (`P256.ECDSA`): `Sign`, `Sign_Prehash`, `Verify`,
  `Verify_Prehash`, `Keypair`. Low-S normalization, constant-time
  validity aggregation, and barriered secret-material wipes on
  `Sign_Prehash` locals including `K_Safe`.
- SPARK `SPARK_Mode` enabled on all packages. Flow analysis clean,
  proof clean (387 checks, 0 unproved, 0 justified) with heavy
  arithmetic bodies marked `SPARK_Mode(Off)` as documented in the README.
- 36-test custom corpus covering field/scalar/point/ECDSA round-trips,
  edge cases, and the RFC 6979 A.2.5 P-256 / SHA-256 test vector.
- Defense-in-depth wipe of `Scalar_Mult` stack-resident intermediates
  (precomputed table, working `Jacobian_Point`s, nibble value) with
  `pragma Inspection_Point` barriers.

### Security
- Constant-time posture validated: no secret-dependent branches in
  sign, verify, inverse, point ops, or validity checks.
- Optimizer barriers via `pragma Inspection_Point` on all CT masks and
  on every secret-material wipe.
- Low-S normalization enforced on sign; verifiers may additionally
  reject high-S signatures via `Verify_Prehash` re-check.

### Notes
- Public byte API uses `System.Storage_Elements.Storage_Array` so the
  library builds against Light/ZFP runtimes and current `hmac_ada` /
  `sha256` APIs.
- `hmac_ada` is currently consumed as a sibling path pin
  (`../hmac_ada`). Publishing to the Alire community index requires
  `hmac_ada` to be indexed first.

[Unreleased]: https://github.com/bariserdem/p256_ada/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/bariserdem/p256_ada/releases/tag/v0.1.0
