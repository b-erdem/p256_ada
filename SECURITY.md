# Security Policy

## Supported Versions

Only the latest released minor version receives security fixes.

| Version | Supported |
| ------- | --------- |
| 0.1.x   | yes       |
| < 0.1   | no        |

## Reporting a Vulnerability

Please report suspected security issues privately by emailing
**brserdem@proton.me** with `[p256_ada security]` in the subject line.

If possible, include:
- a clear description of the issue,
- a minimal reproduction (private / public key, message, nonce if
  applicable, expected vs. actual behaviour),
- the commit / tag you tested against,
- your assessment of impact and any suggested mitigation.

Please do not open a public GitHub issue for security reports.

### Response timeline

- Acknowledgement: within 7 days.
- Initial assessment: within 14 days.
- Fix + coordinated disclosure: target 90 days, sooner for
  high-severity issues.

## Security Properties and Scope

`p256_ada` implements NIST P-256 (secp256r1) field arithmetic, scalar
arithmetic modulo the group order, Jacobian point operations, and
ECDSA (ES256) in Ada 2022 with SPARK flow analysis.

- **Constant-time scalar multiplication**: a fixed 4-bit window with
  constant-time per-nibble selection is used for both fixed-base and
  variable-base scalar multiplication. Iteration count is independent
  of scalar bits.
- **Constant-time scalar comparison / selection**: `CT_Move` and
  `CT_Swap` use XOR masks rather than branches.
- **Constant-time inversion**: modular inversion uses Fermat's little
  theorem (`a^(p-2) mod p` and `a^(n-2) mod n`) rather than extended
  Euclid, to avoid secret-dependent iteration counts.
- **Deterministic nonces (RFC 6979)**: ECDSA signature generation
  derives the per-message nonce `k` deterministically from the private
  key and message digest using HMAC-DRBG over SHA-256. The crate does
  not require an external RNG for signing.
- **Low-S normalisation**: signatures are emitted with `s <= n/2` per
  BIP-62-style malleability resistance.
- **Secret scrubbing**: stack-resident intermediates that may carry
  values derived from private keys or nonces (`K_Safe`, the window
  table, the running Jacobian point, and per-nibble selection
  temporaries) are zeroed on function exit, paired with `pragma
  Inspection_Point` to defeat dead-store elimination.
- **Flow analysis**: the crate is analysed under SPARK `--mode=flow`.
  Body code for scalar multiplication, field reduction, and Fermat
  exponentiation is outside the SPARK subset (see README "SPARK
  Analysis Boundary"); those bodies are validated by review and
  tests, not by full proof.

### What `p256_ada` does NOT claim

- **Formal constant-time proof**: the constant-time posture is
  validated by code review, not by automated constant-time verification
  tooling. Timing behaviour depends on the compiler and target ISA.
- **Resistance to cache / power / fault-injection side-channels**: no
  claim is made beyond algorithmic constant time.
- **Public-key validation**: `Verify_Prehash` assumes the caller has
  already validated the public key is a point on the curve, is not
  the point at infinity, and lies in the prime-order subgroup. If the
  public key comes from an untrusted source you MUST validate it
  before calling verify. A helper for this validation is on the
  roadmap; in the meantime, callers can reconstruct the affine point
  via `P256.Field.From_Bytes_Checked` for X and Y and then recompute
  `y^2 mod p` vs `x^3 + a*x + b mod p` to confirm it is on the curve.
- **FIPS-grade process assurance**: this is an independent,
  open-source implementation and carries no CAVP / FIPS validation.

## Hardening Recommendations

- Build with `-gnata` (or `pragma Assertion_Policy (Check)`) if you are
  not using SPARK flow analysis to catch contract violations.
- Validate externally-supplied public keys before calling
  `Verify_Prehash`.
- Do not log private keys, RFC 6979 nonces, or intermediate scalar
  multiplication state.
- Run the test suite and a clean `gnatprove --mode=flow` pass in CI
  before every release.
