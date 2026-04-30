# p256_ada

NIST P-256 (secp256r1) ECDSA library for Ada with SPARK flow analysis.

Constant-time implementation of elliptic curve operations and ECDSA signing/verification with deterministic nonces (RFC 6979).

## Features

- **Field arithmetic** (mod p) with Solinas reduction
- **Scalar arithmetic** (mod n) with schoolbook multiply and fold reduction
- **Jacobian point operations** -- constant-time doubling, addition, and scalar multiplication (4-bit fixed window)
- **ECDSA sign/verify** with deterministic nonces per [RFC 6979](https://datatracker.ietf.org/doc/html/rfc6979)
- **SPARK flow analysis** -- all packages have `SPARK_Mode` enabled; flow analysis passes clean (0 errors, 0 mediums)
- **Constant-time design** -- no secret-dependent branches; uses CT_Move/CT_Swap for all conditional selection

## Quick Start

### Prerequisites

- [Alire](https://alire.ada.dev/) package manager
- GNAT toolchain (installed via Alire)
- `hmac_ada ~0.2.0` (resolved automatically from the Alire community index)

### Build and Test

```bash
# Build tests (macOS default):
alr exec -- gprbuild -P test_p256.gpr -p -f

# Run tests:
./bin/test_p256

# Build library only:
alr exec -- gprbuild -P p256_ada.gpr -p -f
```

On Linux or non-macOS:
```bash
alr exec -- gprbuild -P test_p256.gpr -XSDK=none -p -f
```

### SPARK Proof

A nested `prove/` crate pulls in `gnatprove` and pins this crate, so you
don't have to install gnatprove globally:

```bash
cd prove

# Flow analysis only (~5 seconds):
alr exec -- gnatprove -P ../p256_ada.gpr --mode=flow -j0

# Full proof (~30 seconds):
alr exec -- gnatprove -P ../p256_ada.gpr --level=2 --prover=cvc5,z3 -j0 --timeout=30
```

## API

### ECDSA

```ada
with P256.ECDSA;

--  Generate public key from 32-byte private key
P256.ECDSA.Keypair (SK_Raw, PK, Valid);

--  Sign a message (hashes with SHA-256 internally)
P256.ECDSA.Sign (Sig, Message, SK, Valid);

--  Sign a pre-hashed message (32-byte SHA-256 digest)
P256.ECDSA.Sign_Prehash (Sig, Hash, SK, Valid);

--  Verify a message signature
P256.ECDSA.Verify (Result, Sig, Message, PK);

--  Verify with pre-hashed message
P256.ECDSA.Verify_Prehash (Result, Sig, Hash, PK);
```

### Lower-Level

```ada
with P256.Field;   --  Fp arithmetic: Add, Sub, Mul, Sqr, Inv, Reduce
with P256.Scalar;  --  Fn arithmetic: Add, Sub, Mul, Inv, Reduce
with P256.Point;   --  EC points: Double_Point, Add_Points, Scalar_Mult, Base_Mult
with P256.RFC6979; --  Deterministic nonce: Initialize, Next_K, Generate_K
```

All types and curve constants are declared in `P256` (root package):
- `Field_Element` -- 8x32-bit limbs, little-endian, mod p
- `Scalar_Value` -- 8x32-bit limbs, little-endian, mod n
- `Affine_Point`, `Jacobian_Point`
- `Byte_Array_32`, `Byte_Array_64`

## Project Structure

```
src/
  p256.ads             -- Types, curve constants
  p256-field.ads/adb   -- Field arithmetic (Solinas reduction)
  p256-scalar.ads/adb  -- Scalar arithmetic (mod n)
  p256-point.ads/adb   -- Point operations (Jacobian coordinates)
  p256-rfc6979.ads/adb -- RFC 6979 deterministic nonce generation
  p256-ecdsa.ads/adb   -- ECDSA sign/verify
test/
  test_p256.adb        -- 36 tests
prove/
  alire.toml           -- nested crate pinning gnatprove
```

## SPARK Analysis Boundary

All packages are written in SPARK with `SPARK_Mode` enabled. Flow analysis covers all code and passes cleanly.

For proof obligations, heavy arithmetic bodies (Solinas reduction, schoolbook multiply, Fermat inversion, scalar multiplication) use `SPARK_Mode(Off)` on their bodies because the solver cost is prohibitive. The proof boundary covers:

- All spec-level contracts and flow analysis
- Simpler procedure bodies (Add, Sub, Reduce, From_Bytes, To_Bytes, CT_Move, CT_Swap, etc.)

See source comments for the full list of `SPARK_Mode(Off)` bodies.

## Dependencies

- **hmac_ada** -- HMAC-SHA-256 and SHA-256 implementation (resolved from the Alire community index)

## Security Considerations

Read [SECURITY.md](SECURITY.md) for the vulnerability-reporting policy
and the full scope of security claims. Key points for callers:

- **Validate public keys before `Verify` / `Verify_Prehash`.** The
  verify procedures assume the caller has already confirmed that the
  public key decodes to a point on the curve, is not the point at
  infinity, and lies in the prime-order subgroup. Invalid public keys
  must be rejected by the application layer; `p256_ada` does not
  currently expose a standalone public-key validator. Passing an
  unvalidated public key is a correctness bug, not a defence-in-depth
  issue: verification results against an off-curve point are
  meaningless.
- **Use `Sign_Prehash` with a 32-byte SHA-256 digest.** The input to
  signing is the hash of the message, not the message itself; the
  library does not hash the message for you at the `Sign_Prehash`
  entry point.
- **Nonces are deterministic (RFC 6979).** You do not need to supply
  randomness to `Sign` / `Sign_Prehash`. Do not log the derived nonce
  or any intermediate signing state.
- **Low-S normalisation is enforced.** Signatures are emitted with
  `s <= n/2` to resist malleability.
- **Constant-time posture is validated by code review, not by formal
  constant-time tooling.** The implementation avoids secret-dependent
  branches and uses XOR-based selection throughout, but timing on a
  given ISA is a function of the compiler. Keep the crate compiled at
  a consistent optimisation level across builds where timing matters.
- **Stack-resident secret material is scrubbed** at function exit
  (with `pragma Inspection_Point` to stop dead-store elimination).
  Caller-side copies of private keys and nonces are the caller's
  responsibility.

## License

Apache-2.0 -- see [LICENSE](LICENSE).
