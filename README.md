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
- [hmac_ada](https://github.com/b-erdem/hmac_ada) sibling checkout at `../hmac_ada`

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

```bash
# Flow analysis only (~5 seconds):
gnatprove -P p256_ada.gpr --mode=flow -j0

# Full proof (~30 seconds):
gnatprove -P p256_ada.gpr --level=2 --prover=cvc5,z3 -j0 --timeout=30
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
  test_p256.adb        -- 22 tests
```

## SPARK Analysis Boundary

All packages are written in SPARK with `SPARK_Mode` enabled. Flow analysis covers all code and passes cleanly.

For proof obligations, heavy arithmetic bodies (Solinas reduction, schoolbook multiply, Fermat inversion, scalar multiplication) use `SPARK_Mode(Off)` on their bodies because the solver cost is prohibitive. The proof boundary covers:

- All spec-level contracts and flow analysis
- Simpler procedure bodies (Add, Sub, Reduce, From_Bytes, To_Bytes, CT_Move, CT_Swap, etc.)

See source comments for the full list of `SPARK_Mode(Off)` bodies.

## Dependencies

- **hmac_ada** -- HMAC-SHA-256 and SHA-256 implementation (pinned as sibling project)

## License

Apache-2.0
