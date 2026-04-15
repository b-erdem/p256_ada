--  P256.Field — Fp arithmetic (mod p) for P-256
--
--  The P-256 prime p = 2^256 - 2^224 + 2^192 + 2^96 - 1 has special
--  structure enabling fast Solinas reduction after multiplication.
--
--  All operations are constant-time (no secret-dependent branches).

package P256.Field is

   pragma SPARK_Mode;

   ---------------------------------------------------------------------------
   --  Core arithmetic
   ---------------------------------------------------------------------------

   --  A + B mod p
   procedure Add (A, B : in Field_Element; R : out Field_Element);

   --  A - B mod p
   procedure Sub (A, B : in Field_Element; R : out Field_Element);

   --  A * B mod p  (Solinas reduction)
   procedure Mul (A, B : in Field_Element; R : out Field_Element);

   --  A^2 mod p  (optimized squaring with Solinas reduction)
   procedure Sqr (A : in Field_Element; R : out Field_Element);

   --  A^(-1) mod p via Fermat's little theorem: a^(p-2)
   --  Precondition: A must be non-zero (inverse of zero is undefined)
   procedure Inv (A : in Field_Element; R : out Field_Element)
   with Pre => not Is_Zero (A);

   --  Negate: R = p - A mod p  (if A=0 then R=0)
   procedure Negate (A : in Field_Element; R : out Field_Element);

   ---------------------------------------------------------------------------
   --  Serialization (big-endian, 32 bytes)
   ---------------------------------------------------------------------------

   procedure From_Bytes (B : in Byte_Array_32; R : out Field_Element);
   procedure To_Bytes (A : in Field_Element; B : out Byte_Array_32);

   --  Parse 32 bytes and report whether the encoded integer was already
   --  in canonical form (i.e., < p). When Valid = False, R still holds
   --  the reduced value but the encoding was non-canonical and the
   --  caller should reject it (e.g., for public-key point deserialization
   --  per SEC1 §2.3.5).
   procedure From_Bytes_Checked
     (B     : in  Byte_Array_32;
      R     : out Field_Element;
      Valid : out Boolean);

   ---------------------------------------------------------------------------
   --  Comparison
   ---------------------------------------------------------------------------

   --  Constant-time equality
   function Equal (A, B : Field_Element) return Boolean;

   --  Is zero (constant-time)
   function Is_Zero (A : Field_Element) return Boolean;

   --  Constant-time Is_Zero returning a Limb mask (1 if zero, 0 otherwise).
   --  Unlike Is_Zero, this does not introduce a branch in callers.
   function Is_Zero_Mask (A : Field_Element) return Limb
     with Post => Is_Zero_Mask'Result <= 1;

   ---------------------------------------------------------------------------
   --  Constant-time conditional operations
   ---------------------------------------------------------------------------

   --  If Choice = 1 then Dst := Src; else Dst unchanged
   procedure CT_Move
     (Dst    : in out Field_Element;
      Src    : in     Field_Element;
      Choice : in     Limb)
   with Pre => Choice <= 1;

   --  If Choice = 1 then swap A and B; else unchanged
   procedure CT_Swap
     (A, B   : in out Field_Element;
      Choice : in     Limb)
   with Pre => Choice <= 1;

   ---------------------------------------------------------------------------
   --  Internal (exposed for scalar reuse)
   ---------------------------------------------------------------------------

   --  Full reduce: ensure result is in [0, p)
   procedure Reduce (A : in out Field_Element);

end P256.Field;
