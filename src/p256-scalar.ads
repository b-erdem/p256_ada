--  P256.Scalar — Fn arithmetic (mod n, the group order) for P-256
--
--  n = FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
--
--  All operations are constant-time.

package P256.Scalar is

   pragma SPARK_Mode;

   subtype Scalar_Val is Scalar_Value;

   ---------------------------------------------------------------------------
   --  Core arithmetic (mod n)
   ---------------------------------------------------------------------------

   procedure Add (A, B : in Scalar_Val; R : out Scalar_Val);
   procedure Sub (A, B : in Scalar_Val; R : out Scalar_Val);
   procedure Mul (A, B : in Scalar_Val; R : out Scalar_Val);

   --  Modular inverse via Fermat: a^(n-2) mod n
   --  Precondition: A must be non-zero (inverse of zero is undefined)
   procedure Inv (A : in Scalar_Val; R : out Scalar_Val)
   with Pre => not Is_Zero (A);

   ---------------------------------------------------------------------------
   --  Serialization (big-endian 32 bytes)
   ---------------------------------------------------------------------------

   procedure From_Bytes (B : in Byte_Array_32; R : out Scalar_Val);
   procedure To_Bytes (A : in Scalar_Val; B : out Byte_Array_32);

   ---------------------------------------------------------------------------
   --  Comparison
   ---------------------------------------------------------------------------

   function Is_Zero (A : Scalar_Val) return Boolean;
   function Equal (A, B : Scalar_Val) return Boolean;

   --  Check if scalar is in valid range [1, n-1]
   function Is_Valid_Key (A : Scalar_Val) return Boolean;

   --  Constant-time variant returning a Limb mask (1 if valid, 0 otherwise).
   --  Unlike Is_Valid_Key, the return value does not introduce a branch
   --  when consumed by other constant-time code.
   function Is_Valid_Key_Mask (A : Scalar_Val) return Limb;

   ---------------------------------------------------------------------------
   --  Reduction
   ---------------------------------------------------------------------------

   --  Reduce mod n (ensure value is in [0, n))
   procedure Reduce (A : in out Scalar_Val);

end P256.Scalar;
