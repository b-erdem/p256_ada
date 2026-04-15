--  P256.Point — Elliptic curve point operations for P-256
--
--  Uses Jacobian coordinates (X, Y, Z) where affine = (X/Z^2, Y/Z^3).
--  The point at infinity is represented by Z = 0.
--
--  Scalar multiplication is constant-time using a fixed 4-bit window.

with P256.Field;
with P256.Scalar;

package P256.Point is

   pragma SPARK_Mode;

   ---------------------------------------------------------------------------
   --  Identity (point at infinity)
   ---------------------------------------------------------------------------

   Identity : constant Jacobian_Point :=
     (X => (L => (0 => 1, others => 0)),
      Y => (L => (0 => 1, others => 0)),
      Z => Field_Zero);

   ---------------------------------------------------------------------------
   --  Core operations
   ---------------------------------------------------------------------------

   --  Point doubling: R = 2*P  (Jacobian)
   procedure Double_Point
     (P : in Jacobian_Point; R : out Jacobian_Point);

   --  Point addition: R = P + Q  (Jacobian, handles P=Q and identity)
   procedure Add_Points
     (P, Q : in Jacobian_Point; R : out Jacobian_Point);

   --  Mixed addition: R = P(Jacobian) + Q(Affine)
   --  More efficient when one point is in affine coordinates (Z=1).
   procedure Add_Mixed
     (P : in Jacobian_Point;
      Q : in Affine_Point;
      R : out Jacobian_Point);

   ---------------------------------------------------------------------------
   --  Scalar multiplication
   ---------------------------------------------------------------------------

   --  R = k * P  (constant-time, fixed 4-bit window)
   --
   --  Preconditions (caller must ensure):
   --    * P is a valid affine point on the curve (caller should verify
   --      with Is_On_Curve or by deserializing via Point.From_Bytes with
   --      Valid = True before calling).
   --    * K is a reduced scalar in [0, n).
   --  Timing is independent of K; no secret-dependent branches.
   procedure Scalar_Mult
     (K : in Scalar_Value;
      P : in Affine_Point;
      R : out Jacobian_Point);

   --  R = k * G  (base point multiplication)
   --  Precondition: K is a reduced scalar in [0, n). The base point G
   --  is a compile-time constant and trivially on the curve.
   procedure Base_Mult
     (K : in Scalar_Value;
      R : out Jacobian_Point);

   --  R = u1*G + u2*Q  (used in ECDSA verify)
   --  Precondition: Q must be a valid on-curve affine point; U1 and U2
   --  must be reduced scalars in [0, n). Not required to be constant-
   --  time (operates on public verification inputs).
   procedure Double_Mult
     (U1 : in Scalar_Value;
      U2 : in Scalar_Value;
      Q  : in Affine_Point;
      R  : out Jacobian_Point);

   ---------------------------------------------------------------------------
   --  Conversion
   ---------------------------------------------------------------------------

   procedure To_Affine
     (P : in Jacobian_Point; R : out Affine_Point);

   procedure From_Affine
     (P : in Affine_Point; R : out Jacobian_Point);

   --  Check if point is at infinity (Z = 0)
   function Is_Identity (P : Jacobian_Point) return Boolean;

   --  Check if affine point is on the curve
   function Is_On_Curve (P : Affine_Point) return Boolean;

   ---------------------------------------------------------------------------
   --  Serialization
   ---------------------------------------------------------------------------

   --  Encode affine point as 64 bytes (x || y, big-endian)
   procedure To_Bytes
     (P : in Affine_Point; B : out Byte_Array_64);

   --  Decode 64 bytes to affine point
   procedure From_Bytes
     (B : in Byte_Array_64; P : out Affine_Point;
      Valid : out Boolean);

end P256.Point;
