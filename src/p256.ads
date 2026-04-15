--  P256 — NIST P-256 (secp256r1) elliptic curve types and constants
--
--  All multi-precision integers are stored as 8 x 32-bit limbs in
--  little-endian order (limb 0 is least significant).

with System.Storage_Elements;
with Interfaces;

package P256 is

   pragma SPARK_Mode;

   use type System.Storage_Elements.Storage_Element;
   use type System.Storage_Elements.Storage_Offset;
   use type Interfaces.Unsigned_32;
   use type Interfaces.Unsigned_64;

   ---------------------------------------------------------------------------
   --  Limb types
   ---------------------------------------------------------------------------

   type Limb is new Interfaces.Unsigned_32;
   type DLimb is new Interfaces.Unsigned_64;  --  double-width for multiply

   type Limb_Index is range 0 .. 7;
   type Limb_Array is array (Limb_Index) of Limb;

   --  Wide array for multiplication intermediates (512-bit)
   type Wide_Index is range 0 .. 15;
   type Wide_Limb_Array is array (Wide_Index) of Limb;

   ---------------------------------------------------------------------------
   --  Field element (mod p)
   ---------------------------------------------------------------------------

   type Field_Element is record
      L : Limb_Array := (others => 0);
   end record;

   Field_Zero : constant Field_Element := (L => (others => 0));

   ---------------------------------------------------------------------------
   --  Scalar (mod n, the group order)
   ---------------------------------------------------------------------------

   type Scalar_Value is record
      L : Limb_Array := (others => 0);
   end record;

   Scalar_Zero : constant Scalar_Value := (L => (others => 0));

   ---------------------------------------------------------------------------
   --  Points
   ---------------------------------------------------------------------------

   type Affine_Point is record
      X : Field_Element;
      Y : Field_Element;
   end record;

   type Jacobian_Point is record
      X : Field_Element;
      Y : Field_Element;
      Z : Field_Element;
   end record;

   ---------------------------------------------------------------------------
   --  ECDSA signature
   ---------------------------------------------------------------------------

   type ECDSA_Signature is record
      R : Scalar_Value;
      S : Scalar_Value;
   end record;

   ---------------------------------------------------------------------------
   --  Byte array types
   ---------------------------------------------------------------------------

   subtype Byte is System.Storage_Elements.Storage_Element;
   subtype Byte_Offset is System.Storage_Elements.Storage_Offset;

   subtype Byte_Array_32 is
     System.Storage_Elements.Storage_Array (0 .. 31);

   subtype Byte_Array_64 is
     System.Storage_Elements.Storage_Array (0 .. 63);

   ---------------------------------------------------------------------------
   --  Curve parameters (little-endian limbs)
   ---------------------------------------------------------------------------

   --  p = 2^256 - 2^224 + 2^192 + 2^96 - 1
   Curve_P : constant Limb_Array :=
     (0 => 16#FFFF_FFFF#,
      1 => 16#FFFF_FFFF#,
      2 => 16#FFFF_FFFF#,
      3 => 16#0000_0000#,
      4 => 16#0000_0000#,
      5 => 16#0000_0000#,
      6 => 16#0000_0001#,
      7 => 16#FFFF_FFFF#);

   --  n (group order)
   Curve_N : constant Limb_Array :=
     (0 => 16#FC63_2551#,
      1 => 16#F3B9_CAC2#,
      2 => 16#A717_9E84#,
      3 => 16#BCE6_FAAD#,
      4 => 16#FFFF_FFFF#,
      5 => 16#FFFF_FFFF#,
      6 => 16#0000_0000#,
      7 => 16#FFFF_FFFF#);

   --  b coefficient
   Curve_B : constant Field_Element :=
     (L => (0 => 16#27D2_604B#,
            1 => 16#3BCE_3C3E#,
            2 => 16#CC53_B0F6#,
            3 => 16#651D_06B0#,
            4 => 16#7698_86BC#,
            5 => 16#B3EB_BD55#,
            6 => 16#AA3A_93E7#,
            7 => 16#5AC6_35D8#));

   --  Generator point Gx
   Generator_X : constant Field_Element :=
     (L => (0 => 16#D898_C296#,
            1 => 16#F4A1_3945#,
            2 => 16#2DEB_33A0#,
            3 => 16#7703_7D81#,
            4 => 16#63A4_40F2#,
            5 => 16#F8BC_E6E5#,
            6 => 16#E12C_4247#,
            7 => 16#6B17_D1F2#));

   --  Generator point Gy
   Generator_Y : constant Field_Element :=
     (L => (0 => 16#37BF_51F5#,
            1 => 16#CBB6_4068#,
            2 => 16#6B31_5ECE#,
            3 => 16#2BCE_3357#,
            4 => 16#7C0F_9E16#,
            5 => 16#8EE7_EB4A#,
            6 => 16#FE1A_7F9B#,
            7 => 16#4FE3_42E2#));

   --  Generator as affine point
   Generator : constant Affine_Point :=
     (X => Generator_X,
      Y => Generator_Y);

   ---------------------------------------------------------------------------
   --  Utility
   ---------------------------------------------------------------------------

   function Limb_From_DLimb_Lo (D : DLimb) return Limb is
     (Limb (D and 16#FFFF_FFFF#));

   function Limb_From_DLimb_Hi (D : DLimb) return Limb is
     (Limb (Interfaces.Shift_Right (Interfaces.Unsigned_64 (D), 32)));

end P256;
