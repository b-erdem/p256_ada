with Ada.Unchecked_Conversion;
with Interfaces;

package body P256.Field is

   pragma SPARK_Mode;

   use type Interfaces.Unsigned_64;
   use type Interfaces.Integer_64;

   --  Helper: convert Limb to DLimb for widening arithmetic
   function W (V : Limb) return DLimb is (DLimb (V));

   ---------------------------------------------------------------------------
   --  Reduce — ensure value is in [0, p).
   --  Constant-time: always compute the subtraction, conditionally select.
   ---------------------------------------------------------------------------

   procedure Reduce (A : in out Field_Element) is
      Borrow : DLimb := 0;
      Tmp    : Limb_Array;
      Mask   : Limb;
   begin
      --  Compute A - p
      for I in Limb_Index loop
         declare
            D : constant DLimb := W (A.L (I)) - W (Curve_P (I)) - Borrow;
         begin
            Tmp (I) := Limb_From_DLimb_Lo (D);
            --  Borrow = 1 if D underflowed (high bit of 64-bit result is set)
            Borrow := DLimb (Limb_From_DLimb_Hi (D) and 1);
         end;
      end loop;
      --  If Borrow = 1 then A < p, keep A; else use A - p
      --  Mask = 16#FFFF_FFFF# if borrow, 0 if no borrow
      Mask := 0 - Limb (Borrow and 1);
      for I in Limb_Index loop
         --  Select: if Mask = all-ones keep A.L(I), else use Tmp(I)
         A.L (I) := (A.L (I) and Mask) or (Tmp (I) and (not Mask));
      end loop;
   end Reduce;

   ---------------------------------------------------------------------------
   --  Add — R = A + B mod p
   ---------------------------------------------------------------------------

   procedure Add (A, B : in Field_Element; R : out Field_Element) is
      Carry  : DLimb := 0;
      Borrow : DLimb := 0;
      Tmp    : Limb_Array;
      Mask   : Limb;
   begin
      --  Step 1: R = (A + B) mod 2^256, keep carry
      for I in Limb_Index loop
         declare
            S : constant DLimb := W (A.L (I)) + W (B.L (I)) + Carry;
         begin
            R.L (I) := Limb_From_DLimb_Lo (S);
            Carry := DLimb (Limb_From_DLimb_Hi (S));
         end;
      end loop;

      --  Step 2: Tmp = R - p
      for I in Limb_Index loop
         declare
            D : constant DLimb := W (R.L (I)) - W (Curve_P (I)) - Borrow;
         begin
            Tmp (I) := Limb_From_DLimb_Lo (D);
            Borrow := DLimb (Limb_From_DLimb_Hi (D) and 1);
         end;
      end loop;

      --  Step 3: Select result
      --  Full sum = Carry*2^256 + R.  We subtracted p from R getting Tmp.
      --  Keep R if Borrow > Carry (i.e., full sum < p).
      --  Use Tmp otherwise (full sum >= p, Tmp = full_sum - p).
      --  Mask = all-ones when keeping R (Borrow=1 and Carry=0).
      Mask := 0 - Limb ((Borrow - Carry) and 1);
      for I in Limb_Index loop
         R.L (I) := (R.L (I) and Mask) or (Tmp (I) and (not Mask));
      end loop;
   end Add;

   ---------------------------------------------------------------------------
   --  Sub — R = A - B mod p
   --  Constant-time: compute A - B, if borrow then add p.
   ---------------------------------------------------------------------------

   procedure Sub (A, B : in Field_Element; R : out Field_Element) is
      Borrow : DLimb := 0;
      Mask   : Limb;
      Carry  : DLimb;
   begin
      for I in Limb_Index loop
         declare
            D : constant DLimb := W (A.L (I)) - W (B.L (I)) - Borrow;
         begin
            R.L (I) := Limb_From_DLimb_Lo (D);
            Borrow := DLimb (Limb_From_DLimb_Hi (D) and 1);
         end;
      end loop;
      --  If Borrow = 1 then result was negative; add p
      Mask := 0 - Limb (Borrow and 1);
      Carry := 0;
      for I in Limb_Index loop
         declare
            S : constant DLimb :=
              W (R.L (I)) + W (Curve_P (I) and Mask) + Carry;
         begin
            R.L (I) := Limb_From_DLimb_Lo (S);
            Carry := DLimb (Limb_From_DLimb_Hi (S));
         end;
      end loop;
   end Sub;

   ---------------------------------------------------------------------------
   --  Negate — R = -A mod p  (i.e. p - A if A /= 0, else 0)
   ---------------------------------------------------------------------------

   procedure Negate (A : in Field_Element; R : out Field_Element) is
   begin
      Sub (Field_Zero, A, R);
   end Negate;

   ---------------------------------------------------------------------------
   --  Schoolbook multiply producing 512-bit wide result
   ---------------------------------------------------------------------------

   procedure Mul_Wide
     (A, B : in Limb_Array;
      W_Arr : out Wide_Limb_Array);

   procedure Mul_Wide
     (A, B : in Limb_Array;
      W_Arr : out Wide_Limb_Array)
   is
      pragma SPARK_Mode (Off);
      Acc : DLimb;
   begin
      W_Arr := [others => 0];
      for I in Limb_Index loop
         Acc := 0;
         for J in Limb_Index loop
            declare
               Pos : constant Wide_Index :=
                 Wide_Index (Natural (I) + Natural (J));
            begin
               Acc := Acc + W (W_Arr (Pos)) + W (A (I)) * W (B (J));
               W_Arr (Pos) := Limb_From_DLimb_Lo (Acc);
               Acc := DLimb (Limb_From_DLimb_Hi (Acc));
            end;
         end loop;
         W_Arr (Wide_Index (Natural (I) + 8)) := Limb_From_DLimb_Lo (Acc);
      end loop;
   end Mul_Wide;

   ---------------------------------------------------------------------------
   --  Solinas reduction for P-256
   --  Input: 512-bit value in C(0..15), output: ~256-bit value mod p
   --  Reference: NIST SP 800-186, Section D.2
   --
   --  The notation (d7, d6, d5, d4, d3, d2, d1, d0) means a 256-bit
   --  number with d7 as most significant 32-bit word and d0 as least.
   --  In our little-endian Limb_Array, index 0 = d0, index 7 = d7.
   ---------------------------------------------------------------------------

   procedure Solinas_Reduce
     (C : in Wide_Limb_Array;
      R : out Field_Element);

   procedure Solinas_Reduce
     (C : in Wide_Limb_Array;
      R : out Field_Element)
   is
      pragma SPARK_Mode (Off);
      --  Use signed 64-bit accumulators per limb position.
      --  After accumulation, propagate carries and handle negative results.
      type I64 is new Interfaces.Integer_64;
      type Acc_Array is array (Natural range 0 .. 7) of I64;
      A : Acc_Array := [others => 0];

      --  Helper to add a term at limb position
      procedure Acc_Add (Pos : Natural; Val : Limb; Factor : I64) is
      begin
         A (Pos) := A (Pos) + I64 (Val) * Factor;
      end Acc_Add;

      Carry   : I64;
      Tmp     : Field_Element;
   begin
      --  s1 = (c7, c6, c5, c4, c3, c2, c1, c0)
      for I in 0 .. 7 loop
         Acc_Add (I, C (Wide_Index (I)), 1);
      end loop;

      --  s2 = (c15, c14, c13, c12, c11, 0, 0, 0) × 2
      Acc_Add (3, C (11), 2); Acc_Add (4, C (12), 2); Acc_Add (5, C (13), 2);
      Acc_Add (6, C (14), 2); Acc_Add (7, C (15), 2);

      --  s3 = (0, c15, c14, c13, c12, 0, 0, 0) × 2
      Acc_Add (3, C (12), 2); Acc_Add (4, C (13), 2); Acc_Add (5, C (14), 2);
      Acc_Add (6, C (15), 2);

      --  s4 = (c15, c14, 0, 0, 0, c10, c9, c8)
      Acc_Add (0, C (8), 1); Acc_Add (1, C (9), 1); Acc_Add (2, C (10), 1);
      Acc_Add (6, C (14), 1); Acc_Add (7, C (15), 1);

      --  s5 = (c8, c13, c15, c14, c13, c11, c10, c9)
      Acc_Add (0, C (9), 1); Acc_Add (1, C (10), 1); Acc_Add (2, C (11), 1);
      Acc_Add (3, C (13), 1); Acc_Add (4, C (14), 1); Acc_Add (5, C (15), 1);
      Acc_Add (6, C (13), 1); Acc_Add (7, C (8), 1);

      --  s6 = (c10, c8, 0, 0, 0, c13, c12, c11) — subtract
      Acc_Add (0, C (11), -1); Acc_Add (1, C (12), -1); Acc_Add (2, C (13), -1);
      Acc_Add (6, C (8), -1); Acc_Add (7, C (10), -1);

      --  s7 = (c11, c9, 0, 0, c15, c14, c13, c12) — subtract
      Acc_Add (0, C (12), -1); Acc_Add (1, C (13), -1); Acc_Add (2, C (14), -1);
      Acc_Add (3, C (15), -1);
      Acc_Add (6, C (9), -1); Acc_Add (7, C (11), -1);

      --  s8 = (c12, 0, c10, c9, c8, c15, c14, c13) — subtract
      Acc_Add (0, C (13), -1); Acc_Add (1, C (14), -1); Acc_Add (2, C (15), -1);
      Acc_Add (3, C (8), -1); Acc_Add (4, C (9), -1); Acc_Add (5, C (10), -1);
      Acc_Add (7, C (12), -1);

      --  s9 = (c13, 0, c11, c10, c9, 0, c15, c14) — subtract
      Acc_Add (0, C (14), -1); Acc_Add (1, C (15), -1);
      Acc_Add (3, C (9), -1); Acc_Add (4, C (10), -1); Acc_Add (5, C (11), -1);
      Acc_Add (7, C (13), -1);

      --  Propagate carries: each limb should end up in [0, 2^32)
      --  Use arithmetic shift right for constant-time floor division
      Carry := 0;
      for I in 0 .. 7 loop
         A (I) := A (I) + Carry;
         --  Constant-time floor division by 2^32 via arithmetic shift.
         --  Use Unchecked_Conversion to treat the bits as unsigned,
         --  shift, then convert back. The sign extension mask avoids
         --  any branch on the sign of A(I).
         declare
            function I64_To_U64 is new Ada.Unchecked_Conversion
              (Interfaces.Integer_64, Interfaces.Unsigned_64);
            function U64_To_I64 is new Ada.Unchecked_Conversion
              (Interfaces.Unsigned_64, Interfaces.Integer_64);
            U : constant Interfaces.Unsigned_64 :=
              I64_To_U64 (Interfaces.Integer_64 (A (I)));
            --  Logical shift right by 32, then sign-extend the top 32 bits
            Lo32    : constant Interfaces.Unsigned_64 :=
              Interfaces.Shift_Right (U, 32);
            Sign_Ext : constant Interfaces.Unsigned_64 :=
              0 - Interfaces.Shift_Right (U, 63);
            --  Sign_Ext is 0 for positive, 0xFFFFFFFFFFFFFFFF for negative
            Shifted  : constant Interfaces.Unsigned_64 :=
              Lo32 or (Sign_Ext and 16#FFFF_FFFF_0000_0000#);
         begin
            Carry := I64 (U64_To_I64 (Shifted));
         end;
         A (I) := A (I) - Carry * I64 (2 ** 32);
      end loop;

      --  Handle overflow/underflow via folding:
      --  Carry * 2^256 ≡ Carry * R256 (mod p)
      --  where R256 = 2^256 - p = (0, FFFFFFFE, FFFFFFFF, FFFFFFFF,
      --                              FFFFFFFF, 0, 0, 1) in limbs 7..0.
      --  This avoids the oscillation problem of adding/subtracting p.
      declare
         type R256_Arr is array (Natural range 0 .. 7) of I64;
         R256 : constant R256_Arr :=
           [0 => 1, 1 => 0, 2 => 0,
            3 => 16#FFFF_FFFF#, 4 => 16#FFFF_FFFF#,
            5 => 16#FFFF_FFFF#, 6 => 16#FFFF_FFFE#,
            7 => 0];
      begin
         --  Fold carry into limbs using R256. Always execute fixed
         --  iteration count for constant-time behavior.
         --
         --  Convergence proof: the initial Solinas accumulator has coefficients
         --  (+1, +2, +2, +1, +1, -1, -1, -1, -1) on terms bounded by 2^256,
         --  so V_0 in [-4*2^256, 7*2^256) and |C_0| <= 6.
         --  Round 1: V_1 = limbs_0 + C_0*R256, with limbs_0 < 2^256 and
         --           |C_0*R256| <= 6*2^225 < 2^228. Hence |V_1| < 2^256 + 2^228
         --           and C_1 in {-1, 0, 1}.
         --  Round 2: if C_1 = 1, then limbs_1 = V_1 - 2^256 < 2^228, and
         --           V_2 = limbs_1 + R256 < 2^228 + 2^225 < 2^256, so C_2 = 0.
         --           Symmetric argument for C_1 = -1.
         --  Round 3: with C_2 = 0, V_3 = limbs_2, so C_3 = 0 (no-op).
         --  Three rounds therefore converge to zero carry; the final
         --  iteration is defensive margin.
         for Round in 1 .. 3 loop
            for I in 0 .. 7 loop
               A (I) := A (I) + Carry * R256 (I);
            end loop;
            Carry := 0;
            for I in 0 .. 7 loop
               A (I) := A (I) + Carry;
               declare
                  function I64_To_U64 is new Ada.Unchecked_Conversion
                    (Interfaces.Integer_64, Interfaces.Unsigned_64);
                  function U64_To_I64 is new Ada.Unchecked_Conversion
                    (Interfaces.Unsigned_64, Interfaces.Integer_64);
                  U : constant Interfaces.Unsigned_64 :=
                    I64_To_U64 (Interfaces.Integer_64 (A (I)));
                  Lo32    : constant Interfaces.Unsigned_64 :=
                    Interfaces.Shift_Right (U, 32);
                  Sign_Ext : constant Interfaces.Unsigned_64 :=
                    0 - Interfaces.Shift_Right (U, 63);
                  Shifted  : constant Interfaces.Unsigned_64 :=
                    Lo32 or (Sign_Ext and 16#FFFF_FFFF_0000_0000#);
               begin
                  Carry := I64 (U64_To_I64 (Shifted));
               end;
               A (I) := A (I) - Carry * I64 (2 ** 32);
            end loop;
         end loop;
      end;

      --  Store into field element
      for I in Limb_Index loop
         Tmp.L (I) := Limb (A (Natural (I)));
      end loop;

      --  Final reduction to [0, p)
      Reduce (Tmp);
      Reduce (Tmp);
      Reduce (Tmp);

      R := Tmp;
   end Solinas_Reduce;

   ---------------------------------------------------------------------------
   --  Mul — R = A * B mod p
   ---------------------------------------------------------------------------

   procedure Mul (A, B : in Field_Element; R : out Field_Element) is
      Wide : Wide_Limb_Array;
   begin
      Mul_Wide (A.L, B.L, Wide);
      Solinas_Reduce (Wide, R);
   end Mul;

   ---------------------------------------------------------------------------
   --  Sqr — R = A^2 mod p
   ---------------------------------------------------------------------------

   procedure Sqr (A : in Field_Element; R : out Field_Element) is
   begin
      Mul (A, A, R);
   end Sqr;

   ---------------------------------------------------------------------------
   --  Inv — R = A^(-1) mod p via Fermat: A^(p-2) mod p
   --
   --  p - 2 = FFFFFFFF 00000001 00000000 00000000
   --          00000000 FFFFFFFF FFFFFFFF FFFFFFFD
   ---------------------------------------------------------------------------

   procedure Inv (A : in Field_Element; R : out Field_Element) is
      pragma SPARK_Mode (Off);
      X1   : Field_Element renames A;
      X2   : Field_Element;
      X4   : Field_Element;
      X8   : Field_Element;
      X16  : Field_Element;
      X32  : Field_Element;
      T    : Field_Element;

      procedure Sqr_N (V : in out Field_Element; N : Positive) is
         Tmp_S : Field_Element;
      begin
         for Unused in 1 .. N loop
            Sqr (V, Tmp_S);
            V := Tmp_S;
         end loop;
      end Sqr_N;

   begin
      --  x2 = a^(2^2-1) = a^3
      Sqr (X1, X2);
      Mul (X2, X1, T);
      X2 := T;

      --  x4 = a^(2^4-1) = a^15
      T := X2;
      Sqr_N (T, 2);
      Mul (T, X2, X4);

      --  x8 = a^(2^8-1) = a^255
      T := X4;
      Sqr_N (T, 4);
      Mul (T, X4, X8);

      --  x16 = a^(2^16-1)
      T := X8;
      Sqr_N (T, 8);
      Mul (T, X8, X16);

      --  x32 = a^(2^32-1)
      T := X16;
      Sqr_N (T, 16);
      Mul (T, X16, X32);

      --  p-2 = 2^256 - 2^224 + 2^192 + 2^96 - 3
      --      = (2^64 - 2^32 + 1) * 2^192  +  (2^96 - 3)
      --  Top part: a^(FFFFFFFF00000001) then shift left 192
      --  Bottom part: a^(FFFFFFFFFFFFFFFFFFFFFFFD) = a^(2^96-3)

      --  Top: a^(2^64 - 2^32 + 1)
      T := X32;
      Sqr_N (T, 32);
      declare
         Tmp_M : Field_Element;
      begin
         Mul (T, X1, Tmp_M);
         T := Tmp_M;
      end;

      --  Shift to top of 256-bit exponent
      Sqr_N (T, 192);        -- T = a^((2^64-2^32+1)*2^192)

      --  Build bottom part: a^(2^96 - 3)
      declare
         E     : Field_Element;
         R30   : Field_Element;
         R_FD  : Field_Element;
         Tmp_M : Field_Element;
      begin
         --  a^(2^64-1)
         E := X32;
         Sqr_N (E, 32);
         Mul (E, X32, Tmp_M);
         E := Tmp_M;

         --  a^(2^96-2^32)
         Sqr_N (E, 32);

         --  Build a^(2^32-3) = a^(FFFFFFFD)
         --  2^32-3 = 4*(2^30-1)+1
         R30 := X16;
         Sqr_N (R30, 8);
         Mul (R30, X8, Tmp_M);
         R30 := Tmp_M;
         Sqr_N (R30, 4);
         Mul (R30, X4, Tmp_M);
         R30 := Tmp_M;
         Sqr_N (R30, 2);
         Mul (R30, X2, Tmp_M);
         R30 := Tmp_M;
         R_FD := R30;
         Sqr_N (R_FD, 2);
         Mul (R_FD, X1, Tmp_M);
         R_FD := Tmp_M;

         --  a^(2^96-2^32 + 2^32-3) = a^(2^96-3)
         Mul (E, R_FD, Tmp_M);
         E := Tmp_M;

         --  Combine: a^((2^64-2^32+1)*2^192 + 2^96-3) = a^(p-2)
         Mul (T, E, Tmp_M);
         T := Tmp_M;
      end;

      R := T;
   end Inv;

   ---------------------------------------------------------------------------
   --  From_Bytes — big-endian 32 bytes to Field_Element (little-endian limbs)
   ---------------------------------------------------------------------------

   procedure From_Bytes (B : in Byte_Array_32; R : out Field_Element) is
   begin
      for I in Limb_Index loop
         declare
            Base : constant Natural := 28 - Natural (I) * 4;
            B0 : constant Byte_Offset := Byte_Offset (Base);
            B1 : constant Byte_Offset := Byte_Offset (Base + 1);
            B2 : constant Byte_Offset := Byte_Offset (Base + 2);
            B3 : constant Byte_Offset := Byte_Offset (Base + 3);
         begin
            R.L (I) := Limb (B (B0)) * 2 ** 24
                     or Limb (B (B1)) * 2 ** 16
                     or Limb (B (B2)) * 2 ** 8
                     or Limb (B (B3));
         end;
      end loop;
      --  Ensure result is in [0, p) for correct Equal/Is_Zero behavior
      Reduce (R);
   end From_Bytes;

   ---------------------------------------------------------------------------
   --  From_Bytes_Checked — parse and verify canonical (< p) encoding
   ---------------------------------------------------------------------------

   procedure From_Bytes_Checked
     (B     : in  Byte_Array_32;
      R     : out Field_Element;
      Valid : out Boolean)
   is
      Borrow : DLimb := 0;
   begin
      --  Parse bytes into R without reduction, so we can check < p.
      for I in Limb_Index loop
         declare
            Base : constant Natural := 28 - Natural (I) * 4;
            B0 : constant Byte_Offset := Byte_Offset (Base);
            B1 : constant Byte_Offset := Byte_Offset (Base + 1);
            B2 : constant Byte_Offset := Byte_Offset (Base + 2);
            B3 : constant Byte_Offset := Byte_Offset (Base + 3);
         begin
            R.L (I) := Limb (B (B0)) * 2 ** 24
                     or Limb (B (B1)) * 2 ** 16
                     or Limb (B (B2)) * 2 ** 8
                     or Limb (B (B3));
         end;
      end loop;

      --  Constant-time comparison R < p via limb-wise subtraction.
      --  If the final borrow = 1, then R < p (canonical).
      for I in Limb_Index loop
         declare
            D : constant DLimb :=
              DLimb (R.L (I)) - DLimb (Curve_P (I)) - Borrow;
         begin
            Borrow := DLimb (Limb_From_DLimb_Hi (D) and 1);
         end;
      end loop;
      Valid := Borrow = 1;

      --  Reduce R regardless so the out-parameter is always canonical.
      Reduce (R);
   end From_Bytes_Checked;

   ---------------------------------------------------------------------------
   --  To_Bytes — Field_Element to big-endian 32 bytes
   ---------------------------------------------------------------------------

   procedure To_Bytes (A : in Field_Element; B : out Byte_Array_32) is
      T : Field_Element := A;
   begin
      B := [others => 0];
      Reduce (T);
      for I in Limb_Index loop
         declare
            Base : constant Natural := 28 - Natural (I) * 4;
            V    : constant Limb := T.L (I);
         begin
            B (Byte_Offset (Base))     :=
              Byte (Interfaces.Shift_Right
                (Interfaces.Unsigned_32 (V), 24) and 16#FF#);
            B (Byte_Offset (Base + 1)) :=
              Byte (Interfaces.Shift_Right
                (Interfaces.Unsigned_32 (V), 16) and 16#FF#);
            B (Byte_Offset (Base + 2)) :=
              Byte (Interfaces.Shift_Right
                (Interfaces.Unsigned_32 (V), 8) and 16#FF#);
            B (Byte_Offset (Base + 3)) :=
              Byte (Interfaces.Unsigned_32 (V) and 16#FF#);
         end;
      end loop;
   end To_Bytes;

   ---------------------------------------------------------------------------
   --  Equal — constant-time comparison
   ---------------------------------------------------------------------------

   function Equal (A, B : Field_Element) return Boolean is
      Diff : Limb := 0;
   begin
      for I in Limb_Index loop
         Diff := Diff or (A.L (I) xor B.L (I));
      end loop;
      return Diff = 0;
   end Equal;

   ---------------------------------------------------------------------------
   --  Is_Zero — constant-time
   ---------------------------------------------------------------------------

   function Is_Zero (A : Field_Element) return Boolean is
      Acc : Limb := 0;
   begin
      for I in Limb_Index loop
         Acc := Acc or A.L (I);
      end loop;
      return Acc = 0;
   end Is_Zero;

   function Is_Zero_Mask (A : Field_Element) return Limb is
      Acc : Limb := 0;
      U   : Interfaces.Unsigned_32;
   begin
      for I in Limb_Index loop
         Acc := Acc or A.L (I);
      end loop;
      --  Fold any set bit into bit 0, then invert.
      U := Interfaces.Unsigned_32 (Acc);
      U := U or Interfaces.Shift_Right (U, 16);
      U := U or Interfaces.Shift_Right (U, 8);
      U := U or Interfaces.Shift_Right (U, 4);
      U := U or Interfaces.Shift_Right (U, 2);
      U := U or Interfaces.Shift_Right (U, 1);
      return 1 - (Limb (U) and 1);
   end Is_Zero_Mask;

   ---------------------------------------------------------------------------
   --  CT_Move — constant-time conditional move
   ---------------------------------------------------------------------------

   procedure CT_Move
     (Dst    : in out Field_Element;
      Src    : in     Field_Element;
      Choice : in     Limb)
   is
      Mask : Limb := 0 - Choice;
   begin
      --  Inspection_Point forces Mask to be live, preventing the
      --  compiler from speculatively specializing the loop based on
      --  Choice (which would reintroduce a secret-dependent branch).
      pragma Inspection_Point (Mask);
      for I in Limb_Index loop
         Dst.L (I) := Dst.L (I) xor (Mask and (Dst.L (I) xor Src.L (I)));
      end loop;
   end CT_Move;

   ---------------------------------------------------------------------------
   --  CT_Swap — constant-time conditional swap
   ---------------------------------------------------------------------------

   procedure CT_Swap
     (A, B   : in out Field_Element;
      Choice : in     Limb)
   is
      Mask : Limb := 0 - Choice;
      T    : Limb;
   begin
      pragma Inspection_Point (Mask);
      for I in Limb_Index loop
         T := Mask and (A.L (I) xor B.L (I));
         A.L (I) := A.L (I) xor T;
         B.L (I) := B.L (I) xor T;
      end loop;
   end CT_Swap;

end P256.Field;
