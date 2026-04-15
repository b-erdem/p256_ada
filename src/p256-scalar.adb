with Interfaces;

package body P256.Scalar is

   pragma SPARK_Mode;

   use type Interfaces.Unsigned_32;

   function W (V : Limb) return DLimb is (DLimb (V));

   ---------------------------------------------------------------------------
   --  Reduce mod n — constant-time
   ---------------------------------------------------------------------------

   procedure Reduce (A : in out Scalar_Val) is
      Borrow : DLimb := 0;
      Tmp    : Limb_Array;
      Mask   : Limb;
   begin
      for I in Limb_Index loop
         declare
            D : constant DLimb := W (A.L (I)) - W (Curve_N (I)) - Borrow;
         begin
            Tmp (I) := Limb_From_DLimb_Lo (D);
            Borrow := DLimb (Limb_From_DLimb_Hi (D) and 1);
         end;
      end loop;
      Mask := 0 - Limb (Borrow and 1);
      for I in Limb_Index loop
         A.L (I) := (A.L (I) and Mask) or (Tmp (I) and (not Mask));
      end loop;
   end Reduce;

   ---------------------------------------------------------------------------
   --  Add
   ---------------------------------------------------------------------------

   procedure Add (A, B : in Scalar_Val; R : out Scalar_Val) is
      Carry  : DLimb := 0;
      Borrow : DLimb := 0;
      Tmp    : Limb_Array;
      Mask   : Limb;
   begin
      for I in Limb_Index loop
         declare
            S : constant DLimb := W (A.L (I)) + W (B.L (I)) + Carry;
         begin
            R.L (I) := Limb_From_DLimb_Lo (S);
            Carry := DLimb (Limb_From_DLimb_Hi (S));
         end;
      end loop;
      --  Subtract n from R
      for I in Limb_Index loop
         declare
            D : constant DLimb := W (R.L (I)) - W (Curve_N (I)) - Borrow;
         begin
            Tmp (I) := Limb_From_DLimb_Lo (D);
            Borrow := DLimb (Limb_From_DLimb_Hi (D) and 1);
         end;
      end loop;
      --  Keep R if Borrow > Carry (sum < n), else use Tmp
      Mask := 0 - Limb ((Borrow - Carry) and 1);
      for I in Limb_Index loop
         R.L (I) := (R.L (I) and Mask) or (Tmp (I) and (not Mask));
      end loop;
   end Add;

   ---------------------------------------------------------------------------
   --  Sub
   ---------------------------------------------------------------------------

   procedure Sub (A, B : in Scalar_Val; R : out Scalar_Val) is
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
      Mask := 0 - Limb (Borrow and 1);
      Carry := 0;
      for I in Limb_Index loop
         declare
            S : constant DLimb :=
              W (R.L (I)) + W (Curve_N (I) and Mask) + Carry;
         begin
            R.L (I) := Limb_From_DLimb_Lo (S);
            Carry := DLimb (Limb_From_DLimb_Hi (S));
         end;
      end loop;
   end Sub;

   ---------------------------------------------------------------------------
   --  Schoolbook multiply producing 512-bit wide result, then reduce mod n
   --  using the relation: 2^256 ≡ R256 (mod n)
   ---------------------------------------------------------------------------

   procedure Mul (A, B : in Scalar_Val; R : out Scalar_Val) is
      pragma SPARK_Mode (Off);
      Wide : Wide_Limb_Array := [others => 0];
      Acc  : DLimb;

      --  2^256 mod n
      R256 : constant Limb_Array :=
        [0 => 16#039C_DAAF#,
         1 => 16#0C46_353D#,
         2 => 16#58E8_617B#,
         3 => 16#4319_0552#,
         4 => 16#0000_0000#,
         5 => 16#0000_0000#,
         6 => 16#FFFF_FFFF#,
         7 => 16#0000_0000#];

      --  Fold high half into low half using R256
      procedure Fold_High
        (W_In  : in     Wide_Limb_Array;
         W_Out :    out Wide_Limb_Array)
      is
         Lo, Hi : Limb_Array;
         C      : DLimb;
      begin
         W_Out := [others => 0];
         for I in Limb_Index loop
            Lo (I) := W_In (Wide_Index (I));
            Hi (I) := W_In (Wide_Index (Natural (I) + 8));
         end loop;

         --  Multiply Hi * R256
         for I in Limb_Index loop
            C := 0;
            for J in Limb_Index loop
               declare
                  Pos : constant Wide_Index :=
                    Wide_Index (Natural (I) + Natural (J));
               begin
                  C := C + W (W_Out (Pos)) + W (Hi (I)) * W (R256 (J));
                  W_Out (Pos) := Limb_From_DLimb_Lo (C);
                  C := DLimb (Limb_From_DLimb_Hi (C));
               end;
            end loop;
            W_Out (Wide_Index (Natural (I) + 8)) := Limb_From_DLimb_Lo (C);
         end loop;

         --  Add Lo
         C := 0;
         for I in Limb_Index loop
            declare
               S : constant DLimb :=
                 W (W_Out (Wide_Index (I))) + W (Lo (I)) + C;
            begin
               W_Out (Wide_Index (I)) := Limb_From_DLimb_Lo (S);
               C := DLimb (Limb_From_DLimb_Hi (S));
            end;
         end loop;
         for I in 8 .. 15 loop
            declare
               S : constant DLimb := W (W_Out (Wide_Index (I))) + C;
            begin
               W_Out (Wide_Index (I)) := Limb_From_DLimb_Lo (S);
               C := DLimb (Limb_From_DLimb_Hi (S));
            end;
         end loop;
      end Fold_High;

      W2, W3 : Wide_Limb_Array;
   begin
      --  Schoolbook multiply A * B -> Wide (512-bit)
      for I in Limb_Index loop
         Acc := 0;
         for J in Limb_Index loop
            declare
               Pos : constant Wide_Index :=
                 Wide_Index (Natural (I) + Natural (J));
            begin
               Acc := Acc + W (Wide (Pos)) + W (A.L (I)) * W (B.L (J));
               Wide (Pos) := Limb_From_DLimb_Lo (Acc);
               Acc := DLimb (Limb_From_DLimb_Hi (Acc));
            end;
         end loop;
         Wide (Wide_Index (Natural (I) + 8)) := Limb_From_DLimb_Lo (Acc);
      end loop;

      --  Fold high half repeatedly. Always execute fixed iteration count
      --  for constant-time behavior. Each fold reduces by ~32 bits.
      Fold_High (Wide, W2);
      for Round in 1 .. 10 loop
         Fold_High (W2, W3);
         W2 := W3;
      end loop;

      for I in Limb_Index loop
         R.L (I) := W2 (Wide_Index (I));
      end loop;

      Reduce (R);
      Reduce (R);
      Reduce (R);
   end Mul;

   ---------------------------------------------------------------------------
   --  Inv — R = A^(n-2) mod n via Fermat's little theorem
   ---------------------------------------------------------------------------

   procedure Inv (A : in Scalar_Val; R : out Scalar_Val) is
      pragma SPARK_Mode (Off);
      N_Minus_2 : constant Limb_Array :=
        [0 => 16#FC63_254F#,
         1 => 16#F3B9_CAC2#,
         2 => 16#A717_9E84#,
         3 => 16#BCE6_FAAD#,
         4 => 16#FFFF_FFFF#,
         5 => 16#FFFF_FFFF#,
         6 => 16#0000_0000#,
         7 => 16#FFFF_FFFF#];

      T      : Scalar_Val;
      Tmp_M  : Scalar_Val;
      Tmp_CT : Scalar_Val;
      Bit    : Limb;
      Mask   : Limb;
   begin
      T := (L => [0 => 1, others => 0]);

      for Bit_Pos in reverse 0 .. 255 loop
         Mul (T, T, Tmp_M);
         T := Tmp_M;

         declare
            Word_Idx : constant Limb_Index :=
              Limb_Index (Bit_Pos / 32);
            Bit_Idx  : constant Natural := Bit_Pos mod 32;
         begin
            Bit := Limb (Interfaces.Shift_Right
              (Interfaces.Unsigned_32 (N_Minus_2 (Word_Idx)),
               Bit_Idx) and 1);
         end;

         --  Always compute the multiply, then CT_Move the result
         Mul (T, A, Tmp_CT);
         Mask := 0 - Bit;
         for I in Limb_Index loop
            T.L (I) := T.L (I) xor (Mask and (T.L (I) xor Tmp_CT.L (I)));
         end loop;
      end loop;

      R := T;
   end Inv;

   ---------------------------------------------------------------------------
   --  From_Bytes / To_Bytes
   ---------------------------------------------------------------------------

   procedure From_Bytes (B : in Byte_Array_32; R : out Scalar_Val) is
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
      --  Ensure result is in [0, n) for correct Equal/Is_Zero behavior.
      --  Raw 256-bit input is in [0, 2^256) < 2*n, so one Reduce suffices.
      Reduce (R);
   end From_Bytes;

   procedure To_Bytes (A : in Scalar_Val; B : out Byte_Array_32) is
      T : Scalar_Val := A;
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
   --  Is_Zero / Equal / Is_Valid_Key
   ---------------------------------------------------------------------------

   function Is_Zero (A : Scalar_Val) return Boolean is
      Acc : Limb := 0;
   begin
      for I in Limb_Index loop
         Acc := Acc or A.L (I);
      end loop;
      return Acc = 0;
   end Is_Zero;

   function Equal (A, B : Scalar_Val) return Boolean is
      Diff : Limb := 0;
   begin
      for I in Limb_Index loop
         Diff := Diff or (A.L (I) xor B.L (I));
      end loop;
      return Diff = 0;
   end Equal;

   --  Core computation, returns (Nonzero_Mask, Less_Than_N_Mask) as Limbs.
   procedure Compute_Valid_Masks
     (A          : in  Scalar_Val;
      Nonzero    : out Limb;
      Less_Than_N : out Limb)
   is
      Acc    : Limb := 0;
      Borrow : DLimb := 0;
   begin
      for I in Limb_Index loop
         Acc := Acc or A.L (I);
      end loop;
      --  Non-zero mask: OR-shift cascade to fold Acc into a single bit
      declare
         U : Interfaces.Unsigned_32 := Interfaces.Unsigned_32 (Acc);
      begin
         U := U or Interfaces.Shift_Right (U, 16);
         U := U or Interfaces.Shift_Right (U, 8);
         U := U or Interfaces.Shift_Right (U, 4);
         U := U or Interfaces.Shift_Right (U, 2);
         U := U or Interfaces.Shift_Right (U, 1);
         Nonzero := Limb (U and 1);
      end;
      --  A - n: if borrow out = 1 then A < n
      for I in Limb_Index loop
         declare
            D : constant DLimb := W (A.L (I)) - W (Curve_N (I)) - Borrow;
         begin
            Borrow := DLimb (Limb_From_DLimb_Hi (D) and 1);
         end;
      end loop;
      Less_Than_N := Limb (Borrow and 1);
   end Compute_Valid_Masks;

   function Is_Valid_Key (A : Scalar_Val) return Boolean is
      Nonzero, Less_Than_N : Limb;
   begin
      Compute_Valid_Masks (A, Nonzero, Less_Than_N);
      --  Non-short-circuit AND on masks: both must be 1 for validity.
      return (Nonzero and Less_Than_N) = 1;
   end Is_Valid_Key;

   function Is_Valid_Key_Mask (A : Scalar_Val) return Limb is
      Nonzero, Less_Than_N : Limb;
   begin
      Compute_Valid_Masks (A, Nonzero, Less_Than_N);
      return Nonzero and Less_Than_N;
   end Is_Valid_Key_Mask;

end P256.Scalar;
