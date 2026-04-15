with Ada.Command_Line;
with Ada.Text_IO;
with System.Storage_Elements;
with Interfaces;
with P256;
with P256.Field;
with P256.Scalar;
with P256.Point;
with P256.ECDSA;

procedure Test_P256 is

   use Ada.Text_IO;
   use type System.Storage_Elements.Storage_Element;
   use type System.Storage_Elements.Storage_Array;
   use type System.Storage_Elements.Storage_Offset;
   use type Interfaces.Unsigned_8;
   use type P256.Limb;

   Pass_Count : Natural := 0;
   Fail_Count : Natural := 0;

   procedure Check (Name : String; Cond : Boolean) is
   begin
      if Cond then
         Pass_Count := Pass_Count + 1;
      else
         Put_Line ("FAIL: " & Name);
         Fail_Count := Fail_Count + 1;
      end if;
   end Check;

   function Hex_To_Bytes_32 (Hex : String) return P256.Byte_Array_32 is
      R : P256.Byte_Array_32 := [others => 0];

      function Hex_Digit (C : Character) return System.Storage_Elements.Storage_Element is
      begin
         case C is
            when '0' .. '9' =>
               return Character'Pos (C) - Character'Pos ('0');
            when 'a' .. 'f' =>
               return Character'Pos (C) - Character'Pos ('a') + 10;
            when 'A' .. 'F' =>
               return Character'Pos (C) - Character'Pos ('A') + 10;
            when others =>
               return 0;
         end case;
      end Hex_Digit;

   begin
      for I in 0 .. 31 loop
         declare
            Hi : constant System.Storage_Elements.Storage_Element :=
              Hex_Digit (Hex (Hex'First + I * 2));
            Lo : constant System.Storage_Elements.Storage_Element :=
              Hex_Digit (Hex (Hex'First + I * 2 + 1));
         begin
            R (System.Storage_Elements.Storage_Offset (I)) := Hi * 16 + Lo;
         end;
      end loop;
      return R;
   end Hex_To_Bytes_32;

   function Bytes_To_Hex (B : System.Storage_Elements.Storage_Array) return String
   is
      Hex_Chars : constant String := "0123456789abcdef";
      R : String (1 .. Natural (B'Length) * 2);
   begin
      for I in B'Range loop
         declare
            Idx : constant Natural :=
              Natural (I - B'First) * 2 + 1;
            V : constant Interfaces.Unsigned_8 := Interfaces.Unsigned_8 (B (I));
         begin
            R (Idx) := Hex_Chars
              (Natural (Interfaces.Shift_Right (V, 4)) + 1);
            R (Idx + 1) := Hex_Chars
              (Natural (V and 16#0F#) + 1);
         end;
      end loop;
      return R;
   end Bytes_To_Hex;

begin
   Put_Line ("=== P-256 Test Suite ===");
   New_Line;

   --  ========== Field Arithmetic Tests ==========
   Put_Line ("--- Field Arithmetic ---");

   --  Test: 0 + 0 = 0
   declare
      A, B, R : P256.Field_Element := P256.Field_Zero;
   begin
      P256.Field.Add (A, B, R);
      Check ("Field: 0 + 0 = 0", P256.Field.Is_Zero (R));
   end;

   --  Test: 1 + 1 = 2
   declare
      A : constant P256.Field_Element :=
        (L => [0 => 1, others => 0]);
      R : P256.Field_Element;
   begin
      P256.Field.Add (A, A, R);
      Check ("Field: 1 + 1 = 2", R.L (0) = 2);
   end;

   --  Test: field reduce (p mod p = 0)
   declare
      T : P256.Field_Element := (L => P256.Curve_P);
   begin
      P256.Field.Reduce (T);
      Check ("Field: p mod p = 0", P256.Field.Is_Zero (T));
   end;

   --  Test: 0 - 1 = p - 1
   declare
      Zero : constant P256.Field_Element := P256.Field_Zero;
      One  : constant P256.Field_Element :=
        (L => [0 => 1, others => 0]);
      R    : P256.Field_Element;
      Expected : P256.Field_Element;
   begin
      Expected.L := P256.Curve_P;
      Expected.L (0) := Expected.L (0) - 1;
      P256.Field.Sub (Zero, One, R);
      Check ("Field: 0 - 1 = p-1", P256.Field.Equal (R, Expected));
   end;

   --  Test: 1 * 1 = 1
   declare
      One : constant P256.Field_Element :=
        (L => [0 => 1, others => 0]);
      R   : P256.Field_Element;
   begin
      P256.Field.Mul (One, One, R);
      Check ("Field: 1 * 1 = 1", R.L (0) = 1
        and then R.L (1) = 0 and then R.L (7) = 0);
   end;

   --  Test: 2 * 3 = 6
   declare
      Two   : constant P256.Field_Element :=
        (L => [0 => 2, others => 0]);
      Three : constant P256.Field_Element :=
        (L => [0 => 3, others => 0]);
      R     : P256.Field_Element;
   begin
      P256.Field.Mul (Two, Three, R);
      Check ("Field: 2 * 3 = 6", R.L (0) = 6
        and then R.L (1) = 0);
   end;

   --  Test: inverse: inv(2) * 2 = 1
   declare
      Two     : constant P256.Field_Element :=
        (L => [0 => 2, others => 0]);
      Inv2    : P256.Field_Element;
      Product : P256.Field_Element;
      One     : constant P256.Field_Element :=
        (L => [0 => 1, others => 0]);
   begin
      P256.Field.Inv (Two, Inv2);
      P256.Field.Mul (Inv2, Two, Product);
      P256.Field.Reduce (Product);
      Check ("Field: inv(2) * 2 = 1", P256.Field.Equal (Product, One));
   end;

   --  Test: from_bytes/to_bytes round-trip
   declare
      Orig   : P256.Byte_Array_32 :=
        [0 => 16#01#, 31 => 16#FF#, others => 0];
      FE     : P256.Field_Element;
      Result : P256.Byte_Array_32;
   begin
      P256.Field.From_Bytes (Orig, FE);
      P256.Field.To_Bytes (FE, Result);
      Check ("Field: from/to_bytes round-trip", Orig = Result);
   end;

   New_Line;

   --  ========== Point Tests ==========
   Put_Line ("--- Point Operations ---");

   --  Test: generator is on curve
   Check ("Point: G is on curve",
     P256.Point.Is_On_Curve (P256.Generator));

   --  Test: 1*G = G
   declare
      One : constant P256.Scalar_Value :=
        (L => [0 => 1, others => 0]);
      R_J : P256.Jacobian_Point;
      R_A : P256.Affine_Point;
   begin
      P256.Point.Base_Mult (One, R_J);
      P256.Point.To_Affine (R_J, R_A);
      Check ("Point: 1*G = G",
        P256.Field.Equal (R_A.X, P256.Generator_X)
        and then P256.Field.Equal (R_A.Y, P256.Generator_Y));
   end;

   --  Test: 2*G is on curve
   declare
      Two : constant P256.Scalar_Value :=
        (L => [0 => 2, others => 0]);
      R_J : P256.Jacobian_Point;
      R_A : P256.Affine_Point;
   begin
      P256.Point.Base_Mult (Two, R_J);
      P256.Point.To_Affine (R_J, R_A);
      Check ("Point: 2*G is on curve",
        P256.Point.Is_On_Curve (R_A));
   end;

   --  Test: 2*G = G + G
   declare
      Two : constant P256.Scalar_Value :=
        (L => [0 => 2, others => 0]);
      R1_J, R2_J, G_J : P256.Jacobian_Point;
      R1_A, R2_A : P256.Affine_Point;
   begin
      P256.Point.Base_Mult (Two, R1_J);
      P256.Point.To_Affine (R1_J, R1_A);
      P256.Point.From_Affine (P256.Generator, G_J);
      P256.Point.Add_Points (G_J, G_J, R2_J);
      P256.Point.To_Affine (R2_J, R2_A);
      Check ("Point: 2*G = G + G",
        P256.Field.Equal (R1_A.X, R2_A.X)
        and then P256.Field.Equal (R1_A.Y, R2_A.Y));
   end;

   --  Test: known d*G from RFC 6979 A.2.5
   declare
      SK_Bytes : constant P256.Byte_Array_32 := Hex_To_Bytes_32
        ("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
      PK       : P256.Byte_Array_64;
      Valid    : Boolean;
      Expected_X : constant P256.Byte_Array_32 := Hex_To_Bytes_32
        ("60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6");
      Expected_Y : constant P256.Byte_Array_32 := Hex_To_Bytes_32
        ("7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299");
   begin
      P256.ECDSA.Keypair (SK_Bytes, PK, Valid);
      Check ("Point: keypair valid", Valid);
      if Valid then
         Check ("Point: d*G.x matches RFC 6979",
           P256.Byte_Array_32 (PK (0 .. 31)) = Expected_X);
         Check ("Point: d*G.y matches RFC 6979",
           P256.Byte_Array_32 (PK (32 .. 63)) = Expected_Y);
         if P256.Byte_Array_32 (PK (0 .. 31)) /= Expected_X then
            Put_Line ("  Got X: " & Bytes_To_Hex (PK (0 .. 31)));
            Put_Line ("  Exp X: " & Bytes_To_Hex (Expected_X));
         end if;
         if P256.Byte_Array_32 (PK (32 .. 63)) /= Expected_Y then
            Put_Line ("  Got Y: " & Bytes_To_Hex (PK (32 .. 63)));
            Put_Line ("  Exp Y: " & Bytes_To_Hex (Expected_Y));
         end if;
      end if;
   end;

   New_Line;

   --  ========== ECDSA Tests ==========
   Put_Line ("--- ECDSA ---");

   --  Test: RFC 6979 A.2.5 — sign "sample" with SHA-256
   declare
      SK_Bytes : constant P256.Byte_Array_32 := Hex_To_Bytes_32
        ("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
      Msg : constant System.Storage_Elements.Storage_Array (0 .. 5) :=
        [Character'Pos ('s'), Character'Pos ('a'), Character'Pos ('m'),
         Character'Pos ('p'), Character'Pos ('l'), Character'Pos ('e')];
      Sig   : P256.Byte_Array_64;
      Valid : Boolean;
      Expected_R : constant P256.Byte_Array_32 := Hex_To_Bytes_32
        ("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716");
      --  Low-S normalized: n - original_s (since original > n/2)
      Expected_S : constant P256.Byte_Array_32 := Hex_To_Bytes_32
        ("0834E36AD29A83BF2BC9385E491D6099C8FDF9D1ED67AA7EA5F51F93782857A9");
   begin
      P256.ECDSA.Sign (Sig, Msg, SK_Bytes, Valid);
      Check ("ECDSA: sign valid", Valid);
      if Valid then
         Check ("ECDSA: RFC6979 sig.r",
           P256.Byte_Array_32 (Sig (0 .. 31)) = Expected_R);
         Check ("ECDSA: RFC6979 sig.s",
           P256.Byte_Array_32 (Sig (32 .. 63)) = Expected_S);
         if P256.Byte_Array_32 (Sig (0 .. 31)) /= Expected_R then
            Put_Line ("  Got r: " & Bytes_To_Hex (Sig (0 .. 31)));
            Put_Line ("  Exp r: " & Bytes_To_Hex (Expected_R));
         end if;
         if P256.Byte_Array_32 (Sig (32 .. 63)) /= Expected_S then
            Put_Line ("  Got s: " & Bytes_To_Hex (Sig (32 .. 63)));
            Put_Line ("  Exp s: " & Bytes_To_Hex (Expected_S));
         end if;
      end if;
   end;

   --  Test: round-trip sign/verify
   declare
      SK_Bytes : constant P256.Byte_Array_32 := Hex_To_Bytes_32
        ("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
      PK    : P256.Byte_Array_64;
      Sig   : P256.Byte_Array_64;
      Valid : Boolean;
      Msg   : constant System.Storage_Elements.Storage_Array (0 .. 5) :=
        [Character'Pos ('s'), Character'Pos ('a'), Character'Pos ('m'),
         Character'Pos ('p'), Character'Pos ('l'), Character'Pos ('e')];
      Verify_OK : Boolean;
   begin
      P256.ECDSA.Keypair (SK_Bytes, PK, Valid);
      if Valid then
         P256.ECDSA.Sign (Sig, Msg, SK_Bytes, Valid);
         if Valid then
            P256.ECDSA.Verify (Verify_OK, Sig, Msg, PK);
            Check ("ECDSA: verify own signature", Verify_OK);

            --  Test: tampered message fails
            declare
               Bad_Msg : constant System.Storage_Elements.Storage_Array (0 .. 5) :=
                 [Character'Pos ('S'), Character'Pos ('a'),
                  Character'Pos ('m'), Character'Pos ('p'),
                  Character'Pos ('l'), Character'Pos ('e')];
            begin
               P256.ECDSA.Verify (Verify_OK, Sig, Bad_Msg, PK);
               Check ("ECDSA: tampered message rejected", not Verify_OK);
            end;

            --  Test: tampered signature fails
            declare
               Bad_Sig : P256.Byte_Array_64 := Sig;
            begin
               Bad_Sig (0) := Bad_Sig (0) xor 16#01#;
               P256.ECDSA.Verify (Verify_OK, Bad_Sig, Msg, PK);
               Check ("ECDSA: tampered signature rejected", not Verify_OK);
            end;
         else
            Check ("ECDSA: sign for verify test", False);
         end if;
      else
         Check ("ECDSA: keypair for verify test", False);
      end if;
   end;

   --  Test: wrong key verification fails
   declare
      SK1 : constant P256.Byte_Array_32 := Hex_To_Bytes_32
        ("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
      SK2 : constant P256.Byte_Array_32 := Hex_To_Bytes_32
        ("0000000000000000000000000000000000000000000000000000000000000001");
      PK1, PK2 : P256.Byte_Array_64;
      V1, V2   : Boolean;
      Sig      : P256.Byte_Array_64;
      Msg      : constant System.Storage_Elements.Storage_Array (0 .. 3) :=
        [Character'Pos ('t'), Character'Pos ('e'),
         Character'Pos ('s'), Character'Pos ('t')];
      Verify_OK : Boolean;
   begin
      P256.ECDSA.Keypair (SK1, PK1, V1);
      P256.ECDSA.Keypair (SK2, PK2, V2);
      if V1 and then V2 then
         P256.ECDSA.Sign (Sig, Msg, SK1, V1);
         if V1 then
            P256.ECDSA.Verify (Verify_OK, Sig, Msg, PK2);
            Check ("ECDSA: wrong key rejected", not Verify_OK);
         end if;
      end if;
   end;

   --  ============================================================
   --  Additional test cases for edge cases and coverage
   --  ============================================================

   Put_Line ("");
   Put_Line ("--- Edge Cases ---");

   --  Test: identity point operations
   declare
      G_Jac : P256.Jacobian_Point;
      Id    : P256.Jacobian_Point := P256.Point.Identity;
      R1, R2, R3 : P256.Jacobian_Point;
   begin
      P256.Point.From_Affine (P256.Generator, G_Jac);

      --  Identity + G = G
      P256.Point.Add_Points (Id, G_Jac, R1);
      declare
         A1, AG : P256.Affine_Point;
      begin
         P256.Point.To_Affine (R1, A1);
         P256.Point.To_Affine (G_Jac, AG);
         Check ("Point: Identity + G = G",
           P256.Field.Equal (A1.X, AG.X)
           and then P256.Field.Equal (A1.Y, AG.Y));
      end;

      --  G + Identity = G
      P256.Point.Add_Points (G_Jac, Id, R2);
      declare
         A2, AG : P256.Affine_Point;
      begin
         P256.Point.To_Affine (R2, A2);
         P256.Point.To_Affine (G_Jac, AG);
         Check ("Point: G + Identity = G",
           P256.Field.Equal (A2.X, AG.X)
           and then P256.Field.Equal (A2.Y, AG.Y));
      end;

      --  Double Identity = Identity
      P256.Point.Double_Point (Id, R3);
      Check ("Point: 2 * Identity = Identity",
        P256.Point.Is_Identity (R3));
   end;

   --  Test: P + (-P) = Identity
   declare
      G_Jac  : P256.Jacobian_Point;
      Neg_G  : P256.Jacobian_Point;
      R      : P256.Jacobian_Point;
   begin
      P256.Point.From_Affine (P256.Generator, G_Jac);
      --  -G has same X, negated Y, same Z
      Neg_G := G_Jac;
      P256.Field.Negate (G_Jac.Y, Neg_G.Y);
      P256.Point.Add_Points (G_Jac, Neg_G, R);
      Check ("Point: G + (-G) = Identity",
        P256.Point.Is_Identity (R));
   end;

   --  Test: n*G = Identity (fundamental group property)
   declare
      R : P256.Jacobian_Point;
      N_Scalar : P256.Scalar_Value;
   begin
      --  n as scalar (will reduce to 0 mod n)
      N_Scalar := (L => P256.Curve_N);
      P256.Point.Base_Mult (N_Scalar, R);
      Check ("Point: n * G = Identity",
        P256.Point.Is_Identity (R));
   end;

   --  Test: scalar arithmetic
   declare
      A, B, R, R2 : P256.Scalar_Value;
   begin
      --  1 + 0 = 1
      A := (L => [0 => 1, others => 0]);
      B := P256.Scalar_Zero;
      P256.Scalar.Add (A, B, R);
      Check ("Scalar: 1 + 0 = 1", P256.Scalar.Equal (R, A));

      --  1 - 1 = 0
      P256.Scalar.Sub (A, A, R);
      Check ("Scalar: 1 - 1 = 0", P256.Scalar.Is_Zero (R));

      --  1 * 1 = 1
      P256.Scalar.Mul (A, A, R);
      Check ("Scalar: 1 * 1 = 1", P256.Scalar.Equal (R, A));

      --  inv(1) = 1
      P256.Scalar.Inv (A, R);
      Check ("Scalar: inv(1) = 1", P256.Scalar.Equal (R, A));

      --  a * inv(a) = 1 for a = 7
      A := (L => [0 => 7, others => 0]);
      P256.Scalar.Inv (A, B);
      P256.Scalar.Mul (A, B, R);
      R2 := (L => [0 => 1, others => 0]);
      Check ("Scalar: 7 * inv(7) = 1", P256.Scalar.Equal (R, R2));
   end;

   --  Test: Is_Valid_Key edge cases
   declare
      Zero_Key : constant P256.Scalar_Value := P256.Scalar_Zero;
   begin
      Check ("Scalar: zero is not valid key",
        not P256.Scalar.Is_Valid_Key (Zero_Key));
   end;

   --  Test: field negate
   declare
      A, R, R2 : P256.Field_Element;
   begin
      A := P256.Generator_X;
      P256.Field.Negate (A, R);
      P256.Field.Add (A, R, R2);
      Check ("Field: a + (-a) = 0", P256.Field.Is_Zero (R2));
   end;

   --  Test: keypair with zero key fails
   declare
      SK : constant P256.Byte_Array_32 := [others => 0];
      PK : P256.Byte_Array_64;
      V  : Boolean;
   begin
      P256.ECDSA.Keypair (SK, PK, V);
      Check ("ECDSA: zero private key rejected", not V);
   end;

   --  Test: verify with invalid signature (r=0) fails
   declare
      PK  : P256.Byte_Array_64;
      Sig : P256.Byte_Array_64 := [others => 0];
      R   : Boolean;
      SK  : constant P256.Byte_Array_32 := Hex_To_Bytes_32
        ("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
      V   : Boolean;
      Msg : constant System.Storage_Elements.Storage_Array (0 .. 3) :=
        [Character'Pos ('t'), Character'Pos ('e'),
         Character'Pos ('s'), Character'Pos ('t')];
   begin
      P256.ECDSA.Keypair (SK, PK, V);
      if V then
         P256.ECDSA.Verify (R, Sig, Msg, PK);
         Check ("ECDSA: zero signature rejected", not R);
      end if;
   end;

   New_Line;
   Put_Line ("=== Results: "
     & Natural'Image (Pass_Count) & " passed,"
     & Natural'Image (Fail_Count) & " failed ===");

   if Fail_Count > 0 then
      Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
   end if;
end Test_P256;
