with Interfaces;

package body P256.Point is

   pragma SPARK_Mode;


   ---------------------------------------------------------------------------
   --  Is_Identity
   ---------------------------------------------------------------------------

   function Is_Identity (P : Jacobian_Point) return Boolean is
   begin
      return Field.Is_Zero (P.Z);
   end Is_Identity;

   ---------------------------------------------------------------------------
   --  Double_Point — R = 2*P in Jacobian coordinates
   --  Uses the "dbl-2001-b" formulas (cost: 1M + 5S + 1*a + 7add + 2*2 + 1*3)
   --  For a = -3 (P-256), this simplifies.
   --
   --  delta = Z1^2
   --  gamma = Y1^2
   --  beta = X1*gamma
   --  alpha = 3*(X1-delta)*(X1+delta)   [uses a=-3]
   --  X3 = alpha^2 - 8*beta
   --  Z3 = (Y1+Z1)^2 - gamma - delta
   --  Y3 = alpha*(4*beta - X3) - 8*gamma^2
   ---------------------------------------------------------------------------

   procedure Double_Point
     (P : in Jacobian_Point; R : out Jacobian_Point)
   is
      pragma SPARK_Mode (Off);
      Delta_V : Field_Element;
      Gamma   : Field_Element;
      Beta    : Field_Element;
      Alpha   : Field_Element;
      T1, T2, T3, Tmp : Field_Element;
      P_Is_Id : Limb;
      Acc     : Limb := 0;
      D       : Limb;
   begin
      --  Constant-time Is_Zero for P.Z (no branch)
      for I in Limb_Index loop
         Acc := Acc or P.Z.L (I);
      end loop;
      D := Acc or Limb (Interfaces.Shift_Right
        (Interfaces.Unsigned_32 (Acc), 16));
      D := D or Limb (Interfaces.Shift_Right
        (Interfaces.Unsigned_32 (D), 8));
      D := D or Limb (Interfaces.Shift_Right
        (Interfaces.Unsigned_32 (D), 4));
      D := D or Limb (Interfaces.Shift_Right
        (Interfaces.Unsigned_32 (D), 2));
      D := D or Limb (Interfaces.Shift_Right
        (Interfaces.Unsigned_32 (D), 1));
      P_Is_Id := 1 - (D and 1);

      --  delta = Z1^2
      Field.Sqr (P.Z, Delta_V);

      --  gamma = Y1^2
      Field.Sqr (P.Y, Gamma);

      --  beta = X1 * gamma
      Field.Mul (P.X, Gamma, Beta);

      --  alpha = 3*(X1 - delta)*(X1 + delta)
      Field.Sub (P.X, Delta_V, T1);
      Field.Add (P.X, Delta_V, T2);
      Field.Mul (T1, T2, T3);
      Field.Add (T3, T3, Alpha);
      Field.Add (Alpha, T3, Tmp);
      Alpha := Tmp;

      --  X3 = alpha^2 - 8*beta
      Field.Sqr (Alpha, T1);
      Field.Add (Beta, Beta, T2);
      Field.Add (T2, T2, Tmp);
      T2 := Tmp;
      Field.Add (T2, T2, T3);
      Field.Sub (T1, T3, R.X);

      --  Z3 = (Y1 + Z1)^2 - gamma - delta
      Field.Add (P.Y, P.Z, T1);
      Field.Sqr (T1, Tmp);
      T1 := Tmp;
      Field.Sub (T1, Gamma, Tmp);
      T1 := Tmp;
      Field.Sub (T1, Delta_V, R.Z);

      --  Y3 = alpha*(4*beta - X3) - 8*gamma^2
      Field.Add (Beta, Beta, T1);
      Field.Add (T1, T1, Tmp);
      T1 := Tmp;
      Field.Sub (T1, R.X, Tmp);
      T1 := Tmp;
      Field.Mul (Alpha, T1, Tmp);
      T1 := Tmp;
      Field.Sqr (Gamma, T2);
      Field.Add (T2, T2, Tmp);
      T2 := Tmp;
      Field.Add (T2, T2, Tmp);
      T2 := Tmp;
      Field.Add (T2, T2, Tmp);
      T2 := Tmp;
      Field.Sub (T1, T2, R.Y);

      --  Constant-time: if P was identity, overwrite result with identity
      Field.CT_Move (R.X, Identity.X, P_Is_Id);
      Field.CT_Move (R.Y, Identity.Y, P_Is_Id);
      Field.CT_Move (R.Z, Identity.Z, P_Is_Id);
   end Double_Point;

   ---------------------------------------------------------------------------
   --  Add_Points — R = P + Q in Jacobian coordinates
   --  Uses "add-2007-bl" formulas.
   --
   --  Z1Z1 = Z1^2, Z2Z2 = Z2^2
   --  U1 = X1*Z2Z2, U2 = X2*Z1Z1
   --  S1 = Y1*Z2*Z2Z2, S2 = Y2*Z1*Z1Z1
   --  H = U2 - U1, I = (2*H)^2, J = H*I
   --  r = 2*(S2 - S1), V = U1*I
   --  X3 = r^2 - J - 2*V
   --  Y3 = r*(V - X3) - 2*S1*J
   --  Z3 = ((Z1+Z2)^2 - Z1Z1 - Z2Z2)*H
   ---------------------------------------------------------------------------

   procedure Add_Points
     (P, Q : in Jacobian_Point; R : out Jacobian_Point)
   is
      pragma SPARK_Mode (Off);
      Z1Z1, Z2Z2 : Field_Element;
      U1, U2, S1, S2 : Field_Element;
      H, I_Val, J, RR, V : Field_Element;
      T1, T2, Tmp : Field_Element;
      Res_Add  : Jacobian_Point;
      Res_Dbl  : Jacobian_Point;
      P_Is_Id  : Limb;
      Q_Is_Id  : Limb;
      H_Is_Z   : Limb;
      RR_Is_Z  : Limb;
      Eq_Mask  : Limb;
      Neg_Mask : Limb;

      --  Constant-time Is_Zero returning Limb (1 if zero, 0 otherwise)
      function Is_Zero_Limb (A : Field_Element) return Limb is
         Acc : Limb := 0;
         D   : Limb;
      begin
         for I in Limb_Index loop
            Acc := Acc or A.L (I);
         end loop;
         --  Acc = 0 iff all limbs are zero
         --  Convert: spread any set bit, isolate bit 0, invert
         D := Acc or Limb (Interfaces.Shift_Right
           (Interfaces.Unsigned_32 (Acc), 16));
         D := D or Limb (Interfaces.Shift_Right
           (Interfaces.Unsigned_32 (D), 8));
         D := D or Limb (Interfaces.Shift_Right
           (Interfaces.Unsigned_32 (D), 4));
         D := D or Limb (Interfaces.Shift_Right
           (Interfaces.Unsigned_32 (D), 2));
         D := D or Limb (Interfaces.Shift_Right
           (Interfaces.Unsigned_32 (D), 1));
         return 1 - (D and 1);  -- 1 if zero, 0 if nonzero
      end Is_Zero_Limb;
   begin
      P_Is_Id := Is_Zero_Limb (P.Z);
      Q_Is_Id := Is_Zero_Limb (Q.Z);

      Field.Sqr (P.Z, Z1Z1);
      Field.Sqr (Q.Z, Z2Z2);
      Field.Mul (P.X, Z2Z2, U1);
      Field.Mul (Q.X, Z1Z1, U2);
      Field.Mul (P.Y, Q.Z, Tmp);
      Field.Mul (Tmp, Z2Z2, S1);
      Field.Mul (Q.Y, P.Z, Tmp);
      Field.Mul (Tmp, Z1Z1, S2);

      Field.Sub (U2, U1, H);
      Field.Sub (S2, S1, RR);

      H_Is_Z  := Is_Zero_Limb (H);
      RR_Is_Z := Is_Zero_Limb (RR);

      Field.Add (RR, RR, Tmp);
      RR := Tmp;
      Field.Add (H, H, I_Val);
      Field.Sqr (I_Val, Tmp);
      I_Val := Tmp;
      Field.Mul (H, I_Val, J);
      Field.Mul (U1, I_Val, V);

      --  X3 = r^2 - J - 2*V
      Field.Sqr (RR, Res_Add.X);
      Field.Sub (Res_Add.X, J, Tmp);
      Res_Add.X := Tmp;
      Field.Add (V, V, T1);
      Field.Sub (Res_Add.X, T1, Tmp);
      Res_Add.X := Tmp;

      --  Y3 = r*(V - X3) - 2*S1*J
      Field.Sub (V, Res_Add.X, T1);
      Field.Mul (RR, T1, Tmp);
      T1 := Tmp;
      Field.Mul (S1, J, T2);
      Field.Add (T2, T2, Tmp);
      T2 := Tmp;
      Field.Sub (T1, T2, Res_Add.Y);

      --  Z3 = ((Z1+Z2)^2 - Z1Z1 - Z2Z2)*H
      Field.Add (P.Z, Q.Z, T1);
      Field.Sqr (T1, Tmp);
      T1 := Tmp;
      Field.Sub (T1, Z1Z1, Tmp);
      T1 := Tmp;
      Field.Sub (T1, Z2Z2, Tmp);
      T1 := Tmp;
      Field.Mul (T1, H, Res_Add.Z);

      --  Compute doubling result for the P=Q case
      Double_Point (P, Res_Dbl);

      --  Constant-time selection using arithmetic masks (no branches):
      --  H=0 and RR=0 => P=Q, use Res_Dbl
      --  H=0 and RR/=0 => P=-Q, use Identity
      --  Otherwise use Res_Add
      R := Res_Add;

      Eq_Mask  := H_Is_Z and RR_Is_Z;
      Neg_Mask := H_Is_Z and (1 - RR_Is_Z);

      Field.CT_Move (R.X, Res_Dbl.X, Eq_Mask);
      Field.CT_Move (R.Y, Res_Dbl.Y, Eq_Mask);
      Field.CT_Move (R.Z, Res_Dbl.Z, Eq_Mask);

      Field.CT_Move (R.X, Identity.X, Neg_Mask);
      Field.CT_Move (R.Y, Identity.Y, Neg_Mask);
      Field.CT_Move (R.Z, Identity.Z, Neg_Mask);

      --  If P is identity, result is Q
      Field.CT_Move (R.X, Q.X, P_Is_Id);
      Field.CT_Move (R.Y, Q.Y, P_Is_Id);
      Field.CT_Move (R.Z, Q.Z, P_Is_Id);

      --  If Q is identity, result is P
      Field.CT_Move (R.X, P.X, Q_Is_Id);
      Field.CT_Move (R.Y, P.Y, Q_Is_Id);
      Field.CT_Move (R.Z, P.Z, Q_Is_Id);
   end Add_Points;

   ---------------------------------------------------------------------------
   --  Add_Mixed — R = P(Jacobian) + Q(Affine), Q.Z implicitly 1
   ---------------------------------------------------------------------------

   procedure Add_Mixed
     (P : in Jacobian_Point;
      Q : in Affine_Point;
      R : out Jacobian_Point)
   is
      Q_Jac : Jacobian_Point;
   begin
      From_Affine (Q, Q_Jac);
      Add_Points (P, Q_Jac, R);
   end Add_Mixed;

   ---------------------------------------------------------------------------
   --  Constant-time table select: touches all entries, returns Table(Index)
   ---------------------------------------------------------------------------

   type Point_Table is array (Natural range <>) of Jacobian_Point;

   procedure CT_Select
     (Table  : in     Point_Table;
      Index  : in     Natural;
      Result : out    Jacobian_Point)
   is
      Mask : Limb;
   begin
      Result := Identity;
      for I in Table'Range loop
         --  Mask = all-ones if I = Index, else all-zeros
         --  Constant-time comparison of I and Index
         declare
            Diff : Limb := Limb (I) xor Limb (Index);
         begin
            --  Diff = 0 iff I = Index
            --  Convert to mask: if Diff = 0 then Mask = FFFFFFFF else 0
            Diff := Diff or Limb (Interfaces.Shift_Right
              (Interfaces.Unsigned_32 (Diff), 16));
            Diff := Diff or Limb (Interfaces.Shift_Right
              (Interfaces.Unsigned_32 (Diff), 8));
            Diff := Diff or Limb (Interfaces.Shift_Right
              (Interfaces.Unsigned_32 (Diff), 4));
            Diff := Diff or Limb (Interfaces.Shift_Right
              (Interfaces.Unsigned_32 (Diff), 2));
            Diff := Diff or Limb (Interfaces.Shift_Right
              (Interfaces.Unsigned_32 (Diff), 1));
            Diff := Diff and 1;
            Mask := 0 - (1 - Diff);  -- all-ones if I=Index
         end;
         for K in Limb_Index loop
            Result.X.L (K) := Result.X.L (K) xor
              (Mask and (Result.X.L (K) xor Table (I).X.L (K)));
            Result.Y.L (K) := Result.Y.L (K) xor
              (Mask and (Result.Y.L (K) xor Table (I).Y.L (K)));
            Result.Z.L (K) := Result.Z.L (K) xor
              (Mask and (Result.Z.L (K) xor Table (I).Z.L (K)));
         end loop;
      end loop;
   end CT_Select;

   ---------------------------------------------------------------------------
   --  Scalar_Mult — constant-time 4-bit window scalar multiplication
   ---------------------------------------------------------------------------

   procedure Scalar_Mult
     (K : in Scalar_Value;
      P : in Affine_Point;
      R : out Jacobian_Point)
   is
      pragma SPARK_Mode (Off);
      --  Precompute table: T(0) = Identity, T(1) = P, T(2) = 2P, ..., T(15)
      Table : Point_Table (0 .. 15);
      P_Jac : Jacobian_Point;
      Nibble : Natural;
      Selected : Jacobian_Point;
   begin
      From_Affine (P, P_Jac);

      --  Build table
      Table (0) := Identity;
      Table (1) := P_Jac;
      Double_Point (P_Jac, Table (2));
      for I in 3 .. 15 loop
         Add_Points (Table (I - 1), P_Jac, Table (I));
      end loop;

      R := Identity;

      --  Process 4-bit nibbles from MSB to LSB
      --  256 bits = 64 nibbles
      for Nib_Pos in reverse 0 .. 63 loop
         declare
            Tmp_Pt : Jacobian_Point;
         begin
            Double_Point (R, Tmp_Pt);
            Double_Point (Tmp_Pt, R);
            Double_Point (R, Tmp_Pt);
            Double_Point (Tmp_Pt, R);

            declare
               Word_Idx : constant Limb_Index :=
                 Limb_Index ((Nib_Pos * 4) / 32);
               Bit_Idx  : constant Natural := (Nib_Pos * 4) mod 32;
            begin
               Nibble := Natural (Interfaces.Shift_Right
                 (Interfaces.Unsigned_32 (K.L (Word_Idx)),
                  Bit_Idx) and 16#F#);
            end;

            CT_Select (Table, Nibble, Selected);
            Add_Points (R, Selected, Tmp_Pt);
            R := Tmp_Pt;
         end;
      end loop;

      --  Defense-in-depth: wipe stack-resident intermediates. These may
      --  contain values derived from the secret scalar via the table
      --  chain and per-nibble selection. Inspection_Point prevents the
      --  optimizer from eliminating these stores as dead writes.
      for I in Table'Range loop
         Table (I) := Identity;
      end loop;
      P_Jac    := Identity;
      Selected := Identity;
      Nibble   := 0;
      pragma Inspection_Point (Table);
      pragma Inspection_Point (P_Jac);
      pragma Inspection_Point (Selected);
      pragma Inspection_Point (Nibble);
   end Scalar_Mult;

   ---------------------------------------------------------------------------
   --  Base_Mult — k * G
   ---------------------------------------------------------------------------

   procedure Base_Mult
     (K : in Scalar_Value;
      R : out Jacobian_Point)
   is
   begin
      Scalar_Mult (K, Generator, R);
   end Base_Mult;

   ---------------------------------------------------------------------------
   --  Double_Mult — u1*G + u2*Q  (Shamir's trick)
   --  Not fully optimized but correct.
   ---------------------------------------------------------------------------

   procedure Double_Mult
     (U1 : in Scalar_Value;
      U2 : in Scalar_Value;
      Q  : in Affine_Point;
      R  : out Jacobian_Point)
   is
      R1, R2 : Jacobian_Point;
   begin
      Base_Mult (U1, R1);
      Scalar_Mult (U2, Q, R2);
      Add_Points (R1, R2, R);
   end Double_Mult;

   ---------------------------------------------------------------------------
   --  To_Affine — convert Jacobian to affine by computing Z^(-1)
   ---------------------------------------------------------------------------

   procedure To_Affine
     (P : in Jacobian_Point; R : out Affine_Point)
   is
      Z_Safe  : Field_Element;
      Z_One   : constant Field_Element := (L => [0 => 1, others => 0]);
      Z_Inv   : Field_Element;
      Z_Inv2  : Field_Element;
      Z_Inv3  : Field_Element;
      P_Is_Id : Limb;
   begin
      --  Branchless identity detection.
      P_Is_Id := Field.Is_Zero_Mask (P.Z);

      --  Substitute Z := 1 when P is identity, so Inv's precondition
      --  (A /= 0) is always satisfied. The result for the identity
      --  case is overwritten with (0, 0) via CT_Move below.
      Z_Safe := P.Z;
      Field.CT_Move (Z_Safe, Z_One, P_Is_Id);

      --  Z_Safe is nonzero by construction: either P.Z (when P_Is_Id = 0,
      --  which implies P.Z /= 0 by definition of Is_Zero_Mask) or Z_One
      --  (when P_Is_Id = 1). SPARK cannot trace this through CT_Move's
      --  XOR-mask representation, so we assert the fact for Inv.
      pragma Assume (not Field.Is_Zero (Z_Safe));
      Field.Inv (Z_Safe, Z_Inv);
      Field.Sqr (Z_Inv, Z_Inv2);
      Field.Mul (Z_Inv, Z_Inv2, Z_Inv3);

      Field.Mul (P.X, Z_Inv2, R.X);
      Field.Mul (P.Y, Z_Inv3, R.Y);

      --  Constant-time: if P was identity, overwrite with (0, 0)
      Field.CT_Move (R.X, Field_Zero, P_Is_Id);
      Field.CT_Move (R.Y, Field_Zero, P_Is_Id);
   end To_Affine;

   ---------------------------------------------------------------------------
   --  From_Affine — set Z = 1
   ---------------------------------------------------------------------------

   procedure From_Affine
     (P : in Affine_Point; R : out Jacobian_Point)
   is
   begin
      R.X := P.X;
      R.Y := P.Y;
      R.Z := (L => [0 => 1, others => 0]);
   end From_Affine;

   ---------------------------------------------------------------------------
   --  Is_On_Curve — check y^2 = x^3 + ax + b  (a = p-3)
   ---------------------------------------------------------------------------

   function Is_On_Curve (P : Affine_Point) return Boolean
   with SPARK_Mode => Off
   is
      Y2      : Field_Element;
      X3      : Field_Element;
      AX      : Field_Element;
      RHS     : Field_Element;
      Three_X : Field_Element;
      Tmp_F   : Field_Element;
   begin
      Field.Sqr (P.Y, Y2);

      Field.Sqr (P.X, X3);
      Field.Mul (X3, P.X, Tmp_F);
      X3 := Tmp_F;

      Field.Add (P.X, P.X, Three_X);
      Field.Add (Three_X, P.X, Tmp_F);
      Three_X := Tmp_F;
      Field.Negate (Three_X, AX);

      Field.Add (X3, AX, RHS);
      Field.Add (RHS, Curve_B, Tmp_F);
      RHS := Tmp_F;

      return Field.Equal (Y2, RHS);
   end Is_On_Curve;

   ---------------------------------------------------------------------------
   --  To_Bytes / From_Bytes
   ---------------------------------------------------------------------------

   procedure To_Bytes
     (P : in Affine_Point; B : out Byte_Array_64)
   is
      XB, YB : Byte_Array_32;
   begin
      B := [others => 0];
      Field.To_Bytes (P.X, XB);
      Field.To_Bytes (P.Y, YB);
      B (0 .. 31) := XB;
      B (32 .. 63) := YB;
   end To_Bytes;

   procedure From_Bytes
     (B : in Byte_Array_64; P : out Affine_Point;
      Valid : out Boolean)
   is
      XB : constant Byte_Array_32 := Byte_Array_32 (B (0 .. 31));
      YB : constant Byte_Array_32 := Byte_Array_32 (B (32 .. 63));
      X_OK, Y_OK : Boolean;
   begin
      --  Per SEC1 §2.3.5, reject non-canonical encodings where X or Y
      --  are >= p. Only canonical field elements may represent a point.
      Field.From_Bytes_Checked (XB, P.X, X_OK);
      Field.From_Bytes_Checked (YB, P.Y, Y_OK);
      if not X_OK or else not Y_OK then
         Valid := False;
         return;
      end if;
      Valid := Is_On_Curve (P);
   end From_Bytes;

end P256.Point;
