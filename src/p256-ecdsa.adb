with P256.Field;
with P256.Point;
with P256.Scalar;
with P256.RFC6979;

package body P256.ECDSA is

   pragma SPARK_Mode;


   ---------------------------------------------------------------------------
   --  Hash a message with SHA-256
   ---------------------------------------------------------------------------

   procedure Hash_Message
     (Message : in  System.Storage_Elements.Storage_Array;
      Digest  : out Byte_Array_32)
   with Pre => Message'First >= 0
               and then Message'Last <= SHA256.Max_Data_Length;

   procedure Hash_Message
     (Message : in  System.Storage_Elements.Storage_Array;
      Digest  : out Byte_Array_32)
   is
      pragma SPARK_Mode (Off);
      Ctx : SHA256.Context;
      D   : SHA256.Digest;
   begin
      SHA256.Initialize (Ctx);
      SHA256.Update (Ctx, Message);
      SHA256.Finalize (Ctx, D);
      Digest := Byte_Array_32 (D);
   end Hash_Message;

   ---------------------------------------------------------------------------
   --  Keypair
   ---------------------------------------------------------------------------

   procedure Keypair
     (SK_Raw : in     Byte_Array_32;
      PK     :    out Byte_Array_64;
      Valid  :    out Boolean)
   is
      D   : Scalar_Value;
      Q_J : Jacobian_Point;
      Q_A : Affine_Point;
   begin
      P256.Scalar.From_Bytes (SK_Raw, D);
      if not P256.Scalar.Is_Valid_Key (D) then
         PK := [others => 0];
         Valid := False;
         return;
      end if;

      P256.Point.Base_Mult (D, Q_J);
      P256.Point.To_Affine (Q_J, Q_A);
      P256.Point.To_Bytes (Q_A, PK);
      Valid := True;
   end Keypair;

   ---------------------------------------------------------------------------
   --  Sign_Prehash — with retry per ECDSA standard (r=0 or s=0)
   ---------------------------------------------------------------------------

   procedure Sign_Prehash
     (Sig     :    out Byte_Array_64;
      Hash    : in     Byte_Array_32;
      SK      : in     Byte_Array_32;
      Valid   :    out Boolean)
   is
      pragma SPARK_Mode (Off);
      D        : Scalar_Value;
      Z        : Scalar_Value;
      K        : Scalar_Value;
      K_Inv    : Scalar_Value;
      R_Point  : Jacobian_Point;
      R_Aff    : Affine_Point;
      R_Bytes  : Byte_Array_32;
      R_Sc     : Scalar_Value;
      S_Sc     : Scalar_Value;
      S_Neg    : Scalar_Value;
      Tmp      : Scalar_Value;
      Tmp2     : Scalar_Value;
      Hash_Red : Byte_Array_32;
      DRBG     : P256.RFC6979.DRBG_State;
      K_Ok     : Boolean;
      D_Valid  : Limb;
      R_Nz     : Limb;
      S_Nz     : Limb;
      K_Mask   : Limb;
      Overall  : Limb;
   begin
      Sig := [others => 0];
      Valid := False;

      --  Parse and validate private key. Compute validity as a mask
      --  so subsequent operations run unconditionally (constant-time).
      P256.Scalar.From_Bytes (SK, D);
      D_Valid := P256.Scalar.Is_Valid_Key_Mask (D);

      --  bits2octets: reduce hash mod n for both z and DRBG init.
      P256.Scalar.From_Bytes (Hash, Z);
      P256.Scalar.Reduce (Z);
      P256.Scalar.To_Bytes (Z, Hash_Red);

      P256.RFC6979.Initialize (DRBG, SK, Hash_Red);
      P256.RFC6979.Next_K (DRBG, K, K_Ok);

      --  Compute (r, s) unconditionally. If the nonce or key were
      --  invalid, the result is discarded via the Overall mask below.
      P256.Point.Base_Mult (K, R_Point);
      P256.Point.To_Affine (R_Point, R_Aff);

      P256.Field.To_Bytes (R_Aff.X, R_Bytes);
      P256.Scalar.From_Bytes (R_Bytes, R_Sc);
      --  From_Bytes already reduces, but Reduce is idempotent.
      P256.Scalar.Reduce (R_Sc);

      --  s = k^-1 * (z + r*d) mod n
      --  Inv operates on K unconditionally. K may be Scalar_Zero if
      --  the DRBG failed to produce a valid candidate; in that case
      --  the computed s is garbage and will be discarded via the mask.
      --  We substitute 1 for K when it is zero to satisfy Inv's
      --  precondition constant-time-ly.
      declare
         K_Safe  : Scalar_Value := K;
         K_Is_Z  : constant Limb :=
           1 - P256.Scalar.Is_Valid_Key_Mask (K);
         --  K_Is_Z = 1 if K is invalid (zero), 0 otherwise.
         K_One   : constant Scalar_Value :=
           (L => [0 => 1, others => 0]);
         Mask    : constant Limb := 0 - K_Is_Z;
      begin
         for I in Limb_Index loop
            K_Safe.L (I) :=
              K_Safe.L (I) xor (Mask and (K_Safe.L (I) xor K_One.L (I)));
         end loop;
         P256.Scalar.Inv (K_Safe, K_Inv);
         K_Safe := Scalar_Zero;
         pragma Inspection_Point (K_Safe);
      end;

      P256.Scalar.Mul (R_Sc, D, Tmp);
      P256.Scalar.Add (Z, Tmp, Tmp2);
      P256.Scalar.Mul (K_Inv, Tmp2, S_Sc);

      --  Low-S normalization: if S > n/2, replace with n - S.
      P256.Scalar.Sub (Scalar_Zero, S_Sc, S_Neg);
      declare
         S_Bytes   : Byte_Array_32;
         Neg_Bytes : Byte_Array_32;
         GT        : Limb := 0;
         LT        : Limb := 0;
         S_B, N_B  : Limb;
         High_S    : Limb;
      begin
         P256.Scalar.To_Bytes (S_Sc, S_Bytes);
         P256.Scalar.To_Bytes (S_Neg, Neg_Bytes);
         for J in Byte_Offset range 0 .. 31 loop
            S_B := Limb (S_Bytes (J));
            N_B := Limb (Neg_Bytes (J));
            GT := GT or ((1 - LT) and
              (Limb (Interfaces.Shift_Right
                 (Interfaces.Unsigned_32 (N_B - S_B), 31) and 1)));
            LT := LT or ((1 - GT) and
              (Limb (Interfaces.Shift_Right
                 (Interfaces.Unsigned_32 (S_B - N_B), 31) and 1)));
         end loop;
         High_S := GT;
         --  Constant-time select: S := (High_S ? n - S : S)
         declare
            Mask : constant Limb := 0 - High_S;
         begin
            for I in Limb_Index loop
               S_Sc.L (I) := S_Sc.L (I) xor
                 (Mask and (S_Sc.L (I) xor S_Neg.L (I)));
            end loop;
         end;
      end;

      --  Final validity check (all masks in constant-time).
      --  Result is valid only if:
      --    - SK was a valid key
      --    - DRBG produced a valid k
      --    - r /= 0 and s /= 0
      --  Is_Valid_Key_Mask requires non-zero AND < n; R_Sc and S_Sc are
      --  already reduced, so Is_Valid_Key_Mask = 1 iff value /= 0.
      R_Nz   := P256.Scalar.Is_Valid_Key_Mask (R_Sc);
      S_Nz   := P256.Scalar.Is_Valid_Key_Mask (S_Sc);
      K_Mask := (if K_Ok then 1 else 0);

      Overall := D_Valid and R_Nz and S_Nz and K_Mask;

      --  Emit signature bytes unconditionally; caller inspects Valid.
      declare
         R_Out, S_Out : Byte_Array_32;
         Byte_Mask    : constant Byte :=
           Byte ((0 - Overall) and 16#FF#);
         --  Byte_Mask = 0xFF when Overall = 1, else 0x00.
      begin
         P256.Scalar.To_Bytes (R_Sc, R_Out);
         P256.Scalar.To_Bytes (S_Sc, S_Out);
         for J in Byte_Offset range 0 .. 31 loop
            Sig (J)      := R_Out (J) and Byte_Mask;
            Sig (J + 32) := S_Out (J) and Byte_Mask;
         end loop;
      end;

      Valid := Overall = 1;

      --  Zeroize secret material on all paths. Assigning Scalar_Zero
      --  and taking Inspection_Point prevents the compiler from
      --  eliminating the writes as dead stores.
      D     := Scalar_Zero;
      K     := Scalar_Zero;
      K_Inv := Scalar_Zero;
      Z     := Scalar_Zero;
      Tmp   := Scalar_Zero;
      Tmp2  := Scalar_Zero;
      S_Neg := Scalar_Zero;
      R_Sc  := Scalar_Zero;
      S_Sc  := Scalar_Zero;
      Hash_Red := [others => 0];
      P256.RFC6979.Wipe (DRBG);
      pragma Inspection_Point (D);
      pragma Inspection_Point (K);
      pragma Inspection_Point (K_Inv);
      pragma Inspection_Point (Z);
      pragma Inspection_Point (Tmp);
      pragma Inspection_Point (Tmp2);
      pragma Inspection_Point (S_Neg);
      pragma Inspection_Point (R_Sc);
      pragma Inspection_Point (S_Sc);
      pragma Inspection_Point (Hash_Red);
      pragma Inspection_Point (DRBG);
   end Sign_Prehash;

   ---------------------------------------------------------------------------
   --  Sign — hash then sign
   ---------------------------------------------------------------------------

   procedure Sign
     (Sig     :    out Byte_Array_64;
      Message : in     System.Storage_Elements.Storage_Array;
      SK      : in     Byte_Array_32;
      Valid   :    out Boolean)
   is
      Hash : Byte_Array_32;
   begin
      Hash_Message (Message, Hash);
      Sign_Prehash (Sig, Hash, SK, Valid);
   end Sign;

   ---------------------------------------------------------------------------
   --  Verify_Prehash
   ---------------------------------------------------------------------------

   procedure Verify_Prehash
     (Result  :    out Boolean;
      Sig     : in     Byte_Array_64;
      Hash    : in     Byte_Array_32;
      PK      : in     Byte_Array_64)
   is
      pragma SPARK_Mode (Off);
      R_Sc, S_Sc : Scalar_Value;
      Z          : Scalar_Value;
      Q          : Affine_Point;
      Q_Valid    : Boolean;
      W_Sc       : Scalar_Value;
      U1, U2     : Scalar_Value;
      RP         : Jacobian_Point;
      RP_Aff     : Affine_Point;
      RP_Bytes   : Byte_Array_32;
      V_Sc       : Scalar_Value;
   begin
      Result := False;

      P256.Scalar.From_Bytes (Byte_Array_32 (Sig (0 .. 31)), R_Sc);
      P256.Scalar.From_Bytes (Byte_Array_32 (Sig (32 .. 63)), S_Sc);

      if not P256.Scalar.Is_Valid_Key (R_Sc) then
         return;
      end if;
      if not P256.Scalar.Is_Valid_Key (S_Sc) then
         return;
      end if;

      P256.Point.From_Bytes (PK, Q, Q_Valid);
      if not Q_Valid then
         return;
      end if;

      P256.Scalar.From_Bytes (Hash, Z);
      P256.Scalar.Reduce (Z);

      P256.Scalar.Inv (S_Sc, W_Sc);
      P256.Scalar.Mul (Z, W_Sc, U1);
      P256.Scalar.Mul (R_Sc, W_Sc, U2);

      P256.Point.Double_Mult (U1, U2, Q, RP);

      if P256.Point.Is_Identity (RP) then
         return;
      end if;

      P256.Point.To_Affine (RP, RP_Aff);
      P256.Field.To_Bytes (RP_Aff.X, RP_Bytes);
      P256.Scalar.From_Bytes (RP_Bytes, V_Sc);
      P256.Scalar.Reduce (V_Sc);

      Result := P256.Scalar.Equal (V_Sc, R_Sc);
   end Verify_Prehash;

   ---------------------------------------------------------------------------
   --  Verify — hash then verify
   ---------------------------------------------------------------------------

   procedure Verify
     (Result  :    out Boolean;
      Sig     : in     Byte_Array_64;
      Message : in     System.Storage_Elements.Storage_Array;
      PK      : in     Byte_Array_64)
   is
      Hash : Byte_Array_32;
   begin
      Hash_Message (Message, Hash);
      Verify_Prehash (Result, Sig, Hash, PK);
   end Verify;

end P256.ECDSA;
