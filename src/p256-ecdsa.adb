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
     (Message : in  Ada.Streams.Stream_Element_Array;
      Digest  : out Byte_Array_32)
   with Pre => Message'First >= 0
               and then Message'Last <= SHA256.Max_Data_Length;

   procedure Hash_Message
     (Message : in  Ada.Streams.Stream_Element_Array;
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
      D         : Scalar_Value;
      Z         : Scalar_Value;
      K         : Scalar_Value;
      K_Inv     : Scalar_Value;
      R_Point   : Jacobian_Point;
      R_Aff     : Affine_Point;
      R_Bytes   : Byte_Array_32;
      R_Sc      : Scalar_Value;
      S_Sc      : Scalar_Value;
      Tmp       : Scalar_Value;
      Tmp2      : Scalar_Value;
      Hash_Red  : Byte_Array_32;
      DRBG      : P256.RFC6979.DRBG_State;
      Max_Tries : constant := 256;
   begin
      Sig := [others => 0];
      Valid := False;

      P256.Scalar.From_Bytes (SK, D);
      if not P256.Scalar.Is_Valid_Key (D) then
         return;
      end if;

      --  bits2octets: reduce hash mod n for both z and DRBG init
      P256.Scalar.From_Bytes (Hash, Z);
      P256.Scalar.Reduce (Z);
      P256.Scalar.To_Bytes (Z, Hash_Red);

      P256.RFC6979.Initialize (DRBG, SK, Hash_Red);

      for Try_Count in 1 .. Max_Tries loop
         P256.RFC6979.Next_K (DRBG, K);

         P256.Point.Base_Mult (K, R_Point);
         P256.Point.To_Affine (R_Point, R_Aff);

         P256.Field.To_Bytes (R_Aff.X, R_Bytes);
         P256.Scalar.From_Bytes (R_Bytes, R_Sc);
         P256.Scalar.Reduce (R_Sc);

         if not P256.Scalar.Is_Zero (R_Sc) then
            P256.Scalar.Inv (K, K_Inv);
            P256.Scalar.Mul (R_Sc, D, Tmp);
            P256.Scalar.Add (Z, Tmp, Tmp2);
            P256.Scalar.Mul (K_Inv, Tmp2, S_Sc);

            if not P256.Scalar.Is_Zero (S_Sc) then
               --  Low-S normalization: if S > n/2, replace with n - S
               --  to prevent signature malleability
               declare
                  R_Out, S_Out  : Byte_Array_32;
                  S_Neg         : Scalar_Value;
                  S_Bytes       : Byte_Array_32;
                  Neg_Bytes     : Byte_Array_32;
                  High_S        : Limb;
                  Borrow        : DLimb := 0;
               begin
                  --  Compute n - S
                  P256.Scalar.Sub (Scalar_Zero, S_Sc, S_Neg);
                  --  Compare S vs n-S by comparing their byte representations.
                  --  S > n/2 iff S > n-S, i.e., the big-endian S > big-endian (n-S).
                  P256.Scalar.To_Bytes (S_Sc, S_Bytes);
                  P256.Scalar.To_Bytes (S_Neg, Neg_Bytes);
                  --  Constant-time: if S_Bytes > Neg_Bytes, use S_Neg
                  --  Compare most-significant byte first; High_S=1 if S > n/2
                  High_S := 0;
                  declare
                     GT : Limb := 0;
                     LT : Limb := 0;
                     S_B, N_B : Limb;
                  begin
                     for J in Byte_Offset range 0 .. 31 loop
                        S_B := Limb (S_Bytes (J));
                        N_B := Limb (Neg_Bytes (J));
                        --  GT set if S > N-S (and no prior LT)
                        GT := GT or ((1 - LT) and (
                          Limb (Interfaces.Shift_Right (
                            Interfaces.Unsigned_32 (N_B - S_B), 31) and 1)));
                        LT := LT or ((1 - GT) and (
                          Limb (Interfaces.Shift_Right (
                            Interfaces.Unsigned_32 (S_B - N_B), 31) and 1)));
                     end loop;
                     High_S := GT;
                  end;
                  --  CT select: use S_Neg if High_S = 1
                  for I in Limb_Index loop
                     declare
                        Mask : constant Limb := 0 - High_S;
                     begin
                        S_Sc.L (I) := S_Sc.L (I) xor
                          (Mask and (S_Sc.L (I) xor S_Neg.L (I)));
                     end;
                  end loop;

                  P256.Scalar.To_Bytes (R_Sc, R_Out);
                  P256.Scalar.To_Bytes (S_Sc, S_Out);
                  Sig (0 .. 31) := R_Out;
                  Sig (32 .. 63) := S_Out;
               end;
               Valid := True;
               --  Zeroize secret material before returning
               D := Scalar_Zero;
               K := Scalar_Zero;
               K_Inv := Scalar_Zero;
               return;
            end if;
         end if;

         --  RFC 6979 step h.3: update DRBG state before retrying
         P256.RFC6979.Update (DRBG);
      end loop;

      --  Zeroize secret material on exhaustion
      D := Scalar_Zero;
      K := Scalar_Zero;
      K_Inv := Scalar_Zero;
   end Sign_Prehash;

   ---------------------------------------------------------------------------
   --  Sign — hash then sign
   ---------------------------------------------------------------------------

   procedure Sign
     (Sig     :    out Byte_Array_64;
      Message : in     Ada.Streams.Stream_Element_Array;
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
      Message : in     Ada.Streams.Stream_Element_Array;
      PK      : in     Byte_Array_64)
   is
      Hash : Byte_Array_32;
   begin
      Hash_Message (Message, Hash);
      Verify_Prehash (Result, Sig, Hash, PK);
   end Verify;

end P256.ECDSA;
