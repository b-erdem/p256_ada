with HMAC_SHA256;
with P256.Scalar;

package body P256.RFC6979 is

   pragma SPARK_Mode;


   ---------------------------------------------------------------------------
   --  Initialize — RFC 6979 Section 3.2 steps (a)-(g)
   --  Hash_Reduced must already be bits2octets(hash) = hash mod n as bytes.
   ---------------------------------------------------------------------------

   procedure Initialize
     (State        : out DRBG_State;
      Private_Key  : in  Byte_Array_32;
      Hash_Reduced : in  Byte_Array_32)
   is
      Buf_97 : SEA (0 .. 96) := [others => 0];
      Digest : HMAC_SHA256.HMAC_Digest;
   begin
      State.V     := [others => 16#01#];
      State.K_Mac := [others => 16#00#];

      --  Step (d): K = HMAC(K, V || 0x00 || int2octets(x) || bits2octets(h1))
      Buf_97 (0 .. 31)  := State.V;
      Buf_97 (32)        := 16#00#;
      Buf_97 (33 .. 64)  := SEA (Private_Key);
      Buf_97 (65 .. 96)  := SEA (Hash_Reduced);
      HMAC_SHA256.Compute
        (Key     => State.K_Mac,
         Message => Buf_97,
         Digest  => Digest);
      State.K_Mac := SEA (Digest);

      --  Step (e): V = HMAC(K, V)
      HMAC_SHA256.Compute
        (Key     => State.K_Mac,
         Message => State.V,
         Digest  => Digest);
      State.V := SEA (Digest);

      --  Step (f): K = HMAC(K, V || 0x01 || int2octets(x) || bits2octets(h1))
      Buf_97 (0 .. 31)  := State.V;
      Buf_97 (32)        := 16#01#;
      Buf_97 (33 .. 64)  := SEA (Private_Key);
      Buf_97 (65 .. 96)  := SEA (Hash_Reduced);
      HMAC_SHA256.Compute
        (Key     => State.K_Mac,
         Message => Buf_97,
         Digest  => Digest);
      State.K_Mac := SEA (Digest);

      --  Step (g): V = HMAC(K, V)
      HMAC_SHA256.Compute
        (Key     => State.K_Mac,
         Message => State.V,
         Digest  => Digest);
      State.V := SEA (Digest);
   end Initialize;

   ---------------------------------------------------------------------------
   --  Next_K — RFC 6979 Section 3.2 step (h)
   --  Returns the next valid k in [1, n-1], advancing the DRBG state.
   ---------------------------------------------------------------------------

   procedure Next_K
     (State : in out DRBG_State;
      K     : out Scalar_Value)
   is
      Digest    : HMAC_SHA256.HMAC_Digest;
      Candidate : Scalar_Value;
   begin
      loop
         --  V = HMAC(K, V)
         HMAC_SHA256.Compute
           (Key     => State.K_Mac,
            Message => State.V,
            Digest  => Digest);
         State.V := SEA (Digest);

         --  T = V (for SHA-256 with P-256, one block suffices)
         Scalar.From_Bytes (Byte_Array_32 (State.V), Candidate);

         if Scalar.Is_Valid_Key (Candidate) then
            K := Candidate;
            return;
         end if;

         --  Update K and V for retry
         declare
            Buf_33 : SEA (0 .. 32) := [others => 0];
         begin
            Buf_33 (0 .. 31) := State.V;
            Buf_33 (32)      := 16#00#;
            HMAC_SHA256.Compute
              (Key     => State.K_Mac,
               Message => Buf_33,
               Digest  => Digest);
            State.K_Mac := SEA (Digest);
         end;

         HMAC_SHA256.Compute
           (Key     => State.K_Mac,
            Message => State.V,
            Digest  => Digest);
         State.V := SEA (Digest);
      end loop;
   end Next_K;

   ---------------------------------------------------------------------------
   --  Update — RFC 6979 step h.3
   ---------------------------------------------------------------------------

   procedure Update
     (State : in out DRBG_State)
   is
      Digest : HMAC_SHA256.HMAC_Digest;
      Buf_33 : SEA (0 .. 32) := [others => 0];
   begin
      Buf_33 (0 .. 31) := State.V;
      Buf_33 (32)      := 16#00#;
      HMAC_SHA256.Compute
        (Key     => State.K_Mac,
         Message => Buf_33,
         Digest  => Digest);
      State.K_Mac := SEA (Digest);

      HMAC_SHA256.Compute
        (Key     => State.K_Mac,
         Message => State.V,
         Digest  => Digest);
      State.V := SEA (Digest);
   end Update;

   ---------------------------------------------------------------------------
   --  Generate_K — legacy one-shot interface
   --  Applies bits2octets: reduces hash mod n before feeding to DRBG.
   ---------------------------------------------------------------------------

   procedure Generate_K
     (Private_Key : in  Byte_Array_32;
      Hash        : in  Byte_Array_32;
      K           : out Scalar_Value)
   is
      H_Sc         : Scalar_Value;
      Hash_Reduced : Byte_Array_32;
      St           : DRBG_State;
   begin
      Scalar.From_Bytes (Hash, H_Sc);
      Scalar.Reduce (H_Sc);
      Scalar.To_Bytes (H_Sc, Hash_Reduced);

      Initialize (St, Private_Key, Hash_Reduced);
      Next_K (St, K);
   end Generate_K;

end P256.RFC6979;
