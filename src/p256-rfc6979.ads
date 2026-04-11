--  P256.RFC6979 — Deterministic ECDSA nonce generation per RFC 6979
--
--  Uses HMAC-SHA-256 (from hmac_ada) as the internal HMAC-DRBG.
--  Produces a deterministic k in [1, n-1] given a private key and
--  message hash.

with Ada.Streams;

package P256.RFC6979 is

   pragma SPARK_Mode;

   type DRBG_State is private;

   --  Initialize the HMAC-DRBG state from private key and hash.
   --  Hash should already be reduced mod n (bits2octets).
   procedure Initialize
     (State       : out DRBG_State;
      Private_Key : in  Byte_Array_32;
      Hash_Reduced : in Byte_Array_32);

   --  Generate the next k candidate from the DRBG state.
   procedure Next_K
     (State : in out DRBG_State;
      K     : out Scalar_Value);

   --  Legacy one-shot interface: initialize and return the first valid k.
   procedure Generate_K
     (Private_Key : in  Byte_Array_32;
      Hash        : in  Byte_Array_32;
      K           : out Scalar_Value);

private

   subtype SEA is Ada.Streams.Stream_Element_Array;

   type DRBG_State is record
      V     : Ada.Streams.Stream_Element_Array (0 .. 31);
      K_Mac : Ada.Streams.Stream_Element_Array (0 .. 31);
   end record;

end P256.RFC6979;
