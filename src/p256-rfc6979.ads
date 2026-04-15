--  P256.RFC6979 — Deterministic ECDSA nonce generation per RFC 6979
--
--  Uses HMAC-SHA-256 (from hmac_ada) as the internal HMAC-DRBG.
--  Produces a deterministic k in [1, n-1] given a private key and
--  message hash.

with System.Storage_Elements;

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
   --  Runs a fixed bounded number of HMAC iterations (constant-time).
   --  On success, Ok = True and K holds a valid scalar in [1, n-1].
   --  On failure (astronomically unlikely for P-256), Ok = False.
   procedure Next_K
     (State : in out DRBG_State;
      K     : out Scalar_Value;
      Ok    : out Boolean);

   --  Update DRBG state per RFC 6979 step h.3 (K = HMAC(K, V||0x00),
   --  V = HMAC(K, V)). Call before Next_K when retrying after the
   --  application rejects a valid-range k (e.g., r=0 or s=0).
   procedure Update
     (State : in out DRBG_State);

   --  Zeroize DRBG state (defense-in-depth secret wiping).
   procedure Wipe (State : in out DRBG_State);

   --  Legacy one-shot interface: initialize and return the first valid k.
   procedure Generate_K
     (Private_Key : in  Byte_Array_32;
      Hash        : in  Byte_Array_32;
      K           : out Scalar_Value);

private

   subtype SEA is System.Storage_Elements.Storage_Array;

   type DRBG_State is record
      V     : System.Storage_Elements.Storage_Array (0 .. 31);
      K_Mac : System.Storage_Elements.Storage_Array (0 .. 31);
   end record;

end P256.RFC6979;
