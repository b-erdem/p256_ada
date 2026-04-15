--  P256.ECDSA — ECDSA sign and verify for P-256
--
--  Uses deterministic nonces (RFC 6979) via HMAC-SHA-256.
--  Message is pre-hashed with SHA-256 before signing.

with System.Storage_Elements;
with Interfaces;
with SHA256;

package P256.ECDSA is

   pragma SPARK_Mode;

   use type System.Storage_Elements.Storage_Offset;

   ---------------------------------------------------------------------------
   --  Keypair generation from raw private key
   ---------------------------------------------------------------------------

   --  Compute public key Q = d*G from 32-byte private key
   procedure Keypair
     (SK_Raw : in     Byte_Array_32;
      PK     :    out Byte_Array_64;
      Valid  :    out Boolean);

   ---------------------------------------------------------------------------
   --  Sign — produce ECDSA signature
   ---------------------------------------------------------------------------

   --  Sign a message (arbitrary length). Internally hashes with SHA-256.
   procedure Sign
     (Sig     :    out Byte_Array_64;
      Message : in     System.Storage_Elements.Storage_Array;
      SK      : in     Byte_Array_32;
      Valid   :    out Boolean)
   with Pre => Message'First >= 0
               and then Message'Last <= SHA256.Max_Data_Length
               and then Interfaces.Unsigned_64 (Message'Length) <=
                 SHA256.Max_Message_Bytes;

   --  Sign a pre-hashed message (32-byte SHA-256 hash)
   procedure Sign_Prehash
     (Sig     :    out Byte_Array_64;
      Hash    : in     Byte_Array_32;
      SK      : in     Byte_Array_32;
      Valid   :    out Boolean);

   ---------------------------------------------------------------------------
   --  Verify — check ECDSA signature
   ---------------------------------------------------------------------------

   --  Verify a message signature. Internally hashes with SHA-256.
   procedure Verify
     (Result  :    out Boolean;
      Sig     : in     Byte_Array_64;
      Message : in     System.Storage_Elements.Storage_Array;
      PK      : in     Byte_Array_64)
   with Pre => Message'First >= 0
               and then Message'Last <= SHA256.Max_Data_Length
               and then Interfaces.Unsigned_64 (Message'Length) <=
                 SHA256.Max_Message_Bytes;

   --  Verify with pre-hashed message
   procedure Verify_Prehash
     (Result  :    out Boolean;
      Sig     : in     Byte_Array_64;
      Hash    : in     Byte_Array_32;
      PK      : in     Byte_Array_64);

end P256.ECDSA;
