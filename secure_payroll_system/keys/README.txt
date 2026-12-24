Cryptographic keys (generated on first run - never shipped, never committed).

Created by: python seed_data.py   (or: python security.py --init-keys)

  private/kek_private.pem          RSA key-encryption key (unwraps the AES keys)
  private/transport_private.pem    RSA key for the encrypted socket handshake
  private/signing_private.pem      RSA key that signs approved payroll
  public/*.pem                     public halves; the client needs transport_public.pem
                                   and signing_public.pem
  wrapped/data_key.wrapped         AES-256 data key, RSA-OAEP wrapped
  wrapped/integrity_key.wrapped    integrity master key, RSA-OAEP wrapped

Set PAYROLL_KEY_PASSPHRASE before generating keys to store the private keys
encrypted. Deleting this folder makes the existing database unreadable.
Details: docs/PROTOCOL_AND_KEY_MANAGEMENT.md
