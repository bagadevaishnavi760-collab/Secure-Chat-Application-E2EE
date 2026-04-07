import os
import base64
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

class CryptoUtil:
    """
    Utility class handling all cryptographic operations.
    - RSA for key exchange (encrypting symmetric keys).
    - AES-GCM for fast, authenticated symmetric message encryption.
    """

    @staticmethod
    def generate_rsa_key_pair():
        """Generates a 2048-bit RSA key pair. Returns (pem_private_key, pem_public_key) in bytes."""
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )
        public_key = private_key.public_key()
        
        pem_private = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        
        pem_public = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return pem_private, pem_public

    @staticmethod
    def load_public_key(pem_public_bytes: bytes):
        """Loads a PEM formatted public key."""
        return serialization.load_pem_public_key(pem_public_bytes)

    @staticmethod
    def load_private_key(pem_private_bytes: bytes):
        """Loads a PEM formatted private key."""
        return serialization.load_pem_private_key(pem_private_bytes, password=None)

    @staticmethod
    def generate_aes_key() -> bytes:
        """Generates a 256-bit AES key for symmetric encryption."""
        return AESGCM.generate_key(bit_length=256)

    @staticmethod
    def rsa_encrypt(public_key, plaintext: bytes) -> bytes:
        """Encrypts data using RSA public key (OAEP Padding). Used for key exchange."""
        ciphertext = public_key.encrypt(
            plaintext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        return ciphertext

    @staticmethod
    def rsa_decrypt(private_key, ciphertext: bytes) -> bytes:
        """Decrypts data using RSA private key (OAEP Padding)."""
        plaintext = private_key.decrypt(
            ciphertext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        return plaintext

    @staticmethod
    def aes_encrypt(key: bytes, plaintext: bytes) -> bytes:
        """Encrypts data using AES-GCM (Authenticated Encryption). Nonce is prepended."""
        aesgcm = AESGCM(key)
        nonce = os.urandom(12) # 96-bit nonce is standard for GCM
        ciphertext = aesgcm.encrypt(nonce, plaintext, None)
        return nonce + ciphertext

    @staticmethod
    def aes_decrypt(key: bytes, encrypted_data: bytes) -> bytes:
        """Decrypts AES-GCM data. Expects 12-byte nonce prepended."""
        aesgcm = AESGCM(key)
        nonce = encrypted_data[:12]
        ciphertext = encrypted_data[12:]
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
        return plaintext
