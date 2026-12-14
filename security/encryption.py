
import os
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def generate_key():
    return base64.b64encode(
        AESGCM.generate_key(bit_length=256)
    ).decode()


def encrypt_data(data, key):
    key_bytes = base64.b64decode(key)

    aes = AESGCM(key_bytes)

    nonce = os.urandom(12)

    encrypted_data = aes.encrypt(
        nonce,
        data.encode(),
        None
    )

    return base64.b64encode(
        nonce + encrypted_data
    ).decode()


def decrypt_data(encrypted_data, key):
    key_bytes = base64.b64decode(key)

    raw_data = base64.b64decode(encrypted_data)

    nonce = raw_data[:12]
    ciphertext = raw_data[12:]

    aes = AESGCM(key_bytes)

    decrypted = aes.decrypt(
        nonce,
        ciphertext,
        None
    )

    return decrypted.decode()
