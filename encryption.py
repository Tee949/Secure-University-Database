
import os
import base64

#do we need path in this file?
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
#input the file directory of the secret.key file
# Store the encryption key separately from the database
KEY_FILE = Path(__file__).with_name("secret.key")


# Generate a 256-bit AES key
def generate_key():
    return AESGCM.generate_key(bit_length=256)


# Load an existing key or generate a new one
def load_key():
    if KEY_FILE.exists():
        key = KEY_FILE.read_bytes()

        # Validate the key
        AESGCM(key)

        return key

    key = generate_key()

    # Save the key for future use
    with open(KEY_FILE, "xb") as file:
        file.write(key)

    return key


# Encrypt a database field
def encrypt_field(value, key, context):
    if value is None:
        return None

    aes = AESGCM(key)
    # Generate a unique 12-byte nonce
    nonce = os.urandom(12)

    # Encrypt the value and authenticate its context
    encrypted = aes.encrypt(
        nonce,
        str(value).encode("utf-8"),
        context.encode("utf-8")
    )

    # Combine nonce and ciphertext
    token = nonce + encrypted

    # Convert to Base64 for SQLite TEXT storage
    return base64.b64encode(token).decode("utf-8")


# Decrypt a database field
def decrypt_field(token, key, context):
    if token is None:
        return None

    aes = AESGCM(key)

    # Decode Base64
    encrypted_data = base64.b64decode(token, validate=True)

    # Extract nonce and ciphertext
    if len(encrypted_data) < 28:
        raise ValueError("Invalid encrypted data.")

    nonce = encrypted_data[:12]
    encrypted = encrypted_data[12:]

    # Decrypt and authenticate
    decrypted = aes.decrypt(
        nonce,
        encrypted,
        context.encode("utf-8")
    )

    return decrypted.decode("utf-8")

#One important detail: secret.key must be backed up securely and must never be committed to Git. Add this to your .gitignore: