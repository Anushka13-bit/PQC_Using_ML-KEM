
import oqs
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes


# ------------------------------------
# STEP 1: Select the PQC algorithm
# ------------------------------------

algorithm = "ML-KEM-768"


# ------------------------------------
# STEP 2: Bob generates his key pair
# ------------------------------------

with oqs.KeyEncapsulation(algorithm) as bob:

    bob_public_key = bob.generate_keypair()

    print("\nBOB GENERATED KEYS")
    print("Public key size:", len(bob_public_key), "bytes")

    # ------------------------------------
    # STEP 3: Alice establishes a secret
    # ------------------------------------

    with oqs.KeyEncapsulation(algorithm) as alice:

        ciphertext, alice_secret = alice.encap_secret(
            bob_public_key
        )

        print("\nALICE GENERATED SHARED SECRET")
        print("KEM ciphertext size:", len(ciphertext), "bytes")

        # ------------------------------------
        # STEP 4: Derive AES encryption key
        # ------------------------------------

        salt = os.urandom(16)

        alice_aes_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=b"pqc-message-encryption"
        ).derive(alice_secret)

        # ------------------------------------
        # STEP 5: Alice encrypts a message
        # ------------------------------------

        message = b"Hello Bob! This is my first PQC message."

        nonce = os.urandom(12)

        aes = AESGCM(alice_aes_key)

        encrypted_message = aes.encrypt(
            nonce,
            message,
            None
        )

        print("\nENCRYPTED MESSAGE")
        print(encrypted_message.hex())

        # ------------------------------------
        # STEP 6: Bob recovers shared secret
        # ------------------------------------

        bob_secret = bob.decap_secret(ciphertext)

        print("\nSECRET VERIFICATION")
        print("Secrets match:", alice_secret == bob_secret)

        # ------------------------------------
        # STEP 7: Bob derives the same AES key
        # ------------------------------------

        bob_aes_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=b"pqc-message-encryption"
        ).derive(bob_secret)

        # ------------------------------------
        # STEP 8: Bob decrypts the message
        # ------------------------------------

        bob_aes = AESGCM(bob_aes_key)

        decrypted_message = bob_aes.decrypt(
            nonce,
            encrypted_message,
            None
        )

        print("\nBOB DECRYPTED MESSAGE")
        print(decrypted_message.decode())

        print("\nSUCCESS: PQC MESSAGE EXCHANGE COMPLETED!")
