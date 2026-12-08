import hashlib
import hmac
import secrets
import json
import base64


# 1. Generate simulated keys
def generate_keys():
    alice_key = secrets.token_bytes(32)
    bob_key = secrets.token_bytes(32)

    print("[1] Keys generated successfully.")

    return alice_key, bob_key


# 2. Load medical document
def load_document():
    document = (
        "FICTIONAL MEDICAL REPORT\n"
        "Patient: Test Patient\n"
        "Age: 35\n"
        "Diagnosis: Routine check-up\n"
        "Result: No serious condition detected."
    )

    with open("medical_report.txt", "w") as file:
        file.write(document)

    print("[2] Medical document loaded.")

    return document.encode()


# 3. Create digital signature
def sign_document(document, alice_key):
    signature = hmac.new(
        alice_key,
        document,
        hashlib.sha256
    ).hexdigest()

    print("[3] Digital signature created.")

    return signature


# 4. Simulated encryption
def encrypt_document(document, bob_key):

    aes_key = secrets.token_bytes(32)

    encrypted_document = bytes(
        value ^ aes_key[i % len(aes_key)]
        for i, value in enumerate(document)
    )

    encrypted_key = bytes(
        value ^ bob_key[i % len(bob_key)]
        for i, value in enumerate(aes_key)
    )

    nonce = secrets.token_bytes(12)

    authentication_tag = hmac.new(
        aes_key,
        nonce + encrypted_document,
        hashlib.sha256
    ).hexdigest()

    print("[4] Document encrypted successfully.")
    print("[5] Encryption key protected.")

    return encrypted_document, encrypted_key, aes_key, nonce, authentication_tag


# 5. Save encrypted package
def save_package(encrypted_document, encrypted_key,
                 nonce, signature, authentication_tag):

    package = {
        "encrypted_document": base64.b64encode(
            encrypted_document
        ).decode(),

        "encrypted_key": base64.b64encode(
            encrypted_key
        ).decode(),

        "nonce": base64.b64encode(nonce).decode(),

        "signature": signature,

        "authentication_tag": authentication_tag
    }

    with open("medical_package.json", "w") as file:
        json.dump(package, file, indent=4)

    print("[6] Package saved successfully.")


# 6. Decrypt document
def decrypt_document(encrypted_document, aes_key):

    document = bytes(
        value ^ aes_key[i % len(aes_key)]
        for i, value in enumerate(encrypted_document)
    )

    return document


# 7. Verify digital signature
def verify_signature(document, signature, alice_key):

    expected_signature = hmac.new(
        alice_key,
        document,
        hashlib.sha256
    ).hexdigest()

    if hmac.compare_digest(signature, expected_signature):
        print("Signature verification: VALID")
    else:
        print("Signature verification: INVALID")


# 8. Tampering test
def tampering_test(encrypted_document, aes_key, nonce):

    print("\n--- Tampering Test ---")

    modified_document = bytearray(encrypted_document)
    modified_document[0] ^= 1

    new_tag = hmac.new(
        aes_key,
        nonce + bytes(modified_document),
        hashlib.sha256
    ).hexdigest()

    original_tag = hmac.new(
        aes_key,
        nonce + encrypted_document,
        hashlib.sha256
    ).hexdigest()

    if not hmac.compare_digest(new_tag, original_tag):
        print("Tampering detected!")
        print("Document integrity: FAILED")
    else:
        print("Document integrity: VALID")


# Main program
def main():

    print("===================================")
    print(" SECURE MEDICAL DOCUMENT EXCHANGE")
    print("===================================")

    alice_key, bob_key = generate_keys()

    document = load_document()

    signature = sign_document(
        document,
        alice_key
    )

    (encrypted_document, encrypted_key,
     aes_key, nonce, authentication_tag) = encrypt_document(
        document,
        bob_key
    )

    save_package(
        encrypted_document,
        encrypted_key,
        nonce,
        signature,
        authentication_tag
    )
    print("\n--- Recipient side: Dr. Bob ---")

    recovered_document = decrypt_document(
        encrypted_document,
        aes_key
    )

    print("Document decrypted successfully.")

    verify_signature(
        recovered_document,
        signature,
        alice_key
    )

    tampering_test(
        encrypted_document,
        aes_key,
        nonce
    )

    print("\nProgram completed successfully.")


if __name__ == "__main__":
    main()