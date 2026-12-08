# Exercise 05
# Secure Password and File Integrity Manager

import hashlib
import secrets
import hmac
import json
import os
import getpass


PASSWORD_FILE = "password_data.json"
MANIFEST_FILE = "file_manifest.json"

ITERATIONS = 600000


# 1. Register a password

def register_password():
    password = getpass.getpass("Enter password: ")

    salt = secrets.token_bytes(16)

    password_hash = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode(),
        salt,
        ITERATIONS
    )

    data = {
        "salt": salt.hex(),
        "hash": password_hash.hex(),
        "iterations": ITERATIONS
    }

    with open(PASSWORD_FILE, "w") as file:
        json.dump(data, file)

    print("Password registered successfully.")


# 2. Verify a password

def verify_password():
    if not os.path.exists(PASSWORD_FILE):
        print("No password record found.")
        return

    with open(PASSWORD_FILE, "r") as file:
        data = json.load(file)

    password = getpass.getpass("Enter password to verify: ")

    salt = bytes.fromhex(data["salt"])

    stored_hash = bytes.fromhex(data["hash"])

    iterations = data["iterations"]

    new_hash = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode(),
        salt,
        iterations
    )

    if hmac.compare_digest(new_hash, stored_hash):
        print("Password verified successfully.")
    else:
        print("Incorrect password.")


# 3. Calculate file hash

def calculate_file_hash():
    file_path = input("Enter file path: ")

    if not os.path.exists(file_path):
        print("File not found.")
        return

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256.update(chunk)

    file_hash = sha256.hexdigest()

    data = {
        "filename": os.path.basename(file_path),
        "hash": file_hash
    }

    with open(MANIFEST_FILE, "w") as file:
        json.dump(data, file)

    print("File hash calculated successfully.")
    print("SHA-256:", file_hash)


# 4. Verify file integrity

def verify_file_integrity():
    if not os.path.exists(MANIFEST_FILE):
        print("No file manifest found.")
        return

    with open(MANIFEST_FILE, "r") as file:
        data = json.load(file)

    file_path = input("Enter file path: ")

    if not os.path.exists(file_path):
        print("File not found.")
        return

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256.update(chunk)

    current_hash = sha256.hexdigest()

    if hmac.compare_digest(current_hash, data["hash"]):
        print("File is unchanged.")
    else:
        print("File has been modified.")


# 5. Demonstrate the avalanche effect

def avalanche_effect():
    message1 = "HELLO"
    message2 = "HELLA"

    hash1 = hashlib.sha256(message1.encode()).digest()
    hash2 = hashlib.sha256(message2.encode()).digest()

    different_bits = bin(
        int.from_bytes(hash1, 'big') ^
        int.from_bytes(hash2, 'big')
    ).count('1')

    print("Message 1:", message1)
    print("Hash 1:", hash1.hex())

    print("\nMessage 2:", message2)
    print("Hash 2:", hash2.hex())

    print("\nNumber of different bits:", different_bits)


# Main Menu

while True:

    print("\n===== Secure Password and File Integrity Manager =====")
    print("1. Register a password")
    print("2. Verify a password")
    print("3. Calculate file hash")
    print("4. Verify file integrity")
    print("5. Demonstrate the avalanche effect")
    print("0. Exit")

    choice = input("Enter your choice: ")

    if choice == "1":
        register_password()

    elif choice == "2":
        verify_password()

    elif choice == "3":
        calculate_file_hash()

    elif choice == "4":
        verify_file_integrity()

    elif choice == "5":
        avalanche_effect()

    elif choice == "0":
        print("Application closed.")
        break

    else:
        print("Invalid choice. Please try again.")