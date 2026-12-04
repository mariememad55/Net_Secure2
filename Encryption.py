from Crypto.Cipher import AES, DES
from Crypto.Random import get_random_bytes
import base64


# AES Encryption
def aes_encrypt(message):
    key = get_random_bytes(16)
    cipher = AES.new(key, AES.MODE_EAX)
    ciphertext, tag = cipher.encrypt_and_digest(message.encode("utf-8"))

    encrypted = base64.b64encode(
        cipher.nonce + tag + ciphertext
    ).decode("utf-8")

    return encrypted, key


# AES Decryption
def aes_decrypt(encrypted, key):
    data = base64.b64decode(encrypted)

    nonce = data[:16]
    tag = data[16:32]
    ciphertext = data[32:]

    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)
    decrypted = cipher.decrypt_and_verify(ciphertext, tag)

    return decrypted.decode("utf-8")


# DES Encryption (for educational comparison only)
def des_encrypt(message):
    key = get_random_bytes(8)
    cipher = DES.new(key, DES.MODE_EAX)
    ciphertext, tag = cipher.encrypt_and_digest(message.encode("utf-8"))

    encrypted = base64.b64encode(
        cipher.nonce + tag + ciphertext
    ).decode("utf-8")

    return encrypted, key


# DES Decryption
def des_decrypt(encrypted, key):
    data = base64.b64decode(encrypted)

    # PyCryptodome EAX default nonce length is 16 bytes for DES too.
    nonce = data[:16]
    tag = data[16:24]
    ciphertext = data[24:]

    cipher = DES.new(key, DES.MODE_EAX, nonce=nonce)
    decrypted = cipher.decrypt_and_verify(ciphertext, tag)

    return decrypted.decode("utf-8")


if __name__ == "__main__":
    message = input("Enter your message: ")

    aes_result, aes_key = aes_encrypt(message)
    print("\\nAES Encrypted:", aes_result)
    print("AES Decrypted:", aes_decrypt(aes_result, aes_key))

    des_result, des_key = des_encrypt(message)
    print("\\nDES Encrypted:", des_result)
    print("DES Decrypted:", des_decrypt(des_result, des_key))
