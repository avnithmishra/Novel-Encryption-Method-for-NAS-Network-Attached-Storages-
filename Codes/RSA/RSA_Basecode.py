from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
import time

def generate_rsa_keys():
    """Generate 3072-bit RSA key pair (128-bit security)"""
    start = time.time()
    key = RSA.generate(3072)
    print(f"Key Generation Time: {(time.time() - start)*1000:.2f} ms")
    return key

def rsa_encrypt(message, public_key):
    """Encrypt message with RSA-OAEP"""
    start = time.perf_counter()
    cipher = PKCS1_OAEP.new(public_key)
    ciphertext = cipher.encrypt(message)
    encrypt_time = (time.perf_counter() - start) * 1000  # Convert to ms
    return ciphertext, encrypt_time

def rsa_decrypt(ciphertext, private_key):
    """Decrypt message with RSA-OAEP"""
    start = time.perf_counter()
    cipher = PKCS1_OAEP.new(private_key)
    plaintext = cipher.decrypt(ciphertext)
    decrypt_time = (time.perf_counter() - start) * 1000  # Convert to ms
    return plaintext, decrypt_time

# Main execution
if __name__ == "__main__":
    # Generate keys
    key_pair = generate_rsa_keys()
    
    # Get user input
    message = input("Enter message to encrypt: ").encode('utf-8')
    
    # Encrypt
    ciphertext, enc_time = rsa_encrypt(message, key_pair.publickey())
    print(f"\nEncrypted Text (hex): {ciphertext.hex()}")
    print(f"Encryption Time: {enc_time:.2f} ms")
    
    # Decrypt
    plaintext, dec_time = rsa_decrypt(ciphertext, key_pair)
    print(f"\nDecrypted Text: {plaintext.decode('utf-8')}")
    print(f"Decryption Time: {dec_time:.2f} ms")
