from Crypto.PublicKey import ECC
from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes
from Crypto.Protocol.KDF import HKDF
import time

def generate_ecc_keypair():
    """Generate ECC key pair using secp256r1 (NIST P-256) curve"""
    key = ECC.generate(curve='P-256')
    return key

def ecc_encrypt(plaintext: bytes, public_key: ECC.EccKey) -> tuple:
    """
    Encrypt using ECIES hybrid scheme:
    1. Generate ephemeral ECC key pair
    2. Perform ECDH key exchange
    3. Derive AES-GCM key using HKDF
    4. Encrypt with AES-GCM
    """
    # Generate ephemeral key pair
    ephemeral_key = ECC.generate(curve='P-256')
    
    # ECDH key exchange
    shared_point = public_key.pointQ * ephemeral_key.d
    shared_secret = int(shared_point.x).to_bytes(32, 'big')
    
    # HKDF key derivation
    aes_key = HKDF(shared_secret, 32, b'', SHA256)
    
    # AES-GCM encryption
    cipher = AES.new(aes_key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    
    return (
        ephemeral_key.public_key().export_key(format='PEM'),
        cipher.nonce,
        ciphertext,
        tag
    )

def ecc_decrypt(encrypted_data: tuple, private_key: ECC.EccKey) -> bytes:
    """
    Decrypt ECIES encrypted message:
    1. Import ephemeral public key
    2. Perform ECDH key exchange
    3. Derive AES-GCM key using HKDF
    4. Decrypt with AES-GCM
    """
    ephemeral_pub_pem, nonce, ciphertext, tag = encrypted_data
    
    # Import ephemeral public key
    ephemeral_pub = ECC.import_key(ephemeral_pub_pem)
    
    # ECDH key exchange
    shared_point = ephemeral_pub.pointQ * private_key.d
    shared_secret = int(shared_point.x).to_bytes(32, 'big')
    
    # HKDF key derivation
    aes_key = HKDF(shared_secret, 32, b'', SHA256)
    
    # AES-GCM decryption
    cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    
    return plaintext

def main():
    """Main execution with user interaction"""
    print("ECC Encryption System using NIST P-256 Curve")
    print("--------------------------------------------")
    
    # Generate permanent key pair
    key = generate_ecc_keypair()
    print("[+] Generated ECC key pair (secp256r1)")
    
    # Get user input
    message = input("\nEnter message to encrypt: ").encode('utf-8')
    
    # Encryption
    start_time = time.time()
    encrypted = ecc_encrypt(message, key.public_key())
    enc_time = time.time() - start_time
    
    print(f"\n[ENCRYPTION]")
    print(f"Time: {enc_time:.6f} seconds")
    print(f"Ciphertext (hex): {encrypted[2].hex()}")
    
    # Decryption
    start_time = time.time()
    decrypted = ecc_decrypt(encrypted, key)
    dec_time = time.time() - start_time
    
    print(f"\n[DECRYPTION]")
    print(f"Time: {dec_time:.6f} seconds")
    print(f"Decrypted: {decrypted.decode('utf-8')}")
    
    # Verification
    if message == decrypted:
        print("\n[VALIDATION] Success: Decrypted message matches original")
    else:
        print("\n[VALIDATION] Error: Decryption failed")

if __name__ == "__main__":
    main()
