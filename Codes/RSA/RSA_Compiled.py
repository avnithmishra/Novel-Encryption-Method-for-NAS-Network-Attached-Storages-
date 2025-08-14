from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Random import get_random_bytes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import time
import statistics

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


# -------------------------
# RSA-3072 PERFORMANCE ANALYSIS
# -------------------------
def rsa_3072_analysis():
    """Analyze RSA-3072 for cloud storage data sizes"""
    key = RSA.generate(3072)
    pub_key = key.publickey()
    
    # Test sizes: 1KB, 2KB, 4KB, 8KB, 16KB, 32KB, 64KB, 128KB, 256KB, 512KB
    sizes = [1024 * (2**i) for i in range(10)]  # 1KB to 512KB
    trials = 100
    
    print("RSA-3072 Performance Analysis (NIST P-256 Equivalent Security)")
    print(f"{'Size (KB)':<10} {'Encrypt (μs)':<15} {'Decrypt (μs)':<15} {'Throughput (MB/s)':<20}")
    print("-" * 65)
    
    for size in sizes:
        data = get_random_bytes(size)
        
        # Warm-up phase
        for _ in range(3):
            encrypted = rsa_hybrid_encrypt(data, pub_key)
            rsa_hybrid_decrypt(encrypted, key)
        
        # Measurement
        enc_times, dec_times = [], []
        for _ in range(trials):
            # Encryption
            start = time.perf_counter_ns()
            encrypted = rsa_hybrid_encrypt(data, pub_key)
            enc_times.append(time.perf_counter_ns() - start)
            
            # Decryption
            start = time.perf_counter_ns()
            rsa_hybrid_decrypt(encrypted, key)
            dec_times.append(time.perf_counter_ns() - start)
        
        # Convert to microseconds
        avg_enc = statistics.mean(enc_times) / 1000  # ns → μs
        avg_dec = statistics.mean(dec_times) / 1000
        throughput = (size / (1024**2)) / (statistics.mean(enc_times) / 1e9)  # MB/s
        
        print(f"{size/1024:<10.1f} {avg_enc:<15.2f} {avg_dec:<15.2f} {throughput:<20.2f}")

# -------------------------
# HYBRID ENCRYPTION FUNCTIONS
# -------------------------
def rsa_hybrid_encrypt(data: bytes, public_key: RSA.RsaKey) -> tuple:
    """RSA-AES hybrid encryption"""
    aes_key = get_random_bytes(32)  # AES-256
    cipher_rsa = PKCS1_OAEP.new(public_key)
    enc_aes_key = cipher_rsa.encrypt(aes_key)
    
    cipher_aes = AES.new(aes_key, AES.MODE_GCM)
    ciphertext, tag = cipher_aes.encrypt_and_digest(data)
    return (enc_aes_key, cipher_aes.nonce, ciphertext, tag)

def rsa_hybrid_decrypt(encrypted_data: tuple, private_key: RSA.RsaKey) -> bytes:
    """RSA-AES hybrid decryption"""
    enc_aes_key, nonce, ciphertext, tag = encrypted_data
    cipher_rsa = PKCS1_OAEP.new(private_key)
    aes_key = cipher_rsa.decrypt(enc_aes_key)
    
    cipher_aes = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
    return cipher_aes.decrypt_and_verify(ciphertext, tag)

# -------------------------
# SECURITY NOTES
# -------------------------
def print_security_notes():
    print("\nSecurity Context:")
    print("- RSA-3072 provides 128-bit security (NIST SP 800-131A)")
    print("- Combined with AES-256-GCM for authenticated encryption")
    print("- Recommended for cloud storage until 2030")
    print("- Key rotation: Every 5 years or 2^32 encryptions")

if __name__ == "__main__":
    rsa_3072_analysis()
    print_security_notes()



# -------------------------
# Correlation Coefficient 
# -------------------------
class HybridEncryptor(RSAEncryptor):
    def encrypt_large_file(self, data: bytes):
        # Generate AES key
        aes_key = os.urandom(32)
        nonce = os.urandom(16)
        
        # Encrypt data with AES
        cipher = Cipher(algorithms.AES(aes_key), modes.GCM(nonce))
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(data) + encryptor.finalize()
        
        # Encrypt AES key with RSA
        enc_aes_key, _ = self.encrypt(aes_key)
        
        return (enc_aes_key, nonce, ciphertext, encryptor.tag)

    def decrypt_large_file(self, encrypted_data: tuple):
        enc_aes_key, nonce, ciphertext, tag = encrypted_data
        
        # Decrypt AES key
        aes_key, _ = self.decrypt(enc_aes_key)
        
        # Decrypt data
        cipher = Cipher(algorithms.AES(aes_key), modes.GCM(nonce, tag))
        decryptor = cipher.decryptor()
        return decryptor.update(ciphertext) + decryptor.finalize()
