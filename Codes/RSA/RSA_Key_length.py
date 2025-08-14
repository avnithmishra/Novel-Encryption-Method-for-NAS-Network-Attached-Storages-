from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Random import get_random_bytes
import time
import statistics

# -------------------------
# HYBRID ENCRYPTION FUNCTIONS
# -------------------------
def rsa_encrypt_data(data: bytes, public_key: RSA.RsaKey) -> tuple:
    """Encrypt data with AES, then encrypt AES key with RSA"""
    # Generate AES key
    aes_key = get_random_bytes(32)  # AES-256
    
    # Encrypt AES key with RSA
    cipher_rsa = PKCS1_OAEP.new(public_key)
    enc_aes_key = cipher_rsa.encrypt(aes_key)
    
    # Encrypt data with AES-GCM
    cipher_aes = AES.new(aes_key, AES.MODE_GCM)
    ciphertext, tag = cipher_aes.encrypt_and_digest(data)
    
    return (enc_aes_key, cipher_aes.nonce, ciphertext, tag)

def rsa_decrypt_data(encrypted_data: tuple, private_key: RSA.RsaKey) -> bytes:
    """Decrypt AES key with RSA, then decrypt data"""
    enc_aes_key, nonce, ciphertext, tag = encrypted_data
    cipher_rsa = PKCS1_OAEP.new(private_key)
    aes_key = cipher_rsa.decrypt(enc_aes_key)
    
    cipher_aes = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
    return cipher_aes.decrypt_and_verify(ciphertext, tag)

# -------------------------
# UPDATED KEY LENGTH ANALYSIS
# -------------------------
def rsa_key_length_analysis():
    """Corrected analysis using hybrid encryption"""
    key_sizes = [2048, 3072, 4096]
    test_size = 1024  # 1KB test data
    trials = 100
    
    print(f"{'Key Size':<10} {'Security':<10} {'KeyGen (ms)':<12} {'Encrypt (ms)':<12} {'Decrypt (ms)':<12}")
    print("-" * 65)
    
    for size in key_sizes:
        # Key Generation
        kg_times = []
        for _ in range(10):  # Reduced trials for keygen
            start = time.perf_counter_ns()
            key = RSA.generate(size)
            kg_times.append((time.perf_counter_ns() - start)/1e6)
        avg_kg = statistics.mean(kg_times)
        
        # Performance Test
        key = RSA.generate(size)
        data = get_random_bytes(test_size)
        
        enc_times, dec_times = [], []
        for _ in range(trials):
            # Encryption
            start = time.perf_counter_ns()
            encrypted = rsa_encrypt_data(data, key.publickey())
            enc_times.append((time.perf_counter_ns() - start)/1e6)
            
            # Decryption
            start = time.perf_counter_ns()
            rsa_decrypt_data(encrypted, key)
            dec_times.append((time.perf_counter_ns() - start)/1e6)
        
        avg_enc = statistics.mean(enc_times)
        avg_dec = statistics.mean(dec_times)
        security = {2048: 112, 3072: 128, 4096: 140}[size]
        
        print(f"{size:<10} {security} bits   {avg_kg:<12.2f} {avg_enc:<12.2f} {avg_dec:<12.2f}")

# -------------------------
# EXECUTION
# -------------------------
if __name__ == "__main__":
    print("RSA Key Length Analysis (Hybrid Encryption)")
    rsa_key_length_analysis()
