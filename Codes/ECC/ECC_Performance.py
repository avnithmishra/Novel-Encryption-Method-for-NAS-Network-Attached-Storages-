from Crypto.PublicKey import ECC
from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF
from Crypto.Random import get_random_bytes
import time

# -------------------------
# CORE ENCRYPTION/DECRYPTION FUNCTIONS
# -------------------------
def ecc_encrypt(plaintext: bytes, public_key: ECC.EccKey) -> tuple:
    """ECC-based encryption using ECIES scheme"""
    # Generate ephemeral key pair
    ephemeral_key = ECC.generate(curve='P-256')
    
    # ECDH key exchange
    shared_point = public_key.pointQ * ephemeral_key.d
    shared_secret = int(shared_point.x).to_bytes(32, 'big')
    
    # Key derivation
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
    """ECC-based decryption using ECIES scheme"""
    # Unpack encrypted data
    ephemeral_pub_pem, nonce, ciphertext, tag = encrypted_data
    
    # Import ephemeral public key
    ephemeral_pub = ECC.import_key(ephemeral_pub_pem)
    
    # ECDH key exchange
    shared_point = ephemeral_pub.pointQ * private_key.d
    shared_secret = int(shared_point.x).to_bytes(32, 'big')
    
    # Key derivation
    aes_key = HKDF(shared_secret, 32, b'', SHA256)
    
    # AES-GCM decryption
    cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)

# -------------------------
# PERFORMANCE MEASUREMENT FUNCTION
# -------------------------
def measure_performance(num_trials=1000):
    """Comprehensive performance analysis"""
    key = ECC.generate(curve='P-256')
    pub_key = key.public_key()
    
    sizes = [1024 * (2**i) for i in range(10)]  # 1KB to 512KB
    
    print(f"{'Size (KB)':<10} {'Encrypt (μs)':<12} {'Decrypt (μs)':<12} {'Throughput (MB/s)':<15}")
    
    for size in sizes:
        data = get_random_bytes(size)
        
        # Validate encryption/decryption first
        try:
            encrypted = ecc_encrypt(data, pub_key)
            decrypted = ecc_decrypt(encrypted, key)
            assert data == decrypted
        except AssertionError:
            print(f"Validation failed for size {size/1024} KB")
            continue
            
        # Performance measurement
        enc_times = []
        dec_times = []
        for _ in range(num_trials):
            # Encryption timing
            start = time.perf_counter_ns()
            _ = ecc_encrypt(data, pub_key)
            enc_times.append(time.perf_counter_ns() - start)
            
            # Decryption timing
            start = time.perf_counter_ns()
            _ = ecc_decrypt(encrypted, key)
            dec_times.append(time.perf_counter_ns() - start)
        
        # Calculate statistics
        avg_enc = sum(enc_times) / num_trials / 1000  # Convert to microseconds
        avg_dec = sum(dec_times) / num_trials / 1000
        throughput = (size / (1024**2)) / (sum(enc_times)/1e9/num_trials)  # MB/s
        
        print(f"{size/1024:<10.1f} {avg_enc:<12.2f} {avg_dec:<12.2f} {throughput:<15.2f}")

# -------------------------
# MAIN EXECUTION
# -------------------------
if __name__ == "__main__":
    measure_performance()
