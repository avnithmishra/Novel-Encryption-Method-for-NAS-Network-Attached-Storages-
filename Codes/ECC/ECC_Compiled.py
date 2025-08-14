from Crypto.PublicKey import ECC
from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes
from Crypto.Protocol.KDF import HKDF
import time
import statistics
import numpy as np
from scipy.stats import pearsonr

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


# -------------------------
# Correlation Coefficients Analysis 
# -------------------------
def calculate_correlation(plaintext: bytes, ciphertext: bytes) -> float:
    """Calculate Pearson correlation between plaintext and ciphertext"""
    arr_plain = np.frombuffer(plaintext, dtype=np.uint8)
    arr_cipher = np.frombuffer(ciphertext, dtype=np.uint8)
    
    min_len = min(len(arr_plain), len(arr_cipher))
    return pearsonr(arr_plain[:min_len], arr_cipher[:min_len])[0]

def correlation_analysis(num_trials=1000, data_size=1024):
    """Comprehensive statistical analysis"""
    key = ECC.generate(curve='P-256')
    pub_key = key.public_key()
    
    correlations = []
    for _ in range(num_trials):
        plaintext = get_random_bytes(data_size)
        encrypted = ecc_encrypt(plaintext, pub_key)
        ciphertext = encrypted[2]  # Get AES-GCM ciphertext
        correlations.append(calculate_correlation(plaintext, ciphertext))
    
    # Statistical results
    print(f"\nCorrelation Analysis (N={num_trials})")
    print(f"Mean: {np.mean(correlations):.6f}")
    print(f"Std Dev: {np.std(correlations):.6f}")
    print(f"Range: [{np.min(correlations):.6f}, {np.max(correlations):.6f}]")

# -------------------------
# MAIN EXECUTION
# -------------------------
if __name__ == "__main__":
    correlation_analysis()
