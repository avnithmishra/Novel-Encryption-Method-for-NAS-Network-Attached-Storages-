import time
import os
import numpy as np
from scipy.stats import pearsonr
from Crypto.PublicKey import ECC, RSA
from Crypto.Hash import SHA256
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Protocol.KDF import HKDF
from Crypto.Random import get_random_bytes

class DeterministicRNG:
    def __init__(self, seed):
        self.seed = seed
        self.counter = 0

    def __call__(self, n):
        output = b''
        while len(output) < n:
            h = SHA256.new()
            h.update(self.seed)
            h.update(self.counter.to_bytes(4, 'big'))
            output += h.digest()
            self.counter += 1
        return output[:n]

class User:
    def __init__(self, name):
        self.name = name
        # Generate ECC key pair using PyCryptodome's implementation
        self.ecc_key = ECC.generate(curve='P-256')
        self.seed = self.ecc_key.d.to_bytes(32, 'big')
        
        # Generate RSA keys
        self.rsa_private_key = self.generate_rsa_key()
        self.rsa_public_key = self.rsa_private_key.publickey()

    def generate_rsa_key(self):
        rng = DeterministicRNG(self.seed)
        return RSA.generate(2048, randfunc=rng)

    def get_ecc_public_key(self):
        return self.ecc_key.public_key().export_key(format='PEM')

    def get_rsa_public_key(self):
        return self.rsa_public_key.export_key()

    def encrypt_with_rsa(self, rsa_public_key_pem, data):
        # Convert string data to bytes if needed
        if isinstance(data, str):
            data = data.encode('utf-8')
        return PKCS1_OAEP.new(RSA.import_key(rsa_public_key_pem)).encrypt(data)

    def decrypt_with_rsa(self, encrypted_data):
        decrypted = PKCS1_OAEP.new(self.rsa_private_key).decrypt(encrypted_data)
        # Return as string for ECC key import
        return decrypted.decode('utf-8')

    def encrypt_with_ecc(self, ecc_public_key_pem, data):
        # Aligned with reference implementation
        recipient_public_key = ECC.import_key(ecc_public_key_pem)
        
        # Generate ephemeral key pair
        ephemeral_key = ECC.generate(curve='P-256')
        
        # ECDH key exchange
        shared_point = recipient_public_key.pointQ * ephemeral_key.d
        shared_secret = int(shared_point.x).to_bytes(32, 'big')
        
        # HKDF key derivation
        aes_key = HKDF(shared_secret, 32, b'', SHA256)
        
        # AES-GCM encryption
        cipher = AES.new(aes_key, AES.MODE_GCM)
        ciphertext, tag = cipher.encrypt_and_digest(data)
        
        return (
            ephemeral_key.public_key().export_key(format='PEM'),
            cipher.nonce,
            ciphertext,
            tag
        )

    def decrypt_with_ecc(self, encrypted_data):
        ephemeral_pub_pem, nonce, ciphertext, tag = encrypted_data
        
        # Import ephemeral public key
        ephemeral_pub = ECC.import_key(ephemeral_pub_pem)
        
        # ECDH key exchange
        shared_point = ephemeral_pub.pointQ * self.ecc_key.d
        shared_secret = int(shared_point.x).to_bytes(32, 'big')
        
        # HKDF key derivation
        aes_key = HKDF(shared_secret, 32, b'', SHA256)
        
        # AES-GCM decryption
        cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
        return cipher.decrypt_and_verify(ciphertext, tag)


def calculate_correlation(plaintext: bytes, ciphertext: bytes) -> float:
    """Calculate Pearson correlation between plaintext and ciphertext"""
    arr_plain = np.frombuffer(plaintext, dtype=np.uint8)
    arr_cipher = np.frombuffer(ciphertext, dtype=np.uint8)
    
    min_len = min(len(arr_plain), len(arr_cipher))
    return pearsonr(arr_plain[:min_len], arr_cipher[:min_len])[0]

def correlation_analysis(num_trials=1000, data_size=1024):
    """Comprehensive statistical analysis using User class"""
    # Create test users
    alice = User("Alice (Test)")
    bob = User("Bob (Test)")
    
    # Get Alice's public key for encryption
    alice_ecc_pub = alice.get_ecc_public_key()
    
    correlations = []
    for _ in range(num_trials):
        plaintext = get_random_bytes(data_size)
        
        try:
            # Encrypt using Bob's method with Alice's public key
            encrypted = bob.encrypt_with_ecc(alice_ecc_pub, plaintext)
            
            # Decrypt using Alice's method to validate
            decrypted = alice.decrypt_with_ecc(encrypted)
            assert plaintext == decrypted
            
            # Get ciphertext (third element in encrypted tuple)
            ciphertext = encrypted[2]
            correlations.append(calculate_correlation(plaintext, ciphertext))
            
        except AssertionError:
            print(f"Validation failed for trial {_+1}")
            continue
        except Exception as e:
            print(f"Error during trial {_+1}: {str(e)}")
            continue
    
    # Statistical results
    print(f"\nCorrelation Analysis (N={len(correlations)})")
    if len(correlations) > 0:
        print(f"Mean: {np.mean(correlations):.6f}")
        print(f"Std Dev: {np.std(correlations):.6f}")
        print(f"Range: [{np.min(correlations):.6f}, {np.max(correlations):.6f}]")
    else:
        print("No valid correlations calculated due to errors")

if __name__ == "__main__":

    # User message demonstration
    print("Hybrid RSA-ECC Encryption System")
    print("--------------------------------")
    
    # Initialize users
    alice = User("Alice")
    bob = User("Bob")
    
    # Display keys
    print("\nAlice's Public Keys:")
    print("ECC Public Key:")
    print(alice.get_ecc_public_key())
    print("\nRSA Public Key:")
    print(alice.get_rsa_public_key().decode())
    
    print("\nBob's Public Keys:")
    print("ECC Public Key:")
    print(bob.get_ecc_public_key())
    print("\nRSA Public Key:")
    print(bob.get_rsa_public_key().decode())
    
    # Key exchange process
    print("\n\n=== Key Exchange ===")
    bob_rsa_pub = bob.get_rsa_public_key()
    alice_ecc_pub = alice.get_ecc_public_key()
    
    # Encrypt Alice's ECC public key with Bob's RSA public key
    encrypted_ecc = alice.encrypt_with_rsa(bob_rsa_pub, alice_ecc_pub)
    print(f"\nEncrypted ECC Key (SHA256): {SHA256.new(encrypted_ecc).hexdigest()}")
    
    # Decrypt the ECC public key
    decrypted_ecc = bob.decrypt_with_rsa(encrypted_ecc)
    print(f"Decrypted ECC Key (SHA256): {SHA256.new(decrypted_ecc.encode()).hexdigest()}")
    
    # Message encryption/decryption
    print("\n\n=== Message Encryption ===")
    message = input("Enter message to encrypt: ").encode('utf-8')
    
    # Encryption
    start = time.perf_counter_ns()
    encrypted_msg = bob.encrypt_with_ecc(decrypted_ecc, message)
    enc_time = (time.perf_counter_ns() - start) / 1e3  # µs
    
    print(f"\nEncryption Time: {enc_time:.2f} µs")
    print(f"Ciphertext (SHA256): {SHA256.new(encrypted_msg[2]).hexdigest()}")
    
    # Decryption
    start = time.perf_counter_ns()
    decrypted_msg = alice.decrypt_with_ecc(encrypted_msg)
    dec_time = (time.perf_counter_ns() - start) / 1e3  # µs
    
    print(f"\nDecryption Time: {dec_time:.2f} µs")
    print(f"Decrypted Message: {decrypted_msg.decode('utf-8')}")
    
    # Validation
    if message == decrypted_msg:
        print("\n[VALIDATION] Success: Decrypted message matches original")
    else:
        print("\n[VALIDATION] Error: Decryption failed")
    

    # Performance testing 

    a = User("Alice")
    b = User("Bob")

    # Key exchange process
    b_rsa_public = b.get_rsa_public_key()
    a_ecc_public = a.get_ecc_public_key()
    encrypted_ecc_public = a.encrypt_with_rsa(b_rsa_public, a_ecc_public)
    decrypted_ecc_public = b.decrypt_with_rsa(encrypted_ecc_public)

    print("\n\nPerformance Metrics:")
    print(f"{'Size (KB)':<10} | {'Encrypt Time (µs)':<15} | {'Decrypt Time (µs)':<15} | {'Encrypt Throughput (MB/s)':<20} | {'Decrypt Throughput (MB/s)':<20}")
    print("-" * 95)

    sizes = [1024 * (2**i) for i in range(10)]  # 1KB to 512KB
    num_trials = 1000
    
    for size in sizes:
        data = get_random_bytes(size)

        # Warmup
        encrypted = b.encrypt_with_ecc(decrypted_ecc_public, data)
        _ = a.decrypt_with_ecc(encrypted)

        # Measurement
        enc_times = []
        dec_times = []
        for _ in range(num_trials):
            # Encryption timing
            start = time.perf_counter_ns()
            encrypted = b.encrypt_with_ecc(decrypted_ecc_public, data)
            enc_times.append(time.perf_counter_ns() - start)
            
            # Decryption timing
            start = time.perf_counter_ns()
            decrypted = a.decrypt_with_ecc(encrypted)
            dec_times.append(time.perf_counter_ns() - start)

        # Calculate statistics
        avg_enc = sum(enc_times) / num_trials / 1000  # µs
        avg_dec = sum(dec_times) / num_trials / 1000
        enc_throughput = (size / (1024**2)) / (sum(enc_times)/1e9/num_trials)
        dec_throughput = (size / (1024**2)) / (sum(dec_times)/1e9/num_trials)
        
        print(f"{size/1024:<10.1f} | {avg_enc:<15.2f} | {avg_dec:<15.2f} | {enc_throughput:<20.2f} | {dec_throughput:<20.2f}")
          
    # Correlation analysis
    print("\n\n=== Statistical Analysis ===")
    correlation_analysis()