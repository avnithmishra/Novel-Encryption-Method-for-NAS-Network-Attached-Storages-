import numpy as np
from scipy.stats import pearsonr
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend
import time
import os

# ========================
# CORE RSA IMPLEMENTATION
# ========================
class RSAEncryptor:
    def __init__(self, key_size=3072):
        self.key_size = key_size
        self.private_key = None
        self.public_key = None
        self.backend = default_backend()
        
    def generate_keys(self):
        """Generate RSA key pair"""
        self.private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=self.key_size,
            backend=self.backend
        )
        self.public_key = self.private_key.public_key()
        
    def encrypt(self, plaintext: bytes) -> bytes:
        """RSA-OAEP encryption"""
        return self.public_key.encrypt(
            plaintext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        
    def decrypt(self, ciphertext: bytes) -> bytes:
        """RSA-OAEP decryption"""
        return self.private_key.decrypt(
            ciphertext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

# ========================
# HYBRID ENCRYPTION SYSTEM
# ========================
class HybridEncryptor(RSAEncryptor):
    def __init__(self, key_size=3072):
        super().__init__(key_size)
        self.generate_keys()
        
    def hybrid_encrypt(self, data: bytes) -> tuple:
        """Encrypt data with AES-GCM and RSA-wrapped key"""
        # Generate AES parameters
        aes_key = os.urandom(32)  # AES-256
        nonce = os.urandom(16)    # GCM nonce
        
        # Encrypt data with AES
        cipher = Cipher(
            algorithms.AES(aes_key),
            modes.GCM(nonce),
            backend=default_backend()
        )
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(data) + encryptor.finalize()
        
        # Encrypt AES key with RSA
        enc_aes_key = super().encrypt(aes_key)
        
        return (enc_aes_key, nonce, ciphertext, encryptor.tag)
        
    def hybrid_decrypt(self, encrypted_data: tuple) -> bytes:
        """Decrypt hybrid encrypted data"""
        enc_aes_key, nonce, ciphertext, tag = encrypted_data
        
        # Decrypt AES key
        aes_key = super().decrypt(enc_aes_key)
        
        # Decrypt data
        cipher = Cipher(
            algorithms.AES(aes_key),
            modes.GCM(nonce, tag),
            backend=default_backend()
        )
        decryptor = cipher.decryptor()
        return decryptor.update(ciphertext) + decryptor.finalize()

# ========================
# CORRELATION ANALYSIS
# ========================
def calculate_correlation(plaintext: bytes, ciphertext: bytes) -> float:
    """Calculate Pearson correlation coefficient"""
    arr_plain = np.frombuffer(plaintext, dtype=np.uint8)
    arr_cipher = np.frombuffer(ciphertext, dtype=np.uint8)
    
    min_length = min(len(arr_plain), len(arr_cipher))
    return pearsonr(arr_plain[:min_length], arr_cipher[:min_length])[0]

def correlation_analysis():
    """Run full correlation analysis"""
    # Initialize encryptor
    encryptor = HybridEncryptor()
    trials = 1000
    data_size = 1024  # 1KB
    
    correlations = []
    enc_times = []
    dec_times = []
    
    for _ in range(trials):
        # Generate random data
        plaintext = os.urandom(data_size)
        
        # Encrypt
        start = time.perf_counter()
        encrypted = encryptor.hybrid_encrypt(plaintext)
        enc_time = time.perf_counter() - start
        enc_times.append(enc_time)
        
        # Get ciphertext (third element in tuple)
        ciphertext = encrypted[2]  
        
        # Calculate correlation
        correlations.append(calculate_correlation(plaintext, ciphertext))
        
        # Decrypt
        start = time.perf_counter()
        encryptor.hybrid_decrypt(encrypted)
        dec_times.append(time.perf_counter() - start)
    
    # Print results
    print("\nCorrelation Analysis Results (RSA-3072 + AES-GCM)")
    print("==================================================")
    print(f"Average Pearson's r: {np.mean(correlations):.6f}")
    print(f"Standard Deviation: {np.std(correlations):.6f}")
    print(f"Encryption Time: {np.mean(enc_times)*1000:.2f} ms ± {np.std(enc_times)*1000:.2f} ms")
    print(f"Decryption Time: {np.mean(dec_times)*1000:.2f} ms ± {np.std(dec_times)*1000:.2f} ms")

# ========================
# MAIN EXECUTION
# ========================
if __name__ == "__main__":
    print("Running RSA Correlation Analysis...")
    correlation_analysis()
