from Crypto.PublicKey import ECC
from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF
from Crypto.Random import get_random_bytes
import numpy as np
from scipy.stats import pearsonr

# -------------------------
# CORE ENCRYPTION FUNCTION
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

# -------------------------
# CORRELATION ANALYSIS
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
