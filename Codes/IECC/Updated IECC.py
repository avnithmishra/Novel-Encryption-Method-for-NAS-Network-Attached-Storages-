import random
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import HKDF
from Crypto.Random import get_random_bytes
from Crypto.Hash import SHA256  # Changed from hashlib to Crypto.Hash

class EllipticCurve:
    def __init__(self):
        # secp256k1 parameters
        self.p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
        self.a = 0
        self.b = 7
        self.G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
                0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
        self.n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

    def point_add(self, P, Q):
        if P is None:
            return Q
        if Q is None:
            return P
        xp, yp = P
        xq, yq = Q

        if P != Q:
            m = (yq - yp) * pow(xq - xp, self.p - 2, self.p) % self.p
        else:
            m = (3 * xp * xp + self.a) * pow(2 * yp, self.p - 2, self.p) % self.p

        xr = (m * m - xp - xq) % self.p
        yr = (m * (xp - xr) - yp) % self.p
        return (xr, yr)

    def scalar_mult(self, k, P):
        result = None
        current = P
        k = k % self.n

        while k > 0:
            if k & 1:
                result = self.point_add(result, current)
            current = self.point_add(current, current)
            k >>= 1
        return result

class ImprovedECC_AESGCM:
    def __init__(self, curve, Bs, Prk):
        self.curve = curve
        self.Bs = Bs
        self.Prk = Prk
        self.Puk = self.curve.scalar_mult(Prk, Bs)

    def encrypt(self, plaintext: str) -> tuple:
        # Generate ephemeral key pair
        k = random.randint(1, self.curve.n-1)
        R = self.curve.scalar_mult(k, self.Bs)  # Ephemeral public key

        # Compute shared secret using ECDH
        shared_point = self.curve.scalar_mult(k, self.Puk)
        shared_secret = (shared_point[0].to_bytes(32, 'big') + 
                        shared_point[1].to_bytes(32, 'big'))

        # Derive AES-GCM key using HKDF
        aes_key = HKDF(shared_secret, 32, b'', SHA256)  # Changed to SHA256 module
        nonce = get_random_bytes(12)  # GCM nonce

        # Encrypt with AES-GCM
        cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
        ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode('utf-8'))

        return (R, nonce, ciphertext, tag)

    def decrypt(self, encrypted_data: tuple) -> str:
        R, nonce, ciphertext, tag = encrypted_data

        # Compute shared secret using private key
        shared_point = self.curve.scalar_mult(self.Prk, R)
        shared_secret = (shared_point[0].to_bytes(32, 'big') + 
                        shared_point[1].to_bytes(32, 'big'))

        # Derive AES key
        aes_key = HKDF(shared_secret, 32, b'', SHA256)  # Changed to SHA256 module

        # Decrypt with AES-GCM
        cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        
        return plaintext.decode('utf-8')

# Initialize cryptosystem
curve = EllipticCurve()
Bs = curve.G
Prk = random.randint(1, curve.n - 1)
ecc = ImprovedECC_AESGCM(curve, Bs, Prk)

# Example usage
input_str = input("Enter message: ")
print("Original:", input_str)

# Encryption
ciphertext = ecc.encrypt(input_str)
print("\nEncrypted components:")
print(f"- Ephemeral public key (R): {hex(ciphertext[0][0])[:20]}...")
print(f"- Nonce: {ciphertext[1].hex()}")
print(f"- Ciphertext (hex): {ciphertext[2].hex()[:50]}...")
print(f"- Authentication tag: {ciphertext[3].hex()}")

# Decryption
decrypted = ecc.decrypt(ciphertext)
print("\nDecrypted:", decrypted)


import random
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import HKDF
from Crypto.Random import get_random_bytes
from Crypto.Hash import SHA256
import time
import statistics

# [Previous EllipticCurve and ImprovedECC_AESGCM classes remain unchanged]

def performance_analysis(ecc, trials=100, sizes=[1024, 10240, 102400, 1048576]):
    results = {size: {'encrypt': [], 'decrypt': []} for size in sizes}
    
    for size in sizes:
        print(f"\nTesting with {size} bytes:")
        test_data = 'A' * size  # Create a string of 'A's of the specified size
        
        for _ in range(trials):
            # Encryption timing
            start_time = time.perf_counter()
            encrypted = ecc.encrypt(test_data)
            encrypt_time = time.perf_counter() - start_time
            results[size]['encrypt'].append(encrypt_time)
            
            # Decryption timing
            start_time = time.perf_counter()
            decrypted = ecc.decrypt(encrypted)
            decrypt_time = time.perf_counter() - start_time
            results[size]['decrypt'].append(decrypt_time)
            
            # Verify correctness (optional, can be removed for large datasets)
            assert decrypted == test_data, "Decryption failed!"
        
        # Calculate statistics
        avg_encrypt = statistics.mean(results[size]['encrypt'])
        avg_decrypt = statistics.mean(results[size]['decrypt'])
        stddev_encrypt = statistics.stdev(results[size]['encrypt'])
        stddev_decrypt = statistics.stdev(results[size]['decrypt'])
        
        print(f"  Encryption: {avg_encrypt*1000:.2f} ms ± {stddev_encrypt*1000:.2f} ms")
        print(f"  Decryption: {avg_decrypt*1000:.2f} ms ± {stddev_decrypt*1000:.2f} ms")
        print(f"  Throughput: {size / (avg_encrypt * 1024 * 1024):.2f} MB/s (encryption)")

    return results

# Initialize cryptosystem
curve = EllipticCurve()
Bs = curve.G
Prk = random.randint(1, curve.n - 1)
ecc = ImprovedECC_AESGCM(curve, Bs, Prk)

# Run performance analysis
print("Running performance analysis...")
results = performance_analysis(ecc)

# Additional analysis or visualization can be added here



import random
import numpy as np
from scipy.stats import pearsonr, chisquare
import matplotlib.pyplot as plt
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import HKDF
from Crypto.Hash import SHA256

class EllipticCurve:
    def __init__(self, curve_name="secp256k1"):
        curves = {
            "secp256k1": {
                "p": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
                "a": 0,
                "b": 7,
                "G": (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
                      0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8),
                "n": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
            }
        }
        params = curves[curve_name]
        self.p = params["p"]
        self.a = params["a"]
        self.b = params["b"]
        self.G = params["G"]
        self.n = params["n"]

    def point_add(self, P, Q):
        if P is None: return Q
        if Q is None: return P
        xp, yp = P
        xq, yq = Q
        if P != Q:
            m = (yq - yp) * pow(xq - xp, self.p - 2, self.p) % self.p
        else:
            m = (3 * xp * xp + self.a) * pow(2 * yp, self.p - 2, self.p) % self.p
        xr = (m * m - xp - xq) % self.p
        yr = (m * (xp - xr) - yp) % self.p
        return (xr, yr)

    def scalar_mult(self, k, P):
        result = None
        current = P
        k = k % self.n
        while k > 0:
            if k & 1: result = self.point_add(result, current)
            current = self.point_add(current, current)
            k >>= 1
        return result

class ImprovedECC_AESGCM:
    def __init__(self, curve, Bs, Prk):
        self.curve = curve
        self.Bs = Bs
        self.Prk = Prk
        self.Puk = self.curve.scalar_mult(Prk, Bs)

    def encrypt(self, plaintext: str) -> tuple:
        k = random.randint(1, self.curve.n-1)
        R = self.curve.scalar_mult(k, self.Bs)
        shared_point = self.curve.scalar_mult(k, self.Puk)
        shared_secret = (shared_point[0].to_bytes(32, 'big') + 
                        shared_point[1].to_bytes(32, 'big'))
        aes_key = HKDF(shared_secret, 32, b'', SHA256)
        nonce = get_random_bytes(12)
        cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
        ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode())
        return (R, nonce, ciphertext, tag)

    def decrypt(self, encrypted_data: tuple) -> str:
        R, nonce, ciphertext, tag = encrypted_data
        shared_point = self.curve.scalar_mult(self.Prk, R)
        shared_secret = (shared_point[0].to_bytes(32, 'big') + 
                        shared_point[1].to_bytes(32, 'big'))
        aes_key = HKDF(shared_secret, 32, b'', SHA256)
        cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
        return cipher.decrypt_and_verify(ciphertext, tag).decode()

def correlation_analysis():
    curve = EllipticCurve("secp256k1")
    Prk = random.randint(1, curve.n-1)
    ecc = ImprovedECC_AESGCM(curve, curve.G, Prk)
    
    trials = 1000
    data_size = 1024  # 1KB
    plaintexts = [np.random.bytes(data_size) for _ in range(trials)]
    ciphertexts = [ecc.encrypt(pt.decode('latin-1'))[2] for pt in plaintexts]

    # Byte distribution analysis
    all_bytes = np.frombuffer(b''.join(ciphertexts), dtype=np.uint8)
    plt.hist(all_bytes, bins=256, density=True)
    plt.title("Ciphertext Byte Distribution")
    plt.show()

    # Pearson correlation
    correlations = []
    for pt, ct in zip(plaintexts, ciphertexts):
        pt_arr = np.frombuffer(pt, dtype=np.uint8)
        ct_arr = np.frombuffer(ct, dtype=np.uint8)
        min_len = min(len(pt_arr), len(ct_arr))
        r, _ = pearsonr(pt_arr[:min_len], ct_arr[:min_len])
        correlations.append(r)

    # Chi-squared test
    freq = np.bincount(all_bytes, minlength=256)
    chi2, p = chisquare(freq)

    print(f"Correlation Analysis Results (n={trials}):")
    print(f"Average Pearson's r: {np.mean(correlations):.6f} ± {np.std(correlations):.6f}")
    print(f"Chi-squared p-value: {p:.4f}")
    if abs(np.mean(correlations)) < 0.01 and p > 0.05:
        print("Security Validation: PASSED")
    else:
        print("Security Validation: FAILED")

if __name__ == "__main__":
    correlation_analysis()
