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
