from Crypto.PublicKey import ECC
import time
import statistics

def measure_keygen_performance(curves, trials=100):
    """Measure key generation performance for different ECC curves"""
    results = []
    
    for curve in curves:
        try:
            times = []
            for _ in range(trials):
                start = time.perf_counter_ns()
                key = ECC.generate(curve=curve)
                end = time.perf_counter_ns()
                times.append((end - start) / 1e6)  # Convert to milliseconds
                
            avg_time = statistics.mean(times)
            std_dev = statistics.stdev(times)
            
            # Get security parameters
            field_size = int(curve.split('-')[-1])
            security_strength = field_size // 2
            
            results.append({
                'curve': curve,
                'key_length': field_size,
                'security_strength': security_strength,
                'avg_time_ms': avg_time,
                'std_dev_ms': std_dev,
                'trials': trials
            })
            
        except ValueError:
            print(f"Skipping invalid curve: {curve}")
            continue
            
    return results

def print_results(results):
    """Print results in academic paper format"""
    print("\nECC Key Length Evaluation Results")
    print("---------------------------------")
    print(f"{'Curve':<8} {'Key Length (bits)':<16} {'Security Strength (bits)':<22} {'Avg KeyGen Time (ms)':<20} {'Std Dev':<10}")
    print("-"*85)
    
    for res in results:
        print(f"{res['curve']:<8} {res['key_length']:<16} {res['security_strength']:<22} {res['avg_time_ms']:<20.2f} {res['std_dev_ms']:.2f}")

# Configuration
curves_to_test = ['P-256', 'P-384', 'P-521', 'secp192k1']
trials = 500

# Run evaluation
print(f"Evaluating ECC key generation performance ({trials} trials per curve)...")
results = measure_keygen_performance(curves_to_test, trials)

# Display results
print_results(results)

# Additional security analysis
print("\nSecurity Analysis:")
print("• P-256 (secp256r1): NIST recommended until 2030 for 128-bit security")
print("• P-384: NIST recommendation for TOP SECRET information (192-bit security)")
print("• P-521: Provides 260-bit security but with significant performance impact")
