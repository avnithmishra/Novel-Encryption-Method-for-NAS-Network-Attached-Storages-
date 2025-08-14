import random
from Crypto.Hash import SHA256
import time
import statistics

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
            },
            "secp384r1": {
                "p": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF,
                "a": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC,
                "b": 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
                "G": (0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
                      0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F),
                "n": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFECB3D438D2A034DC6D2FCA7CC8F72F9467
            }
        }
        
        params = curves[curve_name]
        self.name = curve_name
        self.p = params["p"]
        self.a = params["a"]
        self.b = params["b"]
        self.G = params["G"]
        self.n = params["n"]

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
        k = random.randint(1, self.curve.n-1)
        R = self.curve.scalar_mult(k, self.Bs)

        shared_point = self.curve.scalar_mult(k, self.Puk)
        shared_secret = (shared_point[0].to_bytes(32, 'big') + 
                        shared_point[1].to_bytes(32, 'big'))

        aes_key = HKDF(shared_secret, 32, b'', SHA256)
        nonce = get_random_bytes(12)

        cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
        ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode('utf-8'))
        return (R, nonce, ciphertext, tag)

    def decrypt(self, encrypted_data: tuple) -> str:
        R, nonce, ciphertext, tag = encrypted_data

        shared_point = self.curve.scalar_mult(self.Prk, R)
        shared_secret = (shared_point[0].to_bytes(32, 'big') + 
                        shared_point[1].to_bytes(32, 'big'))

        aes_key = HKDF(shared_secret, 32, b'', SHA256)
        cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        return plaintext.decode('utf-8')

def key_length_analysis():
    curves_to_test = ["secp256k1", "secp384r1"]
    data_size = 1024
    trials = 100
    
    print(f"{'Curve':<12} {'Key Size':<10} {'Security':<10} {'KeyGen (ms)':<12} {'Encrypt (ms)':<12} {'Decrypt (ms)':<12}")
    print("-" * 80)
    
    for curve_name in curves_to_test:
        curve = EllipticCurve(curve_name)
        
        keygen_times = []
        for _ in range(trials):
            start = time.perf_counter()
            Prk = random.randint(1, curve.n-1)
            ecc = ImprovedECC_AESGCM(curve, curve.G, Prk)
            keygen_times.append(time.perf_counter() - start)

        Prk = random.randint(1, curve.n-1)
        ecc = ImprovedECC_AESGCM(curve, curve.G, Prk)
        test_data = 'A' * data_size
        
        encrypt_times = []
        decrypt_times = []
        for _ in range(trials):
            start = time.perf_counter()
            encrypted = ecc.encrypt(test_data)
            encrypt_times.append(time.perf_counter() - start)
            
            start = time.perf_counter()
            ecc.decrypt(encrypted)
            decrypt_times.append(time.perf_counter() - start)
        
        avg_keygen = statistics.mean(keygen_times) * 1000
        avg_encrypt = statistics.mean(encrypt_times) * 1000
        avg_decrypt = statistics.mean(decrypt_times) * 1000
        
        security_strength = {
            "secp256k1": 128,
            "secp384r1": 192
        }[curve_name]
        
        print(f"{curve_name:<12} {len(bin(curve.n))-2:<10} {security_strength:<10} "
              f"{avg_keygen:<12.2f} {avg_encrypt:<12.2f} {avg_decrypt:<12.2f}")

if __name__ == "__main__":
    print("ECC Key Length Impact Analysis")
    key_length_analysis()
