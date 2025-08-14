import random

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
        # Handle the identity (point at infinity)
        if P is None:
            return Q
        if Q is None:
            return P
        xp, yp = P
        xq, yq = Q

        # If the points are distinct, use the chord slope; if equal, use the tangent slope.
        if P != Q:
            # Calculate slope m = (yq - yp) / (xq - xp) mod p
            m = (yq - yp) * pow(xq - xp, self.p - 2, self.p) % self.p
        else:
            # Use the derivative for the tangent when P == Q
            m = (3 * xp * xp + self.a) * pow(2 * yp, self.p - 2, self.p) % self.p

        xr = (m * m - xp - xq) % self.p
        yr = (m * (xp - xr) - yp) % self.p
        return (xr, yr)

    def scalar_mult(self, k, P):
        result = None
        current = P
        k = k % self.n  # Ensure the scalar is in the proper range

        while k > 0:
            if k & 1:
                result = self.point_add(result, current)
            current = self.point_add(current, current)
            k >>= 1
        return result

class ImprovedECC:
    def __init__(self, curve, Bs, Prk):
        self.curve = curve
        self.Bs = Bs           # Base point (generator)
        self.Prk = Prk         # Private key (scalar)
        self.Puk = self.curve.scalar_mult(Prk, Bs)  # Public key = Prk * Bs

        # Compute Sk as a point: Sk = Puk + (Prk*Bs) + Bs.
        # Since Puk == Prk*Bs, this is equivalent to Sk = 2*Puk + Bs.
        self.Sk = self.curve.point_add(self.Puk, self.curve.point_add(self.Puk, self.Bs))
        # Now Sk is a point and will be used to offset the ciphertext

    def encrypt(self, plaintext: str) -> list:
        # Split message into 31-byte chunks
        byte_data = plaintext.encode('utf-8')
        chunk_size = 31
        chunks = [byte_data[i:i+chunk_size] for i in range(0, len(byte_data), chunk_size)]

        ciphertexts = []
        for chunk in chunks:
            # Pad chunk to 31 bytes
            padded = chunk.ljust(31, b'\x00')
            M = int.from_bytes(padded, 'big')

            # Koblitz encoding: find an x such that y^2 is a quadratic residue
            for i in range(256):
                x = (M << 8) | i
                y_sq = (pow(x, 3, self.curve.p) + self.curve.a * x + self.curve.b) % self.curve.p
                if pow(y_sq, (self.curve.p - 1) // 2, self.curve.p) == 1:
                    y = pow(y_sq, (self.curve.p + 1) // 4, self.curve.p)
                    M_point = (x, y)
                    break
            else:
                raise ValueError("Failed to encode message chunk to curve")

            # Standard ElGamal-like encryption on the curve:
            # Choose a random ephemeral scalar k
            S1 = random.randint(1, self.curve.n - 1)
            C1 = self.curve.scalar_mult(S1, self.Bs)
            temp = self.curve.scalar_mult(S1, self.Puk)
            C2 = self.curve.point_add(M_point, temp)

            # *** Modification: Add the secret key offset Sk to both ciphertext points ***
            C1 = self.curve.point_add(C1, self.Sk)
            C2 = self.curve.point_add(C2, self.Sk)

            ciphertexts.append((C1, C2))

        return ciphertexts

    def decrypt(self, ciphertexts: list) -> str:
        decrypted_bytes = bytearray()
        for C1, C2 in ciphertexts:
            # Remove the offset Sk from C1 and C2 first.
            neg_Sk = (self.Sk[0], -self.Sk[1] % self.curve.p)
            C1_prime = self.curve.point_add(C1, neg_Sk)
            C2_prime = self.curve.point_add(C2, neg_Sk)

            # Standard ElGamal decryption:
            temp = self.curve.scalar_mult(self.Prk, C1_prime)
            neg_temp = (temp[0], -temp[1] % self.curve.p)
            M_point = self.curve.point_add(C2_prime, neg_temp)

            # Recover the encoded message integer:
            # Recall that x-coordinate of M_point = (M << 8) | i, so shift off the last 8 bits.
            M_x = M_point[0]
            M_int = M_x >> 8
            chunk_bytes = M_int.to_bytes(31, 'big').rstrip(b'\x00')
            decrypted_bytes.extend(chunk_bytes)

        return decrypted_bytes.decode('utf-8', errors='replace')

    # A helper method if needed (wrapping the curve addition)
    def point_add(self, P, Q):
        return self.curve.point_add(P, Q)

# Initialize cryptosystem
curve = EllipticCurve()
Bs = curve.G
Prk = random.randint(1, curve.n - 1)
ecc = ImprovedECC(curve, Bs, Prk)

# Example usage
input_str = input("Enter message: ")
print("Original:", input_str)

# Encryption
ciphertexts = ecc.encrypt(input_str)
print(f"\nEncrypted into {len(ciphertexts)} chunks:")
for i, (C1, C2) in enumerate(ciphertexts):
    print(f"Chunk {i+1}:")
    print(f"  C1 x: {hex(C1[0])[:20]}...")
    print(f"  C2 x: {hex(C2[0])[:20]}...")

# Decryption
decrypted = ecc.decrypt(ciphertexts)
print("\nDecrypted:", decrypted)
