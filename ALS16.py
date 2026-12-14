import math
from secrets import randbelow

from Crypto.Util.number import getPrime
from sage.all import RealField, ZZ
from sage.stats.distributions.discrete_gaussian_integer import (
    DiscreteGaussianDistributionIntegerSampler,
)


def make_modulus(prime_bits):
    while True:
        q = getPrime(prime_bits - 1)
        p = 2 * q + 1
        if ZZ(p).is_prime(proof=False):
            return p


def sample_secret(length, security_bits, modulus):
    R = RealField(max(256, 2 * security_bits))
    n = R(modulus)
    sigma = 2 * R(security_bits).sqrt() * n**2 * n.sqrt()
    sample = DiscreteGaussianDistributionIntegerSampler(sigma=sigma)
    return [int(ZZ(sample())) for _ in range(length)]


def setup(length=8, security_bits=128, prime_bits=128, modulus=None):
    if modulus is None:
        modulus = make_modulus(prime_bits) * make_modulus(prime_bits)

    while True:
        mark = randbelow(modulus**2 - 1) + 1
        if math.gcd(mark, modulus) == 1:
            break
    generator = pow(mark, 2 * modulus, modulus**2)
    secret = sample_secret(length, security_bits, modulus)
    public_values = [pow(generator, value, modulus**2) for value in secret]
    return (modulus, generator, public_values), secret


def keygen(secret, y):
    if len(secret) != len(y):
        raise ValueError("vectors must have the same length")
    return sum(a * b for a, b in zip(secret, y))


def encrypt(public_key, x):
    modulus, generator, public_values = public_key
    if len(x) != len(public_values):
        raise ValueError("vectors must have the same length")
    r = randbelow(modulus // 4 + 1)
    ciphertext = [pow(generator, r, modulus**2)]
    ciphertext.extend(
        (1 + x[i] * modulus) * pow(public_values[i], r, modulus**2) % modulus**2
        for i in range(len(x))
    )
    return ciphertext


def decrypt(public_key, y, function_key, ciphertext):
    modulus, _, _ = public_key
    if len(ciphertext) != len(y) + 1:
        raise ValueError("ciphertext and vector must have matching lengths")

    value = 1
    for c, y_i in zip(ciphertext[1:], y):
        value = value * pow(c, y_i, modulus**2) % modulus**2
    value = value * pow(ciphertext[0], -function_key, modulus**2) % modulus**2
    result = ((value - 1) % modulus**2) // modulus
    return result if result <= modulus // 2 else result - modulus
