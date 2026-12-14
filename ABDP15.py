from math import isqrt
from secrets import randbelow

from Crypto.Util.number import getPrime, isPrime


def make_group(bits):
    while True:
        order = getPrime(bits - 1)
        modulus = 2 * order + 1
        if isPrime(modulus):
            break

    while True:
        h = randbelow(modulus - 3) + 2
        generator = pow(h, 2, modulus)
        if generator != 1:
            return modulus, order, generator


def setup(length=8, bits=128, group=None):
    modulus, order, generator = group or make_group(bits)
    secret = [randbelow(order) for _ in range(length)]
    public_values = [pow(generator, value, modulus) for value in secret]
    return (modulus, order, generator, public_values), secret


def keygen(secret, y, order):
    if len(secret) != len(y):
        raise ValueError("vectors must have the same length")
    return sum(a * b for a, b in zip(secret, y)) % order


def encrypt(public_key, x):
    modulus, order, generator, public_values = public_key
    if len(x) != len(public_values):
        raise ValueError("vectors must have the same length")
    r = randbelow(order)
    ciphertext = [pow(generator, r, modulus)]
    ciphertext.extend(
        pow(public_values[i], r, modulus) * pow(generator, x[i] % order, modulus) % modulus
        for i in range(len(x))
    )
    return ciphertext


def decode(generator, value, modulus, order, bound):
    if 2 * bound >= order:
        raise ValueError("bound must be smaller than half the group order")

    width = 2 * bound + 1
    step = isqrt(width)
    if step * step < width:
        step += 1

    target = value * pow(generator, bound, modulus) % modulus
    baby_steps = {}
    current = 1
    for j in range(step):
        baby_steps[current] = j
        current = current * generator % modulus

    giant_step = pow(generator, -step, modulus)
    current = target
    for i in range((width + step - 1) // step):
        j = baby_steps.get(current)
        if j is not None and i * step + j < width:
            return i * step + j - bound
        current = current * giant_step % modulus
    raise ValueError("inner product is outside the search range")


def decrypt(public_key, y, function_key, ciphertext, bound):
    modulus, order, generator, _ = public_key
    if len(ciphertext) != len(y) + 1:
        raise ValueError("ciphertext and vector must have matching lengths")

    value = 1
    for c, y_i in zip(ciphertext[1:], y):
        value = value * pow(c, y_i, modulus) % modulus
    value = value * pow(ciphertext[0], -function_key, modulus) % modulus
    return decode(generator, value, modulus, order, bound)
