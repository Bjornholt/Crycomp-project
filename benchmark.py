import csv
import statistics
import time
from pathlib import Path

import abdp15
import als16


LENGTH = 8
BOUNDS = (1, 16, 256, 4096)
DIMENSIONS = (2, 4, 8, 16, 32)
BOUND_REPEATS = 25
DIMENSION_REPEATS = 5


def median_time(operation, repeats, expected=None):
    operation()
    times = []
    for _ in range(repeats):
        start = time.perf_counter_ns()
        result = operation()
        times.append(time.perf_counter_ns() - start)
        if expected is not None:
            assert result == expected, f"expected {expected}, got {result}"
    return statistics.median(times) / 1_000_000


def add_row(rows, experiment, scheme, length, bound, operation, repeats, ms):
    rows.append((experiment, scheme, length, bound, operation, repeats, f"{ms:.3f}"))


def benchmark_bounds(group, modulus, rows):
    y = [1] + [0] * (LENGTH - 1)
    abdp_public, abdp_master = abdp15.setup(length=LENGTH, group=group)
    als_public, als_master = als16.setup(
        length=LENGTH, security_bits=128, modulus=modulus
    )
    abdp_key = abdp15.keygen(abdp_master, y, abdp_public[1])
    als_key = als16.keygen(als_master, y)

    for bound in BOUNDS:
        x = [bound] + [0] * (LENGTH - 1)
        abdp_ciphertext = abdp15.encrypt(abdp_public, x)
        als_ciphertext = als16.encrypt(als_public, x)

        abdp_ms = median_time(
            lambda: abdp15.decrypt(abdp_public, y, abdp_key, abdp_ciphertext, bound),
            BOUND_REPEATS, bound,
        )
        als_ms = median_time(
            lambda: als16.decrypt(als_public, y, als_key, als_ciphertext),
            BOUND_REPEATS, bound,
        )
        add_row(rows, "output_bound", "ABDP15 finite field", LENGTH,
                bound, "decrypt", BOUND_REPEATS, abdp_ms)
        add_row(rows, "output_bound", "ALS16", LENGTH,
                bound, "decrypt", BOUND_REPEATS, als_ms)


def benchmark_lengths(group, modulus, rows):
    for length in DIMENSIONS:
        x = [1] + [0] * (length - 1)
        y = [1] * length
        abdp_public, abdp_master = abdp15.setup(length=length, group=group)
        als_public, als_master = als16.setup(
            length=length, security_bits=128, modulus=modulus
        )
        abdp_key = abdp15.keygen(abdp_master, y, abdp_public[1])
        als_key = als16.keygen(als_master, y)
        abdp_ciphertext = abdp15.encrypt(abdp_public, x)
        als_ciphertext = als16.encrypt(als_public, x)

        assert abdp15.decrypt(abdp_public, y, abdp_key, abdp_ciphertext, 1) == 1
        assert als16.decrypt(als_public, y, als_key, als_ciphertext) == 1

        abdp_encrypt_ms = median_time(
            lambda: abdp15.encrypt(abdp_public, x), DIMENSION_REPEATS
        )
        abdp_decrypt_ms = median_time(
            lambda: abdp15.decrypt(abdp_public, y, abdp_key, abdp_ciphertext, 1),
            DIMENSION_REPEATS, 1,
        )
        als_encrypt_ms = median_time(
            lambda: als16.encrypt(als_public, x), DIMENSION_REPEATS
        )
        als_decrypt_ms = median_time(
            lambda: als16.decrypt(als_public, y, als_key, als_ciphertext),
            DIMENSION_REPEATS, 1,
        )

        for scheme, encrypt_ms, decrypt_ms in (
            ("ABDP15 finite field", abdp_encrypt_ms, abdp_decrypt_ms),
            ("ALS16", als_encrypt_ms, als_decrypt_ms),
        ):
            add_row(rows, "vector_length", scheme, length, 1,
                    "encrypt", DIMENSION_REPEATS, encrypt_ms)
            add_row(rows, "vector_length", scheme, length, 1,
                    "decrypt", DIMENSION_REPEATS, decrypt_ms)


def main():
    folder = Path(__file__).parent
    group = tuple(int(value) for value in (folder / "abdp15_target_group.txt").read_text().split())
    modulus = int((folder / "als16_target_modulus.txt").read_text().strip())
    rows = []

    benchmark_bounds(group, modulus, rows)
    benchmark_lengths(group, modulus, rows)

    output = folder / "benchmark_target.csv"
    with output.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(("experiment", "scheme", "vector_length", "output_bound",
                         "operation", "repeats", "median_ms"))
        writer.writerows(rows)
    print(f"Saved {output.name}")


if __name__ == "__main__":
    main()
