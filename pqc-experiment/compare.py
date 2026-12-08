
import time
from statistics import mean

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey
)

import oqs


def benchmark_x25519():

    times = []

    for _ in range(100):

        start = time.perf_counter()

        alice = X25519PrivateKey.generate()
        bob = X25519PrivateKey.generate()

        alice.exchange(bob.public_key())

        end = time.perf_counter()

        times.append((end - start) * 1000)

    return mean(times)


def benchmark_mlkem():

    times = []

    for _ in range(100):

        start = time.perf_counter()

        with oqs.KeyEncapsulation("ML-KEM-768") as bob:

            public_key = bob.generate_keypair()

            with oqs.KeyEncapsulation("ML-KEM-768") as alice:

                ciphertext, secret = alice.encap_secret(
                    public_key
                )

                bob_secret = bob.decap_secret(ciphertext)

        end = time.perf_counter()

        assert secret == bob_secret

        times.append((end - start) * 1000)

    return mean(times)


print("X25519 average time:", benchmark_x25519(), "ms")

print("ML-KEM-768 average time:", benchmark_mlkem(), "ms")
