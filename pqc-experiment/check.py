import oqs

print("Available KEM algorithms:")

for algorithm in oqs.get_enabled_kem_mechanisms():
    if "ML-KEM" in algorithm:
        print(algorithm)