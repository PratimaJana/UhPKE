# UhPKE: Updatable Hashed Public Key Encryption over CSIDH

A post-quantum **Updatable Public Key Encryption (UhPKE)** scheme built on the **CSIDH-512** isogeny-based group action. This implementation provides forward-secure encryption with efficient key updates based on the hardness of the **Commutative Supersingular Isogeny Diffie-Hellman (CSIDH)** problem.

---

## Overview

UhPKE is a PKE scheme where both the public key and secret key can be updated over time (epochs). An encrypter can always use the current public key, and the decrypter updates its secret key using an update token. Old secret keys cannot decrypt new ciphertexts, providing **forward security**.

### Algorithms

| Algorithm | Description |
|---|---|
| `Setup` | Generates public parameters: prime `p`, base curve `E_0`, class group `Cl(Z[sqrt(-p)])`, hash family `H_k`, KDF |
| `KeyGen` | Samples `a_0 ← Z_N`, computes `pk_0 = E_{A_0} = [a_0]*E_0` |
| `Enc` | Samples `b ← Z_N`, computes `ct = ([b]*E_0, m ⊕ H_k(M_C([b]*pk)))` |
| `Dec` | Computes `h = H_k(M_C([a_i]*ct_1))`, recovers `m = ct_2 ⊕ h` |
| `UpdatePk` | Computes `r_i = KDF(ρ_i)`, `pk_{i+1} = [-r_i]*pk_i`, `up_{i+1} = Enc(pk_i, ρ_i)` |
| `UpdateSk` | Decrypts `ρ_i = Dec(sk_i, up_{i+1})`, computes `sk_{i+1} = sk_i - KDF(ρ_i)` |

---

## Parameters (128-bit Security)

| Parameter | Value |
|---|---|
| Prime `p` | `4 * l_1 * l_2 * ... * l_74 - 1` (512-bit) |
| Primes `l_i` | `3, 5, 7, ..., 373, 587` (74 primes) |
| Base curve `E_0` | `y^2 = x^3 + x` over `F_p` |
| Class number `N` | `254652442229484275177030186010639202161620514305486423592570860975597611726191` |
| Hash | SHAKE128 |
| `MLEN` (message length) | 16 bytes (128 bits) |
| `HASH_BYTES` | 16 bytes |
| `SEED_BYTES` | 16 bytes |

### Key and Ciphertext Sizes

| Object | Size |
|---|---|
| Secret key `sk = a ∈ Z_N` | 32 bytes |
| Public key `pk = E_A` | 64 bytes |
| Ciphertext `ct = (ct_1, ct_2)` | 80 bytes |
| Update token `up` | 80 bytes |

---

## Dependencies

- **GMP** (`libgmp`) — multi-precision arithmetic for class group operations
- **OpenSSL** (`libcrypto`) — `RAND_bytes` for random number generation
- **XKCP** (included) — SHAKE128 implementation for hashing
- **GCC** with `mingw-w64` — C11 compiler

### Install dependencies (MSYS2 MINGW64)

```bash
pacman -S mingw-w64-x86_64-gcc make mingw-w64-x86_64-openssl mingw-w64-x86_64-gmp
```

---

## Build

First build the XKCP Keccak library:

```bash
cd XKCP
make generic64/libkeccak.a
cd ..
```

Then compile any of the programs:

```bash
# Interactive test
cc -I ./ -I p512/ -I XKCP/bin/generic64/ -L XKCP/bin/generic64/ \
   -std=c11 -march=native -O3 -Wl,--stack,67108864 \
   p512/constants.c rng.c fp.c uint.c mont.c csidh.c \
   uhpke.c uhpke_test.c reduce.c classgroup.c \
   -o uhpke_test -lm -lgmp -lcrypto -lkeccak

# Benchmark (average time)
cc -I ./ -I p512/ -I XKCP/bin/generic64/ -L XKCP/bin/generic64/ \
   -std=c11 -march=native -O3 -Wl,--stack,67108864 \
   p512/constants.c rng.c fp.c uint.c mont.c csidh.c \
   uhpke.c uhpke_bench.c reduce.c classgroup.c \
   -o uhpke_bench -lm -lgmp -lcrypto -lkeccak

# Correctness test (100 key updates)
cc -I ./ -I p512/ -I XKCP/bin/generic64/ -L XKCP/bin/generic64/ \
   -std=c11 -march=native -O3 -Wl,--stack,67108864 \
   p512/constants.c rng.c fp.c uint.c mont.c csidh.c \
   uhpke.c uhpke_correctness.c reduce.c classgroup.c \
   -o uhpke_correctness -lm -lgmp -lcrypto -lkeccak
```

---

## Run

```bash
# Interactive test (user inputs message and number of updates)
./uhpke_test

# Benchmark
./uhpke_bench

# Correctness over 100 key updates
./uhpke_correctness
```

---

## File Structure

```
UhPKE/
├── uhpke.h              # UhPKE API header
├── uhpke.c              # UhPKE implementation (KeyGen, Enc, Dec, UpdatePk, UpdateSk)
├── uhpke_test.c         # Interactive test program
├── uhpke_bench.c        # Benchmark (average time)
├── uhpke_bench_total.c  # Benchmark (total time)
├── uhpke_bench_fixed.c  # Benchmark (KeyGen once, rest 100 times)
├── uhpke_correctness.c  # Correctness test over 100 updates
├── uhpke_plot.py        # Plot average runtime graph
├── uhpke_plot_total.py  # Plot total runtime graph
├── uhpke_plot_fixed.py  # Plot fixed benchmark graph
├── csidh.c/h            # CSIDH group action
├── classgroup.c/h       # Class group sampling (Babai rounding)
├── fp.c/h               # Field arithmetic over F_p
├── uint.c/h             # 512-bit integer arithmetic
├── mont.c/h             # Montgomery ladder (xDBL, xADD, xMUL, xISOG)
├── reduce.c/h           # Lattice reduction
├── rng.c/h              # Random bytes (OpenSSL RAND_bytes)
├── parameters.h         # Scheme parameters (MLEN, HASH_BYTES, SHAKE128)
├── HKZbasis.c           # HKZ basis for Babai rounding
├── pool.c               # Pool of short vectors for reduction
├── p512/                # CSIDH-512 constants and assembly
└── XKCP/                # Keccak/SHAKE128 library
```

---

## Correctness

The scheme is correct because the group action is **commutative**:

```
[a_i] * ([b] * E_0) = [b] * ([a_i] * E_0) = [b] * pk_i
```

After key update:
```
pk_{i+1} = [-r_i] * pk_i = [a_i - r_i] * E_0 = [a_{i+1}] * E_0
```

---

## Based On

- **CSIDH**: Castryck, Lange, Martindale, Panny, Renes — *CSIDH: An Efficient Post-Quantum Commutative Group Action* (ASIACRYPT 2018)
- **CSI-FiSh**: Beullens, Kleinjung, Vercauteren — *CSI-FiSh: Efficient Isogeny based Signatures through Class Group Computations* (ASIACRYPT 2019)
- Base implementation: https://github.com/KULeuven-COSIC/CSI-FiSh
