#ifndef UHPKE_H
#define UHPKE_H

#include "params.h"
#include "csidh.h"
#include "classgroup.h"
#include "fp.h"
#include "parameters.h"
#include <stdint.h>
#include <string.h>
#include <gmp.h>
#include <stdlib.h>

/* message length = 32 bytes (HASH_BYTES) */
#define MLEN HASH_BYTES

/* ciphertext: (ct1 = [b]*E_0, ct2 = m XOR H_k(M_C([b]*E_A))) */
typedef struct {
    public_key ct1;
    unsigned char ct2[MLEN];
} uhpke_ciphertext;

/* updatable secret key: a_i in Z_N as integer + short vector for action() */
typedef struct {
    mpz_t  a;              /* a_i in Z_N as integer */
    int8_t e[NUM_PRIMES];  /* short vector form for action() */
} uhpke_sk;

/* updatable public key: E_{A_i} = [a_i] * E_0 */
typedef public_key uhpke_pk;

/*
 * KDF: {0,1}^MLEN -> Z_N represented as a short vector
 * Implemented as EXPAND(rho, MLEN, ...) then mod_cn_2_vec
 */
void uhpke_kdf(const unsigned char *rho, int8_t *out_vec);

/* KeyGen: sk0 = a0 in Z_N, pk0 = E_{A0} = [a0]*E_0 */
void uhpke_keygen(uhpke_pk *pk, uhpke_sk *sk);

/* Enc: ct = ([b]*E_0, m XOR H_k(M_C([b]*pk))) */
void uhpke_enc(const uhpke_pk *pk, const unsigned char *m, uhpke_ciphertext *ct);

/* Dec: recover m = ct2 XOR H_k(M_C([a_i]*ct1)) */
int uhpke_dec(const uhpke_sk *sk, const uhpke_ciphertext *ct, unsigned char *m_out);

/*
 * UpdatePk: given pk_i and random rho_i,
 *   r_i = KDF(rho_i), pk_{i+1} = [-r_i]*pk_i
 *   up_{i+1} = Enc(pk_i, rho_i)
 */
void uhpke_update_pk(const uhpke_pk *pk_i, const unsigned char *rho_i,
                     uhpke_pk *pk_next, uhpke_ciphertext *up_next);

/*
 * UpdateSk: given sk_i and up_{i+1},
 *   rho_i = Dec(sk_i, up_{i+1})
 *   sk_{i+1} = sk_i - KDF(rho_i)
 */
int uhpke_update_sk(const uhpke_sk *sk_i, const uhpke_ciphertext *up_next,
                    uhpke_sk *sk_next);

#endif
