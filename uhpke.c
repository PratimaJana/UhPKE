#include "uhpke.h"

/* =========================================================
   Internal helpers
   ========================================================= */

/* H_k(M_C(curve)) -> MLEN-byte pad using SHAKE128 */
static void hash_montgomery(const public_key *curve, unsigned char *out) {
    uint mc;
    fp_dec(&mc, &curve->A);
    HASH((unsigned char *)&mc, sizeof(uint), out);
}

/*
 * KDF: {0,1}^MLEN -> Z_N as a short vector
 * Uses EXPAND (SHAKE128) to get 33 bytes, imports as mpz,
 * reduces mod class number, then converts to short vector.
 */
void uhpke_kdf(const unsigned char *rho, int8_t *out_vec) {
    unsigned char expanded[33];
    EXPAND(rho, MLEN, expanded, 33);

    mpz_t r;
    mpz_init(r);
    mpz_import(r, 33, 1, 1, 1, 0, expanded);
    mpz_fdiv_r(r, r, cn);   /* r = r mod N */
    mod_cn_2_vec(r, out_vec);
    mpz_clear(r);
}

/* negate a short vector: out[i] = -in[i] */
static void negate_vec(const int8_t *in, int8_t *out) {
    for (int i = 0; i < NUM_PRIMES; i++)
        out[i] = -in[i];
}

/* subtract short vectors: out[i] = a[i] - b[i] */
static void sub_vec(const int8_t *a, const int8_t *b, int8_t *out) {
    for (int i = 0; i < NUM_PRIMES; i++)
        out[i] = a[i] - b[i];
}

/* =========================================================
   UhPKE.KeyGen
   sk0 = a0 <- Z_N (as short vector),  pk0 = E_{A0} = [a0]*E_0
   ========================================================= */
void uhpke_keygen(uhpke_pk *pk, uhpke_sk *sk) {
    init_classgroup();

    /* sample a0 in Z_N as integer */
    unsigned char seed[SEED_BYTES];
    RAND_bytes(seed, SEED_BYTES);
    mpz_init(sk->a);
    sample_mod_cn_with_seed(seed, sk->a);

    /* convert integer to short vector for action() */
    mod_cn_2_vec(sk->a, sk->e);

    private_key priv;
    memcpy(priv.e, sk->e, NUM_PRIMES);
    action(pk, &base, &priv);
    clear_classgroup();
}

/* =========================================================
   UhPKE.Enc
   i.   b <- Z_N
   ii.  ct1 = [b]*E_0
        ct2 = m XOR H_k(M_C([b]*pk))
   iii. return (ct1, ct2)
   ========================================================= */
void uhpke_enc(const uhpke_pk *pk, const unsigned char *m, uhpke_ciphertext *ct) {
    init_classgroup();
    private_key b_vec;
    sample_from_classgroup(b_vec.e);

    /* i. ct1 = [b]*E_0 */
    action(&ct->ct1, &base, &b_vec);

    /* ii. shared = [b]*pk = [b]*E_{A_i} */
    public_key shared;
    action(&shared, pk, &b_vec);

    /* iii. ct2 = m XOR H_k(M_C(shared)) */
    unsigned char pad[MLEN];
    hash_montgomery(&shared, pad);
    for (int i = 0; i < MLEN; i++)
        ct->ct2[i] = m[i] ^ pad[i];

    clear_classgroup();
}

/* =========================================================
   UhPKE.Dec
   i.  h = H_k(M_C([a_i]*ct1))
   ii. m = ct2 XOR h
   ========================================================= */
int uhpke_dec(const uhpke_sk *sk, const uhpke_ciphertext *ct, unsigned char *m_out) {
    init_classgroup();
    private_key priv;
    memcpy(priv.e, sk->e, NUM_PRIMES);
    public_key shared;
    action(&shared, &ct->ct1, &priv);

    /* i. h = H_k(M_C(shared)) */
    unsigned char pad[MLEN];
    hash_montgomery(&shared, pad);

    /* ii. m = ct2 XOR h */
    for (int i = 0; i < MLEN; i++)
        m_out[i] = ct->ct2[i] ^ pad[i];

    clear_classgroup();
    return 0;
}

/* =========================================================
   UhPKE.UpdatePk
   i.   r_i = KDF(rho_i),  [r_i] in Cl(Z[sqrt(-p)])
   ii.  pk_{i+1} = [-r_i]*pk_i
        up_{i+1} = Enc(pk_i, rho_i)
   iii. return (pk_{i+1}, up_{i+1})
   ========================================================= */
void uhpke_update_pk(const uhpke_pk *pk_i, const unsigned char *rho_i,
                     uhpke_pk *pk_next, uhpke_ciphertext *up_next) {
    init_classgroup();
    int8_t r_vec[NUM_PRIMES];
    uhpke_kdf(rho_i, r_vec);
    int8_t neg_r[NUM_PRIMES];
    negate_vec(r_vec, neg_r);
    private_key neg_r_priv;
    memcpy(neg_r_priv.e, neg_r, NUM_PRIMES);
    action(pk_next, pk_i, &neg_r_priv);
    clear_classgroup();
    uhpke_enc(pk_i, rho_i, up_next);
}

/* =========================================================
   UhPKE.UpdateSk
   i.   rho_i = Dec(sk_i, up_{i+1})
   ii.  sk_{i+1} = sk_i - KDF(rho_i)
   iii. return sk_{i+1}
   ========================================================= */
int uhpke_update_sk(const uhpke_sk *sk_i, const uhpke_ciphertext *up_next,
                    uhpke_sk *sk_next) {
    unsigned char rho_i[MLEN];
    if (uhpke_dec(sk_i, up_next, rho_i) < 0)
        return -1;

    init_classgroup();

    int8_t r_vec[NUM_PRIMES];
    uhpke_kdf(rho_i, r_vec);

    /* sk_{i+1} = sk_i - KDF(rho_i) as vector */
    sub_vec(sk_i->e, r_vec, sk_next->e);

    /* sk_{i+1} as integer: a_{i+1} = a_i - r_i mod N */
    mpz_t r_int;
    mpz_init(r_int);
    unsigned char expanded[33];
    EXPAND(rho_i, MLEN, expanded, 33);
    mpz_import(r_int, 33, 1, 1, 1, 0, expanded);
    mpz_fdiv_r(r_int, r_int, cn);
    mpz_init(sk_next->a);
    mpz_sub(sk_next->a, sk_i->a, r_int);
    mpz_fdiv_r(sk_next->a, sk_next->a, cn);
    mpz_clear(r_int);

    clear_classgroup();
    return 0;
}
