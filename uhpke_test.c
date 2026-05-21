#include <stdio.h>
#include <string.h>
#include <openssl/rand.h>
#include "uhpke.h"

static void print_hex(const char *label, const unsigned char *buf, int len) {
    printf("%s: ", label);
    for (int i = 0; i < len; i++) printf("%02x", buf[i]);
    printf("\n");
}

static void print_pk(const char *label, const uhpke_pk *pk) {
    uint mc;
    fp_dec(&mc, &pk->A);
    printf("%s (A): ", label);
    for (int i = 0; i < LIMBS; i++)
        printf("%016llx", (unsigned long long)mc.c[LIMBS - 1 - i]);
    printf("\n");
}

static void print_ct(const char *label, const uhpke_ciphertext *ct) {
    printf("%s:\n", label);
    uint mc;
    fp_dec(&mc, &ct->ct1.A);
    printf("  ct1 = E_B (A): ");
    for (int i = 0; i < LIMBS; i++)
        printf("%016llx", (unsigned long long)mc.c[LIMBS - 1 - i]);
    printf("\n");
    print_hex("  ct2", ct->ct2, MLEN);
}

int main() {
    printf("=== UhPKE: Updatable hashed PKE over CSIDH ===\n");
    printf("Parameters:\n");
    printf("  p = 4*l1*...*l74 - 1 (512-bit prime), NUM_PRIMES=74\n");
    printf("  N = 254652442229484275177030186010639202161620514305486423592570860975597611726191\n");
    printf("  Base curve E0: y^2 = x^3 + x (A=0)\n");
    printf("  Hash: SHAKE128, MLEN=%d bytes\n\n", MLEN);

    /* user input: number of updates */
    int num_updates;
    printf("Enter number of key updates: ");
    fflush(stdout);
    scanf("%d", &num_updates);
    getchar(); /* consume newline */

    /* ---- Initial KeyGen ---- */
    printf("\n--- Initial KeyGen ---\n");
    printf("[KeyGen] sampling a0 in Z_N, computing pk0 = [a0]*E0...\n");
    fflush(stdout);

    uhpke_pk *pk = malloc(sizeof(uhpke_pk));
    uhpke_sk *sk = malloc(sizeof(uhpke_sk));
    uhpke_keygen(pk, sk);

    printf("[KeyGen] sk0 = a0 in Z_N = ");
    gmp_printf("%Zd\n", sk->a);
    print_pk("[KeyGen] pk0 = E_A0", pk);
    printf("\n");

    /* ---- Initial Enc/Dec ---- */
    printf("--- Initial Enc/Dec (epoch 0) ---\n");
    printf("Enter message (max %d chars): ", MLEN - 1);
    fflush(stdout);
    unsigned char msg[MLEN];
    memset(msg, 0, MLEN);
    fgets((char *)msg, MLEN, stdin);
    msg[strcspn((char *)msg, "\n")] = 0; /* remove newline */

    uhpke_ciphertext ct;
    unsigned char dec[MLEN];

    printf("[Enc] m = \"%s\"\n", msg);
    fflush(stdout);
    uhpke_enc(pk, msg, &ct);
    print_ct("[Enc] ciphertext", &ct);

    uhpke_dec(sk, &ct, dec);
    printf("[Dec] m = \"%s\"\n", dec);
    printf("[Dec] %s\n\n", memcmp(msg, dec, MLEN) == 0 ? "OK" : "FAILED");
    fflush(stdout);

    /* ---- Update epochs ---- */
    for (int epoch = 1; epoch <= num_updates; epoch++) {
        printf("========== Update Epoch %d ==========\n\n", epoch);

        /* UpdatePk / UpdateSk */
        unsigned char rho[MLEN];
        RAND_bytes(rho, MLEN);
        uhpke_pk *pk_new = malloc(sizeof(uhpke_pk));
        uhpke_sk *sk_new = malloc(sizeof(uhpke_sk));
        uhpke_ciphertext up;

        print_hex("[UpdatePk] rho", rho, MLEN);
        printf("[UpdatePk] r=KDF(rho), pk_new=[-r]*pk, up=Enc(pk,rho)...\n");
        fflush(stdout);
        uhpke_update_pk(pk, rho, pk_new, &up);
        print_pk("[UpdatePk] pk_new = E_A", pk_new);
        print_ct("[UpdatePk] up", &up);

        printf("[UpdateSk] rho=Dec(sk,up), sk_new=sk-KDF(rho)...\n");
        fflush(stdout);
        if (uhpke_update_sk(sk, &up, sk_new) < 0) {
            printf("[UpdateSk] FAILED\n");
            return 1;
        }
        printf("[UpdateSk] sk_new = a in Z_N = ");
        gmp_printf("%Zd\n", sk_new->a);
        print_pk("[UpdateSk] pk_new = E_A", pk_new);
        printf("[UpdateSk] done.\n\n");

        /* free old keys */
        mpz_clear(sk->a);
        free(pk);
        free(sk);
        pk = pk_new;
        sk = sk_new;

        /* Enc/Dec with updated keys */
        printf("--- Enc/Dec (epoch %d) ---\n", epoch);
        printf("Enter message (max %d chars): ", MLEN - 1);
        fflush(stdout);
        unsigned char msg_e[MLEN];
        memset(msg_e, 0, MLEN);
        fgets((char *)msg_e, MLEN, stdin);
        msg_e[strcspn((char *)msg_e, "\n")] = 0;

        uhpke_ciphertext ct_e;
        unsigned char dec_e[MLEN];

        printf("[Enc] m = \"%s\"\n", msg_e);
        fflush(stdout);
        uhpke_enc(pk, msg_e, &ct_e);
        print_ct("[Enc] ciphertext", &ct_e);

        uhpke_dec(sk, &ct_e, dec_e);
        printf("[Dec] m = \"%s\"\n", dec_e);
        printf("[Dec] %s\n\n", memcmp(msg_e, dec_e, MLEN) == 0 ? "OK" : "FAILED");
        fflush(stdout);
    }

    mpz_clear(sk->a);
    free(pk);
    free(sk);
    return 0;
}
