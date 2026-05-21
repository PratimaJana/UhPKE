#include "rng.h"
#include <openssl/rand.h>

void randombytes(void *x, size_t l)
{
    RAND_bytes((unsigned char *)x, l);
}

