/* Glidecast: the few libsodium calls pair_ap makes, implemented with OpenSSL (already in the app). */
#ifndef GC_SODIUM_COMPAT_H
#define GC_SODIUM_COMPAT_H

#include <stdint.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#define crypto_sign_BYTES 64U
#define crypto_sign_PUBLICKEYBYTES 32U
#define crypto_sign_SECRETKEYBYTES 64U   /* seed || public key, as libsodium lays it out */
#define crypto_sign_SEEDBYTES 32U
#define crypto_box_PUBLICKEYBYTES 32U
#define crypto_box_SECRETKEYBYTES 32U
#define crypto_scalarmult_BYTES 32U

static inline int sodium_init(void) { return 0; }

static inline int
crypto_sign_seed_keypair(unsigned char *pk, unsigned char *sk, const unsigned char *seed)
{
  EVP_PKEY *k = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, 32);
  size_t len = 32;
  if (!k) return -1;
  int ok = EVP_PKEY_get_raw_public_key(k, pk, &len);
  EVP_PKEY_free(k);
  if (ok != 1) return -1;
  memmove(sk, seed, 32);
  memcpy(sk + 32, pk, 32);
  return 0;
}

static inline int
crypto_sign_keypair(unsigned char *pk, unsigned char *sk)
{
  unsigned char seed[32];
  if (RAND_bytes(seed, sizeof(seed)) != 1) return -1;
  return crypto_sign_seed_keypair(pk, sk, seed);
}

static inline void
crypto_sign_ed25519_sk_to_pk(unsigned char *pk, const unsigned char *sk)
{
  memcpy(pk, sk + 32, 32);
}

static inline int
crypto_sign_detached(unsigned char *sig, unsigned long long *siglen, const unsigned char *m,
                     unsigned long long mlen, const unsigned char *sk)
{
  EVP_PKEY *k = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, sk, 32);
  EVP_MD_CTX *c = EVP_MD_CTX_new();
  size_t len = 64;
  int ok = k && c && EVP_DigestSignInit(c, NULL, NULL, NULL, k) == 1
           && EVP_DigestSign(c, sig, &len, m, (size_t) mlen) == 1;
  EVP_MD_CTX_free(c);
  EVP_PKEY_free(k);
  if (siglen) *siglen = ok ? len : 0;
  return ok ? 0 : -1;
}

static inline int
crypto_sign_verify_detached(const unsigned char *sig, const unsigned char *m, unsigned long long mlen,
                            const unsigned char *pk)
{
  EVP_PKEY *k = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pk, 32);
  EVP_MD_CTX *c = EVP_MD_CTX_new();
  int ok = k && c && EVP_DigestVerifyInit(c, NULL, NULL, NULL, k) == 1
           && EVP_DigestVerify(c, sig, 64, m, (size_t) mlen) == 1;
  EVP_MD_CTX_free(c);
  EVP_PKEY_free(k);
  return ok ? 0 : -1;
}

/* X25519: q = n * p. Fails (like libsodium) when the result is all zeroes. */
static inline int
crypto_scalarmult(unsigned char *q, const unsigned char *n, const unsigned char *p)
{
  EVP_PKEY *mine = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, n, 32);
  EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, p, 32);
  EVP_PKEY_CTX *c = mine ? EVP_PKEY_CTX_new(mine, NULL) : NULL;
  size_t len = 32;
  int ok = c && peer && EVP_PKEY_derive_init(c) == 1 && EVP_PKEY_derive_set_peer(c, peer) == 1
           && EVP_PKEY_derive(c, q, &len) == 1 && len == 32;
  EVP_PKEY_CTX_free(c);
  EVP_PKEY_free(peer);
  EVP_PKEY_free(mine);
  if (!ok) return -1;
  unsigned char acc = 0;
  for (int i = 0; i < 32; i++) acc |= q[i];
  return acc ? 0 : -1;
}

static inline int
crypto_box_keypair(unsigned char *pk, unsigned char *sk)
{
  EVP_PKEY *k = NULL;
  size_t len = 32;
  if (RAND_bytes(sk, 32) != 1) return -1;
  k = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, sk, 32);
  int ok = k && EVP_PKEY_get_raw_public_key(k, pk, &len) == 1;
  EVP_PKEY_free(k);
  return ok ? 0 : -1;
}

#endif
