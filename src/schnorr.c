/*
 * Y = g^x mod p, x = H(secret) mod q
 * R = g^k mod p, c = H(sep || Y || R || window || len(ctx) || ctx) mod q,
 * s = k + c*x mod q
 * verify: g^s == R * Y^c mod p
 */
#include <string.h>

#include "zkcmp.h"

#if defined(LIBRESSL_VERSION_NUMBER)
#define BN_priv_rand_range(k, q) BN_rand_range((k), (q))
#endif

static int
nonzero_rand(BIGNUM *k, const BIGNUM *q)
{
	do
		if (BN_priv_rand_range(k, q) != 1)
			return 0;
	while (BN_is_zero(k));
	return 1;
}

int
commit(struct zkcmp *z, const unsigned char digest[DIGEST_LEN],
    unsigned char commitment[COMMIT_LEN])
{
	BIGNUM *x = BN_bin2bn(digest, DIGEST_LEN, NULL);
	BIGNUM *y = BN_new();
	int status = -1;

	if (x)
		BN_set_flags(x, BN_FLG_CONSTTIME);
	if (x && y && BN_mod(x, x, z->q, z->ctx) == 1 &&
	    BN_mod_exp(y, z->g, x, z->p, z->ctx) == 1 &&
	    BN_bn2binpad(y, commitment, COMMIT_LEN) == COMMIT_LEN)
		status = 0;
	BN_clear_free(x);
	BN_free(y);
	return status;
}

static int
challenge(const struct zkcmp *z, const unsigned char y[COMMIT_LEN],
    const unsigned char r[COMMIT_LEN], BIGNUM *c)
{
	EVP_MD_CTX *h = EVP_MD_CTX_new();
	uint64_t be = htobe64(z->window);
	size_t clen = z->x ? strlen(z->x) : 0;
	uint64_t cl = htobe64(clen);
	unsigned char md[EVP_MAX_MD_SIZE];
	unsigned int len = 0;
	int ok = h != NULL &&
	    EVP_DigestInit_ex(h, z->h, NULL) == 1 &&
	    EVP_DigestUpdate(h, CHALLENGE_SEPARATOR,
	    sizeof(CHALLENGE_SEPARATOR)) == 1 &&
	    EVP_DigestUpdate(h, y, COMMIT_LEN) == 1 &&
	    EVP_DigestUpdate(h, r, COMMIT_LEN) == 1 &&
	    EVP_DigestUpdate(h, &be, sizeof(be)) == 1 &&
	    EVP_DigestUpdate(h, &cl, sizeof(cl)) == 1 &&
	    (clen == 0 || EVP_DigestUpdate(h, z->x, clen) == 1);

	ok = ok && EVP_DigestFinal_ex(h, md, &len) == 1 &&
	    len == DIGEST_LEN && BN_bin2bn(md, DIGEST_LEN, c) != NULL &&
	    BN_mod(c, c, z->q, z->ctx) == 1;
	EVP_MD_CTX_free(h);
	return ok ? 0 : -1;
}

int
prove(struct zkcmp *z, const unsigned char digest[DIGEST_LEN],
    const unsigned char commitment[COMMIT_LEN],
    unsigned char proof[PROOF_LEN])
{
	BIGNUM *x = BN_bin2bn(digest, DIGEST_LEN, NULL);
	BIGNUM *k = BN_new();
	BIGNUM *r = BN_new();
	BIGNUM *c = BN_new();
	unsigned char rb[COMMIT_LEN];
	int status = -1;

	if (x)
		BN_set_flags(x, BN_FLG_CONSTTIME);
	if (k)
		BN_set_flags(k, BN_FLG_CONSTTIME);
	if (x && k && r && c &&
	    BN_mod(x, x, z->q, z->ctx) == 1 &&
	    nonzero_rand(k, z->q) == 1 &&
	    BN_mod_exp(r, z->g, k, z->p, z->ctx) == 1 &&
	    BN_bn2binpad(r, rb, COMMIT_LEN) == COMMIT_LEN &&
	    challenge(z, commitment, rb, c) == 0 &&
	    BN_mod_mul(c, c, x, z->q, z->ctx) == 1 &&
	    BN_mod_add(c, c, k, z->q, z->ctx) == 1 &&
	    BN_bn2binpad(c, proof + COMMIT_LEN, COMMIT_LEN) == COMMIT_LEN) {
		memcpy(proof, rb, COMMIT_LEN);
		status = 0;
	}
	BN_clear_free(x);
	BN_clear_free(k);
	BN_free(r);
	BN_clear_free(c);
	return status;
}

int
verify(struct zkcmp *z, const unsigned char commitment[COMMIT_LEN],
    const unsigned char proof[PROOF_LEN])
{
	BIGNUM *y = BN_bin2bn(commitment, COMMIT_LEN, NULL);
	BIGNUM *r = BN_bin2bn(proof, COMMIT_LEN, NULL);
	BIGNUM *s = BN_bin2bn(proof + COMMIT_LEN, COMMIT_LEN, NULL);
	BIGNUM *c = BN_new();
	BIGNUM *lhs = BN_new();
	BIGNUM *rhs = BN_new();
	int status = DIFF_EXIT;

	if (y && r && s && c && lhs && rhs &&
	    !BN_is_zero(y) && BN_cmp(y, z->p) < 0 &&
	    !BN_is_zero(r) && BN_cmp(r, z->p) < 0 &&
	    BN_cmp(s, z->q) < 0 &&
	    BN_mod_exp(c, y, z->q, z->p, z->ctx) == 1 && BN_is_one(c) &&
	    BN_mod_exp(lhs, r, z->q, z->p, z->ctx) == 1 && BN_is_one(lhs) &&
	    challenge(z, commitment, proof, c) == 0 &&
	    BN_mod_exp(lhs, z->g, s, z->p, z->ctx) == 1 &&
	    BN_mod_exp(rhs, y, c, z->p, z->ctx) == 1 &&
	    BN_mod_mul(rhs, rhs, r, z->p, z->ctx) == 1)
		status = BN_cmp(lhs, rhs) == 0 ? OK_EXIT : DIFF_EXIT;
	BN_free(y);
	BN_free(r);
	BN_free(s);
	BN_free(c);
	BN_free(lhs);
	BN_free(rhs);
	return status;
}
