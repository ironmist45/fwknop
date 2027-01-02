/**
 * @file lib/cipher_funcs.h
 * @brief Header for the fwknop cipher_funcs.c.
 *
 * Fwknop is developed primarily by the people listed in the file AUTHORS.
 *
 * Copyright (C) 2009-2015 fwknop developers and contributors.
 * For a full list of contributors, see the file CREDITS.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version 2
 * of the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * See the COPYING file for the complete license text.
 * https://www.gnu.org/licenses/
 */

#ifndef CIPHER_FUNCS_H
#define CIPHER_FUNCS_H 1

#include "rijndael.h"
#include "gpgme_funcs.h"

/* Provide the predicted encrypted data size for given input data based
 * on a 16-byte block size (for Rijndael implementation,this also accounts
 * for the 16-byte salt as well).
*/
#define PREDICT_ENCSIZE(x) (1+(x>>4)+(x&0xf?1:0))<<4

void get_random_data(unsigned char *data, const size_t len);
size_t rij_encrypt(unsigned char *in, size_t len,
    const char *key, const int key_len,
    unsigned char *out, int encryption_mode);
size_t rij_decrypt(unsigned char *in, size_t len,
    const char *key, const int key_len,
    unsigned char *out, int encryption_mode);
int add_salted_str(fko_ctx_t ctx);
int add_gpg_prefix(fko_ctx_t ctx);

/* A short OpenPGP PKESK header uses a one-octet length, so its
 * base64 representation does not begin with the legacy GPG prefix.
 * Keep the existing wire format for the legacy representation.
 */
static inline int
has_short_pkesk_header(const char *data, size_t len)
{
    return data != NULL && len >= B64_GPG_PREFIX_STR_LEN &&
            data[0] == 'h' && data[1] >= 'A' && data[1] <= 'P';
}

#endif /* CIPHER_FUNCS_H */

/***EOF***/
