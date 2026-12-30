/* SPDX-License-Identifier: GPL-2.0-or-later */

/* Private client formatting helpers. */

#ifndef SPA_REQUEST_FORMAT_H
#define SPA_REQUEST_FORMAT_H
#include <stdarg.h>
#include <stdio.h>
#ifdef __GNUC__
static inline int complete_format(char *, size_t, const char *, ...)
    __attribute__((format(printf, 3, 4)));
#endif
static inline int complete_format(char *out, size_t cap, const char *format, ...)
{
    va_list args;
    int count;
    va_start(args, format);
    count = vsnprintf(out, cap, format, args);
    va_end(args);
    if (count >= 0 && (size_t)count < cap) return 1;
    if (cap) out[0] = '\0';
    return 0;
}
#endif
