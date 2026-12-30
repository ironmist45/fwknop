/**
 * @file server/pcap_capture.h
 * @brief Header file for pcap_capture.c.
 *
 * Fwknop is developed primarily by the people listed in the file AUTHORS.
 *
 * Copyright (C) 2009-2015 fwknop developers and contributors.
 * For a full list of contributors, see the file CREDITS.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * This program is free software; you can redistribute it and/or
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

#ifndef PCAP_CAPTURE_H
#define PCAP_CAPTURE_H

/* How many consecutive pcap capture errors will we allow
 * before giving up and bailing out.
*/
#define MAX_PCAP_ERRORS_BEFORE_BAIL 100

/* Live capture is nonblocking by default, except on FreeBSD and macOS.
 * Preserve the historical platform-specific setting.
 */
#if defined(__FreeBSD__) || defined(__APPLE__)
    #define DEF_PCAP_NONBLOCK 0
#else
    #define DEF_PCAP_NONBLOCK 1
#endif

/* Prototypes
*/
int pcap_capture(fko_srv_options_t *opts);

#endif  /* PCAP_CAPTURE_H */
