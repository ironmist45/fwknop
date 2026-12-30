/**
 * @file server/incoming_spa.h
 * @brief Header file for incoming_spa.c.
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

#ifndef INCOMING_SPA_H
#define INCOMING_SPA_H

/* Prototypes
*/

/**
 * \brief Process the SPA packet data
 *
 * This is the central function for handling incoming SPA data.  It is called
 * once for each SPA packet to process
 *
 * \param opts Main program data struct
 *
 */
void incoming_spa(fko_srv_options_t *opts);

#endif  /* INCOMING_SPA_H */
