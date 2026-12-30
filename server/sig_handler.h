/**
 * @file server/sig_handler.h
 * @brief Header file for sig_handler functions and data.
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

#ifndef SIG_HANDLER_H
#define SIG_HANDLER_H

#include <signal.h>

extern volatile sig_atomic_t got_signal;

extern volatile sig_atomic_t got_sighup;
extern volatile sig_atomic_t got_sigint;
extern volatile sig_atomic_t got_sigterm;
extern volatile sig_atomic_t got_sigusr1;
extern volatile sig_atomic_t got_sigusr2;

void sig_handler(int sig);
int set_sig_handlers(void);
int sig_do_stop(void);

#endif /* SIG_HANDLER_H */

/***EOF***/
