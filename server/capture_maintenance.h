/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef CAPTURE_MAINTENANCE_H
#define CAPTURE_MAINTENANCE_H

#include "fwknopd_common.h"

/* Perform one eligible maintenance pass; the caller owns the capture loop. */
void capture_maintenance_service(fko_srv_options_t *opts);

#endif
