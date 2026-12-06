// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef MODPROBE_PATCH_H
#define MODPROBE_PATCH_H

#include <linux/types.h>

int patch_module(void *buf, size_t len, unsigned long (*resolve)(const char *name));

#endif
