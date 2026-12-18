/* SPDX-License-Identifier: GPL-3.0-only */
#pragma once
#include "pskdemod.h"

/* Shared LF PWM wave-form pool. Only one LF tag emulates at a time, so every
 * protocol reuses this single buffer instead of each reserving its own. Backed
 * by the PSK pool, which is the largest LF PWM allocation. */
#define LF_PWM_POOL      psk_shared_pwm_vals
#define LF_PWM_POOL_MAX  PSK_PWM_MAX_ENTRIES
