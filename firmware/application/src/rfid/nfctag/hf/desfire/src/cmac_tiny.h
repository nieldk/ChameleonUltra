#pragma once

#include <stdint.h>
#include <string.h>

#include "cmac_internal.h"

// Validate segmented input before feeding tiny-crypto-c's streaming CMAC.
static inline bool dfc_cmac_tiny_validate_segments(
    const DfcCryptoSegment* segments,
    size_t segment_count,
    size_t block_size) {
    if(segment_count && !segments) return false;
    size_t total = 0;
    for(size_t i = 0; i < segment_count; i++) {
        if((segments[i].length && !segments[i].data) || total > SIZE_MAX - (block_size - 1) ||
           segments[i].length > SIZE_MAX - total - (block_size - 1))
            return false;
        total += segments[i].length;
    }
    return true;
}
