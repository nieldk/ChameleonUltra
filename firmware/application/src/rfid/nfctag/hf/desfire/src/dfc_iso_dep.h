#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// PCB encodings shared by the transport and its wire-level tests.
#define DFC_ISO_DEP_RATS               0xE0
#define DFC_ISO_DEP_I_BLOCK            0x02
#define DFC_ISO_DEP_I_BLOCK_FIXED_MASK 0xE2
#define DFC_ISO_DEP_R_BLOCK            0xA2
#define DFC_ISO_DEP_S_BLOCK            0xC2
#define DFC_ISO_DEP_S_PARAMETERS       0xF0
#define DFC_ISO_DEP_PPS                0xD0
#define DFC_ISO_DEP_PPS0               0x11
#define DFC_ISO_DEP_R_NAK              0x10
#define DFC_ISO_DEP_BLOCK_MASK         0xC0
#define DFC_ISO_DEP_CID                0x08
#define DFC_ISO_DEP_NAD                0x04
#define DFC_ISO_DEP_MORE               0x10
#define DFC_ISO_DEP_SEQUENCE_BIT       0x01
#define DFC_ISO_DEP_MAX_INF            48

// The parts of the block format that depend on nothing but the block. Each card
// family keeps its own block numbering and buffers.

static inline bool dfc_iso_dep_is_rats(const uint8_t* frame, size_t length) {
    return length >= 2 && (frame[0] & 0xF0) == DFC_ISO_DEP_RATS;
}

static inline bool dfc_iso_dep_is_i_block(uint8_t pcb) {
    return (pcb & DFC_ISO_DEP_BLOCK_MASK) == 0x00;
}

static inline bool dfc_iso_dep_is_r_block(uint8_t pcb) {
    return (pcb & DFC_ISO_DEP_BLOCK_MASK) == 0x80;
}

static inline bool dfc_iso_dep_is_s_block(uint8_t pcb) {
    return (pcb & DFC_ISO_DEP_BLOCK_MASK) == 0xC0;
}

static inline bool dfc_iso_dep_is_pps(uint8_t pcb) {
    return (pcb & 0xF0) == DFC_ISO_DEP_PPS;
}

static inline bool dfc_iso_dep_is_deselect(uint8_t pcb) {
    return (pcb & (uint8_t)~DFC_ISO_DEP_CID) == DFC_ISO_DEP_S_BLOCK;
}

// A block without a CID is addressed to card 0.
static inline bool dfc_iso_dep_cid_matches(uint8_t cid, const uint8_t* frame, size_t length) {
    if(frame[0] & DFC_ISO_DEP_CID) return length >= 2 && frame[1] == cid;
    return cid == 0;
}

// Largest INF in a frame of the size a FSDI or FSCI code announces. A block is
// PCB + INF + two CRC bytes, so INF is the frame size minus three before optional
// CID overhead.
static inline uint8_t dfc_iso_dep_max_inf(uint8_t size_index) {
    static const uint16_t frame_size[] = {16, 24, 32, 40, 48, 64, 96, 128, 256};
    uint16_t frame =
        size_index < sizeof(frame_size) / sizeof(frame_size[0]) ? frame_size[size_index] : 256;
    return (uint8_t)(frame - 3);
}
