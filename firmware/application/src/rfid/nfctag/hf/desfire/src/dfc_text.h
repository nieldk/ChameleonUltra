#pragma once

// Text codec for the DFC v3 authoring encoding (.dfc).
//
// The encoding is the line-oriented representation of a DFC credential.
// "Key: Value", LF terminated, deterministic field order. This codec works on a
// plain char buffer and depends on nothing but the credential model, so the same
// code runs in the host tests and on the device.
//
// Text is an authoring format. The emulator's input is always the binary
// encoding, so the load path compiles text to octets (dfc_der_encode) and reads
// the model back from those octets before anything is emulated.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dfc_credential.h"
#include "dfc_der.h"
#include "dfc_text_lines.h"

#if DFC_ENABLE_TEXT_CODEC

// Parse `len` octets of `text` into `credential`, which is cleared first.
// `detail` may be NULL. Enforces section 2.1 in full plus the section 2.2.4
// semantic rules, so text this accepts is text the binary codec also accepts.
// On any failure, including invalid arguments, `credential` is left empty (see
// dfc_credential_clear), never partly populated.
DfcTextStatus
    dfc_text_parse(DfcCredential* credential, const char* text, size_t len, DfcTextError* detail);

// Streaming form of dfc_text_parse: pulls successive chunks from `source` into
// caller-provided `window` (`window_capacity` must fit the longest line).
DfcTextStatus dfc_text_parse_stream(
    DfcCredential* credential,
    DfcTextSource source,
    void* context,
    char* window,
    size_t window_capacity,
    DfcTextError* detail);

// Write the canonical text of `credential` into `out`, which is NUL-terminated
// when there is room for the terminator. `*len` receives the octet count the
// text occupies, excluding that terminator, whether or not it fit. Returns
// DfcTextCapacity when `out` is too small and DfcTextMalformed when the model
// itself is not representable. Passing NULL and a `cap` of 0 sizes the text
// without writing it.
DfcTextStatus dfc_text_write(const DfcCredential* credential, char* out, size_t cap, size_t* len);

// Write the canonical text of `credential` by handing successive chunks to `sink`,
// without ever holding the whole document in memory (the streaming form of
// dfc_text_write; both emit byte-for-byte the same text). Returns DfcTextOk when the
// whole text was accepted, DfcTextMalformed when the model is not representable, and
// DfcTextCapacity when the sink aborted.
DfcTextStatus
    dfc_text_write_stream(const DfcCredential* credential, DfcTextSink sink, void* context);

// True when `content` opens with the identifier octet of the binary encoding.
// Text never does, because a .dfc document starts with a key.
bool dfc_credential_content_is_binary(const uint8_t* content, size_t len);

// Read a credential in either encoding, telling them apart by the first octet.
// Binary goes through dfc_der_decode and text through dfc_text_parse, so both
// enforce the same rules, and both leave `credential` empty on any failure.
// `detail` may be NULL; for binary input it carries no line, only the failure
// class.
DfcTextStatus dfc_credential_load(
    DfcCredential* credential,
    const uint8_t* content,
    size_t len,
    DfcTextError* detail);

#endif // DFC_ENABLE_TEXT_CODEC
