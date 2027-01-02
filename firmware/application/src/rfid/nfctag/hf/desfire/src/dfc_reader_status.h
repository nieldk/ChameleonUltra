#pragma once

// What a step of any reader comes to. The DESFire reader is in dfc_reader.h and those of
// the MIFARE cards in dfc_*_reader.h.
typedef enum {
    DfcReaderOk = 0,
    // A frame is ready to send. Pass the card's answer to the next step.
    DfcReaderPending,
    // An argument is out of range, or the operation does not fit the session.
    DfcReaderInvalid,
    // The caller-provided output buffer is too small; retry with more space.
    DfcReaderBufferTooSmall,
    // The card's answer is malformed or not the answer this step expects.
    DfcReaderProtocolError,
    // A MAC, a CRC or a returned challenge did not verify.
    DfcReaderIntegrityError,
    // The card refused. dfc_reader_result_status has the status a DESFire gave, and
    // `refusal` that of any other card.
    DfcReaderCardError,
    // This build does not carry what the operation needs.
    DfcReaderUnsupported,
} DfcReaderStatus;

// In `refusal` of the readers in dfc_*_reader.h: the card said nothing at all.
#define DFC_READER_SILENCE 0xFF
