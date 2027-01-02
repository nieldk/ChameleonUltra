#pragma once

// Select one preset. A build without an explicit preset uses the full EV3 profile.
#define DFC_PROFILE_MINIMAL_EV1 1
#define DFC_PROFILE_FULL_EV1    2
#define DFC_PROFILE_FULL_EV2    3
#define DFC_PROFILE_FULL_EV3    4
#define DFC_PROFILE_MINIMAL_EV3 5

#ifndef DFC_BUILD_PROFILE
#define DFC_BUILD_PROFILE DFC_PROFILE_FULL_EV3
#endif

#if DFC_BUILD_PROFILE < DFC_PROFILE_MINIMAL_EV1 || DFC_BUILD_PROFILE > DFC_PROFILE_MINIMAL_EV3
#error "DFC_BUILD_PROFILE is not a supported profile"
#endif

// Card technologies. Each is independent of the others: any combination of at
// least one is a valid build. The profile above and every feature gate below
// describe DESFire only, and default to off when it is not built.
#ifndef DFC_ENABLE_DESFIRE
#define DFC_ENABLE_DESFIRE 1
#endif
// MIFARE Classic 1K and 4K.
#ifndef DFC_ENABLE_MIFARE_CLASSIC
#define DFC_ENABLE_MIFARE_CLASSIC 0
#endif
// MIFARE Mini, a Classic with five sectors.
#ifndef DFC_ENABLE_MIFARE_MINI
#define DFC_ENABLE_MIFARE_MINI 0
#endif
// The original MIFARE Ultralight, and its three successors.
#ifndef DFC_ENABLE_MIFARE_ULTRALIGHT
#define DFC_ENABLE_MIFARE_ULTRALIGHT 0
#endif
#ifndef DFC_ENABLE_MIFARE_ULTRALIGHT_C
#define DFC_ENABLE_MIFARE_ULTRALIGHT_C 0
#endif
#ifndef DFC_ENABLE_MIFARE_ULTRALIGHT_EV1
#define DFC_ENABLE_MIFARE_ULTRALIGHT_EV1 0
#endif
#ifndef DFC_ENABLE_MIFARE_ULTRALIGHT_AES
#define DFC_ENABLE_MIFARE_ULTRALIGHT_AES 0
#endif
// The original MIFARE Plus: S, X and SE.
#ifndef DFC_ENABLE_MIFARE_PLUS
#define DFC_ENABLE_MIFARE_PLUS 0
#endif
// Cards that are not NXP's. Without these a build behaves as genuine silicon does, and
// refuses a card that asks for anything else.
//
// Fudan's and unbranded Classic cards: constant challenges, a key B that stays usable when
// it can be read, hidden sectors, backdoor keys and their own ways to refuse.
#ifndef DFC_ENABLE_MIFARE_CLASSIC_CLONES
#define DFC_ENABLE_MIFARE_CLASSIC_CLONES 0
#endif
// The Gen 1a magic Classic, which opens to two frames sent before selection.
#ifndef DFC_ENABLE_MIFARE_GEN1A
#define DFC_ENABLE_MIFARE_GEN1A 0
#endif
// Copies of Ultralight C and EV1: Giantec, Feiju and USCUID-UL.
#ifndef DFC_ENABLE_MIFARE_ULTRALIGHT_CLONES
#define DFC_ENABLE_MIFARE_ULTRALIGHT_CLONES 0
#endif
// The Ultimate Magic Card, also sold as Gen 4 GTU.
#ifndef DFC_ENABLE_MIFARE_GEN4
#define DFC_ENABLE_MIFARE_GEN4 0
#endif
// Shared by the cards above. None of it is built when they are all off. Plus
// brings the Classic engine for its level 1, and Gen 4 for its Classic modes.
#define DFC_ENABLE_CRYPTO1                                                            \
    (DFC_ENABLE_MIFARE_CLASSIC || DFC_ENABLE_MIFARE_MINI || DFC_ENABLE_MIFARE_PLUS || \
     DFC_ENABLE_MIFARE_GEN4)
#define DFC_ENABLE_ULTRALIGHT_FAMILY                                   \
    (DFC_ENABLE_MIFARE_ULTRALIGHT || DFC_ENABLE_MIFARE_ULTRALIGHT_C || \
     DFC_ENABLE_MIFARE_ULTRALIGHT_EV1 || DFC_ENABLE_MIFARE_ULTRALIGHT_AES)
#define DFC_ENABLE_MIFARE (DFC_ENABLE_CRYPTO1 || DFC_ENABLE_ULTRALIGHT_FAMILY)

// The file format of those cards. A tool that only converts files can turn this on
// without any of them.
#ifndef DFC_ENABLE_MIFARE_FILES
#define DFC_ENABLE_MIFARE_FILES DFC_ENABLE_MIFARE
#endif

#if (DFC_ENABLE_MIFARE_CLASSIC_CLONES || DFC_ENABLE_MIFARE_GEN1A) && \
    !DFC_ENABLE_MIFARE_CLASSIC && !DFC_ENABLE_MIFARE_MINI
#error "Classic clones and Gen 1a cards require MIFARE Classic or Mini"
#endif
#if DFC_ENABLE_MIFARE_ULTRALIGHT_CLONES && !DFC_ENABLE_MIFARE_ULTRALIGHT_C && \
    !DFC_ENABLE_MIFARE_ULTRALIGHT_EV1
#error "Ultralight clones require Ultralight C or Ultralight EV1"
#endif

#if !DFC_ENABLE_DESFIRE && !DFC_ENABLE_MIFARE && !DFC_ENABLE_MIFARE_FILES
#error "A build needs at least one card technology"
#endif

#define DFC_PROFILE_IS(profile) (DFC_ENABLE_DESFIRE && DFC_BUILD_PROFILE == (profile))
#define DFC_PROFILE_INCLUDES_FULL_EV1                                                \
    (DFC_PROFILE_IS(DFC_PROFILE_FULL_EV1) || DFC_PROFILE_IS(DFC_PROFILE_FULL_EV2) || \
     DFC_PROFILE_IS(DFC_PROFILE_FULL_EV3))
#define DFC_PROFILE_INCLUDES_EV2 \
    (DFC_PROFILE_IS(DFC_PROFILE_FULL_EV2) || DFC_PROFILE_IS(DFC_PROFILE_FULL_EV3))
#define DFC_PROFILE_INCLUDES_EV3 \
    (DFC_PROFILE_IS(DFC_PROFILE_FULL_EV3) || DFC_PROFILE_IS(DFC_PROFILE_MINIMAL_EV3))

#ifndef DFC_ENABLE_GENERATION_EV1
// Generation and storage switches describe the supported profile and are
// validated against feature gates; they do not remove implementation code.
#define DFC_ENABLE_GENERATION_EV1 DFC_ENABLE_DESFIRE
#endif
#ifndef DFC_ENABLE_GENERATION_EV2
#define DFC_ENABLE_GENERATION_EV2 DFC_PROFILE_INCLUDES_EV2
#endif
#ifndef DFC_ENABLE_GENERATION_EV3
#define DFC_ENABLE_GENERATION_EV3 DFC_PROFILE_INCLUDES_EV3
#endif

#ifndef DFC_ENABLE_STORAGE_2K
#define DFC_ENABLE_STORAGE_2K DFC_ENABLE_DESFIRE
#endif
#ifndef DFC_ENABLE_STORAGE_4K
#define DFC_ENABLE_STORAGE_4K DFC_PROFILE_INCLUDES_FULL_EV1
#endif
#ifndef DFC_ENABLE_STORAGE_8K
#define DFC_ENABLE_STORAGE_8K DFC_PROFILE_INCLUDES_FULL_EV1
#endif
#ifndef DFC_ENABLE_STORAGE_16K
#define DFC_ENABLE_STORAGE_16K DFC_PROFILE_INCLUDES_EV2
#endif
#ifndef DFC_ENABLE_STORAGE_32K
#define DFC_ENABLE_STORAGE_32K DFC_PROFILE_INCLUDES_EV2
#endif

#ifndef DFC_ENABLE_AUTH_D40
#define DFC_ENABLE_AUTH_D40 DFC_ENABLE_DESFIRE
#endif
#ifndef DFC_ENABLE_AUTH_ISO
#define DFC_ENABLE_AUTH_ISO DFC_PROFILE_INCLUDES_FULL_EV1
#endif
#ifndef DFC_ENABLE_AUTH_AES
#define DFC_ENABLE_AUTH_AES DFC_PROFILE_INCLUDES_FULL_EV1
#endif
#ifndef DFC_ENABLE_EV2_SECURE_MESSAGING
#define DFC_ENABLE_EV2_SECURE_MESSAGING DFC_PROFILE_INCLUDES_EV2
#endif
#ifndef DFC_ENABLE_ISO7816
#define DFC_ENABLE_ISO7816 DFC_PROFILE_INCLUDES_FULL_EV1
#endif
#ifndef DFC_ENABLE_ISO7816_AUTH
#define DFC_ENABLE_ISO7816_AUTH DFC_ENABLE_ISO7816
#endif
#ifndef DFC_ENABLE_SPECIAL_KEY_STATUS
#define DFC_ENABLE_SPECIAL_KEY_STATUS DFC_PROFILE_IS(DFC_PROFILE_FULL_EV3)
#endif

#ifndef DFC_ENABLE_BACKUP_FILES
#define DFC_ENABLE_BACKUP_FILES DFC_PROFILE_INCLUDES_FULL_EV1
#endif
#ifndef DFC_ENABLE_VALUE_FILES
#define DFC_ENABLE_VALUE_FILES DFC_PROFILE_INCLUDES_FULL_EV1
#endif
#ifndef DFC_ENABLE_RECORD_FILES
#define DFC_ENABLE_RECORD_FILES DFC_PROFILE_INCLUDES_FULL_EV1
#endif
#ifndef DFC_ENABLE_TRANSACTION_MAC
#define DFC_ENABLE_TRANSACTION_MAC DFC_PROFILE_INCLUDES_EV2
#endif
#define DFC_ENABLE_TRANSACTIONAL_DATA_FILES (DFC_ENABLE_BACKUP_FILES || DFC_ENABLE_RECORD_FILES)
#ifndef DFC_ENABLE_SDM
#define DFC_ENABLE_SDM DFC_PROFILE_IS(DFC_PROFILE_FULL_EV3)
#endif
#ifndef DFC_ENABLE_PROXIMITY_CHECK
#define DFC_ENABLE_PROXIMITY_CHECK (DFC_PROFILE_INCLUDES_EV2 || DFC_PROFILE_INCLUDES_EV3)
#endif
#ifndef DFC_ENABLE_VIRTUAL_CARD
#define DFC_ENABLE_VIRTUAL_CARD DFC_PROFILE_INCLUDES_EV2
#endif
#ifndef DFC_ENABLE_KEY_SETS
#define DFC_ENABLE_KEY_SETS DFC_PROFILE_INCLUDES_EV2
#endif
#ifndef DFC_ENABLE_DELEGATED_APPLICATIONS
#define DFC_ENABLE_DELEGATED_APPLICATIONS DFC_PROFILE_INCLUDES_EV2
#endif
#ifndef DFC_ENABLE_TRANSACTION_TIMER
#define DFC_ENABLE_TRANSACTION_TIMER DFC_PROFILE_IS(DFC_PROFILE_FULL_EV3)
#endif
#ifndef DFC_ENABLE_APPLICATION_CAPABILITY_DATA
#define DFC_ENABLE_APPLICATION_CAPABILITY_DATA DFC_PROFILE_IS(DFC_PROFILE_FULL_EV3)
#endif
#ifndef DFC_ENABLE_STATIC_SIGNATURE
#define DFC_ENABLE_STATIC_SIGNATURE DFC_PROFILE_INCLUDES_EV2
#endif

// Cipher-family reachability is derived from protocol features. Build systems
// use the same definitions to omit unused primitive and CMAC translation units.
#define DFC_ENABLE_AES_CRYPTO                                                                  \
    (DFC_ENABLE_AUTH_AES || DFC_ENABLE_ISO7816_AUTH || DFC_ENABLE_EV2_SECURE_MESSAGING ||      \
     DFC_ENABLE_SDM || DFC_ENABLE_PROXIMITY_CHECK || DFC_ENABLE_VIRTUAL_CARD ||                \
     DFC_ENABLE_TRANSACTION_MAC || DFC_ENABLE_KEY_SETS || DFC_ENABLE_DELEGATED_APPLICATIONS || \
     DFC_ENABLE_MIFARE_ULTRALIGHT_AES || DFC_ENABLE_MIFARE_PLUS)
#define DFC_ENABLE_DES_CRYPTO                                                 \
    (DFC_ENABLE_AUTH_D40 || DFC_ENABLE_AUTH_ISO || DFC_ENABLE_ISO7816_AUTH || \
     DFC_ENABLE_MIFARE_ULTRALIGHT_C || DFC_ENABLE_MIFARE_GEN4)

// Select one role. A role chooses which halves of the library a build carries,
// independently of the profile, which chooses the card generation.
//
//   target     the card itself: emulator plus the .dfcb codec it loads and
//              dumps credentials with. No text codec and no reader.
//   host       a reader-side client: reader, command encoder and both
//              credential encodings, so it can compile .dfc to .dfcb before
//              loading a target. No emulator.
//   simulator  everything, for workstations that run the card and drive it.
//
// A build without an explicit role is a simulator, which is every part.
#define DFC_ROLE_TARGET    1
#define DFC_ROLE_HOST      2
#define DFC_ROLE_SIMULATOR 3

#ifndef DFC_BUILD_ROLE
#define DFC_BUILD_ROLE DFC_ROLE_SIMULATOR
#endif

#if DFC_BUILD_ROLE < DFC_ROLE_TARGET || DFC_BUILD_ROLE > DFC_ROLE_SIMULATOR
#error "DFC_BUILD_ROLE is not a supported role"
#endif

#ifndef DFC_ENABLE_EMULATOR
#define DFC_ENABLE_EMULATOR (DFC_BUILD_ROLE != DFC_ROLE_HOST)
#endif
#ifndef DFC_ENABLE_READER
#define DFC_ENABLE_READER (DFC_BUILD_ROLE != DFC_ROLE_TARGET)
#endif

// Either side of every card in the build: being one, and talking to one. For DESFire
// that is its commands, sessions and virtual PICC, and dfc_reader.h.
#define DFC_ENABLE_DESFIRE_EMULATOR (DFC_ENABLE_DESFIRE && DFC_ENABLE_EMULATOR)
#define DFC_ENABLE_DESFIRE_READER   (DFC_ENABLE_DESFIRE && DFC_ENABLE_READER)
#define DFC_ENABLE_MIFARE_EMULATOR  (DFC_ENABLE_MIFARE && DFC_ENABLE_EMULATOR)
#define DFC_ENABLE_MIFARE_READER    (DFC_ENABLE_MIFARE && DFC_ENABLE_READER)
// Frames and selection. A DESFire is selected like any other card.
#define DFC_ENABLE_TYPE_A           (DFC_ENABLE_MIFARE || DFC_ENABLE_READER)
// The development interface of dfc_loopback_line.h, which lets whoever can send
// it lines read and change the card. Off unless asked for, and then built from
// its own two files.
#ifndef DFC_ENABLE_LOOPBACK
#define DFC_ENABLE_LOOPBACK 0
#endif

// DFC_ENABLE_BINARY_CODEC predates the split between the two directions of the
// .dfcb codec. Setting it still sets both.
#ifdef DFC_ENABLE_BINARY_CODEC
#ifndef DFC_ENABLE_DER_DECODER
#define DFC_ENABLE_DER_DECODER DFC_ENABLE_BINARY_CODEC
#endif
#ifndef DFC_ENABLE_DER_ENCODER
#define DFC_ENABLE_DER_ENCODER DFC_ENABLE_BINARY_CODEC
#endif
#endif
#ifndef DFC_ENABLE_DER_DECODER
#define DFC_ENABLE_DER_DECODER 1
#endif
// A target that never dumps its credential can drop the encoder.
#ifndef DFC_ENABLE_DER_ENCODER
#define DFC_ENABLE_DER_ENCODER 1
#endif
#ifndef DFC_ENABLE_BINARY_CODEC
#define DFC_ENABLE_BINARY_CODEC (DFC_ENABLE_DER_DECODER || DFC_ENABLE_DER_ENCODER)
#endif
#ifndef DFC_ENABLE_TEXT_CODEC
#define DFC_ENABLE_TEXT_CODEC (DFC_BUILD_ROLE != DFC_ROLE_TARGET)
#endif
// Octets of optional extensions a loaded credential can carry to its next save.
// A file with more still loads, but cannot be written again by this build.
#ifndef DFC_EXTENSION_CAPACITY
#if DFC_BUILD_ROLE == DFC_ROLE_TARGET
#define DFC_EXTENSION_CAPACITY 0
#else
#define DFC_EXTENSION_CAPACITY 1024
#endif
#endif
// The flat, handle-based interface foreign runtimes bind to. It needs a hosted
// C library, so a build asks for it explicitly.
#ifndef DFC_ENABLE_FFI
#define DFC_ENABLE_FFI 0
#endif

#if !DFC_ENABLE_DESFIRE &&                                                                  \
    (DFC_ENABLE_GENERATION_EV1 || DFC_ENABLE_GENERATION_EV2 || DFC_ENABLE_GENERATION_EV3 || \
     DFC_ENABLE_STORAGE_2K || DFC_ENABLE_STORAGE_4K || DFC_ENABLE_STORAGE_8K ||             \
     DFC_ENABLE_STORAGE_16K || DFC_ENABLE_STORAGE_32K || DFC_ENABLE_AUTH_D40 ||             \
     DFC_ENABLE_AUTH_ISO || DFC_ENABLE_AUTH_AES || DFC_ENABLE_EV2_SECURE_MESSAGING ||       \
     DFC_ENABLE_ISO7816 || DFC_ENABLE_ISO7816_AUTH || DFC_ENABLE_SPECIAL_KEY_STATUS ||      \
     DFC_ENABLE_BACKUP_FILES || DFC_ENABLE_VALUE_FILES || DFC_ENABLE_RECORD_FILES ||        \
     DFC_ENABLE_TRANSACTION_MAC || DFC_ENABLE_SDM || DFC_ENABLE_PROXIMITY_CHECK ||          \
     DFC_ENABLE_VIRTUAL_CARD || DFC_ENABLE_KEY_SETS || DFC_ENABLE_DELEGATED_APPLICATIONS || \
     DFC_ENABLE_TRANSACTION_TIMER || DFC_ENABLE_APPLICATION_CAPABILITY_DATA ||              \
     DFC_ENABLE_STATIC_SIGNATURE || DFC_ENABLE_FFI)
#error "DESFire features require DFC_ENABLE_DESFIRE"
#endif
// Session-key derivation and message MACs over AES: DESFire EV2 messaging,
// MIFARE Ultralight AES and MIFARE Plus.
#define DFC_ENABLE_AES_SESSION \
    (DFC_ENABLE_EV2_SECURE_MESSAGING || DFC_ENABLE_MIFARE_ULTRALIGHT_AES || DFC_ENABLE_MIFARE_PLUS)

#if DFC_ENABLE_GENERATION_EV2 && !DFC_ENABLE_GENERATION_EV1
#error "EV2 requires EV1 generation support"
#endif
#if DFC_ENABLE_EV2_SECURE_MESSAGING && !DFC_ENABLE_AUTH_AES
#error "EV2 secure messaging requires AES authentication"
#endif
#if DFC_ENABLE_ISO7816_AUTH && !DFC_ENABLE_ISO7816
#error "ISO 7816 authentication requires ISO 7816 support"
#endif
#if DFC_ENABLE_KEY_SETS && !DFC_ENABLE_EV2_SECURE_MESSAGING
#error "Key sets require EV2 secure messaging"
#endif
#if DFC_ENABLE_DELEGATED_APPLICATIONS && !DFC_ENABLE_EV2_SECURE_MESSAGING
#error "Delegated applications require EV2 secure messaging"
#endif
#if DFC_ENABLE_TRANSACTION_MAC && !DFC_ENABLE_EV2_SECURE_MESSAGING
#error "Transaction MAC requires EV2 secure messaging"
#endif
#if DFC_ENABLE_SDM && !DFC_ENABLE_GENERATION_EV3
#error "Secure dynamic messaging requires EV3 generation support"
#endif
#if DFC_ENABLE_PROXIMITY_CHECK && !DFC_ENABLE_GENERATION_EV2 && !DFC_ENABLE_GENERATION_EV3
#error "Proximity check requires EV2 or EV3 generation support"
#endif
#if DFC_ENABLE_TRANSACTION_TIMER && !DFC_ENABLE_GENERATION_EV3
#error "Transaction timer requires EV3 generation support"
#endif
#if DFC_ENABLE_TRANSACTION_TIMER && !DFC_ENABLE_APPLICATION_CAPABILITY_DATA
#error "Transaction timer requires application capability data"
#endif
#if DFC_ENABLE_TRANSACTION_TIMER && !DFC_ENABLE_EV2_SECURE_MESSAGING
#error "Transaction timer requires EV2 secure messaging"
#endif
#if DFC_ENABLE_APPLICATION_CAPABILITY_DATA && !DFC_ENABLE_GENERATION_EV3
#error "Application capability data requires EV3 generation support"
#endif
#if DFC_ENABLE_STATIC_SIGNATURE && !DFC_ENABLE_GENERATION_EV2 && !DFC_ENABLE_GENERATION_EV3
#error "Static signature requires EV2 or EV3 generation support"
#endif
#if DFC_ENABLE_TEXT_CODEC && !(DFC_ENABLE_DER_DECODER && DFC_ENABLE_DER_ENCODER)
#error "The text codec requires both directions of the binary codec"
#endif
#if !DFC_ENABLE_EMULATOR && !DFC_ENABLE_READER
#error "A build needs the emulator, the reader, or both"
#endif
#if DFC_ENABLE_FFI && !DFC_ENABLE_DER_DECODER
#error "The FFI interface requires the binary decoder"
#endif

enum {
    DfcStorage2KByteCount = 2048,
    DfcStorage4KByteCount = 4096,
    DfcStorage8KByteCount = 8192,
    DfcStorage16KByteCount = 16384,
    DfcStorage32KByteCount = 32768,
};

typedef struct {
    unsigned int generation_ev1              : 1;
    unsigned int generation_ev2              : 1;
    unsigned int generation_ev3              : 1;
    unsigned int storage_2k                  : 1;
    unsigned int storage_4k                  : 1;
    unsigned int storage_8k                  : 1;
    unsigned int storage_16k                 : 1;
    unsigned int storage_32k                 : 1;
    unsigned int ev2_secure_messaging        : 1;
    unsigned int iso7816                     : 1;
    unsigned int transaction_mac             : 1;
    unsigned int secure_dynamic_messaging    : 1;
    unsigned int proximity_check             : 1;
    unsigned int virtual_card                : 1;
    unsigned int key_sets                    : 1;
    unsigned int delegated_applications      : 1;
    unsigned int transaction_timer           : 1;
    unsigned int application_capability_data : 1;
    unsigned int static_signature            : 1;
    unsigned int auth_d40                    : 1;
    unsigned int auth_iso                    : 1;
    unsigned int auth_aes                    : 1;
    unsigned int emulator                    : 1;
    unsigned int reader                      : 1;
    unsigned int der_decoder                 : 1;
    unsigned int der_encoder                 : 1;
    unsigned int text_codec                  : 1;
} DfcBuildCapabilities;

static inline DfcBuildCapabilities dfc_build_capabilities(void) {
    return (DfcBuildCapabilities){
        .generation_ev1 = DFC_ENABLE_GENERATION_EV1,
        .generation_ev2 = DFC_ENABLE_GENERATION_EV2,
        .generation_ev3 = DFC_ENABLE_GENERATION_EV3,
        .storage_2k = DFC_ENABLE_STORAGE_2K,
        .storage_4k = DFC_ENABLE_STORAGE_4K,
        .storage_8k = DFC_ENABLE_STORAGE_8K,
        .storage_16k = DFC_ENABLE_STORAGE_16K,
        .storage_32k = DFC_ENABLE_STORAGE_32K,
        .ev2_secure_messaging = DFC_ENABLE_EV2_SECURE_MESSAGING,
        .iso7816 = DFC_ENABLE_ISO7816,
        .transaction_mac = DFC_ENABLE_TRANSACTION_MAC,
        .secure_dynamic_messaging = DFC_ENABLE_SDM,
        .proximity_check = DFC_ENABLE_PROXIMITY_CHECK,
        .virtual_card = DFC_ENABLE_VIRTUAL_CARD,
        .key_sets = DFC_ENABLE_KEY_SETS,
        .delegated_applications = DFC_ENABLE_DELEGATED_APPLICATIONS,
        .transaction_timer = DFC_ENABLE_TRANSACTION_TIMER,
        .application_capability_data = DFC_ENABLE_APPLICATION_CAPABILITY_DATA,
        .static_signature = DFC_ENABLE_STATIC_SIGNATURE,
        .auth_d40 = DFC_ENABLE_AUTH_D40,
        .auth_iso = DFC_ENABLE_AUTH_ISO,
        .auth_aes = DFC_ENABLE_AUTH_AES,
        .emulator = DFC_ENABLE_EMULATOR,
        .reader = DFC_ENABLE_READER,
        .der_decoder = DFC_ENABLE_DER_DECODER,
        .der_encoder = DFC_ENABLE_DER_ENCODER,
        .text_codec = DFC_ENABLE_TEXT_CODEC,
    };
}
