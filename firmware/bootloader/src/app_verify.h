/* Identity and integrity check run on a freshly written app before it is
 * marked valid (UF2 completion, raw COMMIT). */
#ifndef APP_VERIFY_H__
#define APP_VERIFY_H__

#include "fw_ident.h"

/* len: bytes written from FW_APP_BASE. */
fw_err_t app_verify(uint32_t len);

#endif
