/* Flash layout shared by the flasher and the app's loader. */
#ifndef FLASHER_LAYOUT_H__
#define FLASHER_LAYOUT_H__

#define FLASHER_BASE        0x000BF000UL   /* debug log ring, borrowed */
#define FLASHER_MAX         0x00007000UL   /* 28 KB */
#define FLASHER_FLAG_ADDR   0x000C6000UL   /* "start flasher" word */
#define FLASHER_FLAG_MAGIC  0x48534C46UL   /* "FLSH" */
#define FLASHER_AREA        0x00008000UL   /* code + flag page */

#define FL_APP_BASE         0x00027000UL
#define FL_APP_END          0x000B4000UL
#define FL_STAGE_BASE       0x000B4000UL   /* same area as hw bl push */
#define FL_BL_BASE          0x000F3000UL
#define FL_BL_END           0x000FE000UL
#define FL_PAGE             4096UL

#endif
