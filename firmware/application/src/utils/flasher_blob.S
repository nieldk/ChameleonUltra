/* The flasher binary, built by firmware/flasher. */
    .section .rodata.flasher_blob, "a"
    .balign 4
    .global flasher_blob
    .global flasher_blob_end
flasher_blob:
    .incbin "../objects/flasher.bin"
    .balign 4
flasher_blob_end:
