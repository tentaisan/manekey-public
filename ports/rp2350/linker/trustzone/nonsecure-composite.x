/* USB frontend only; the first OpenPGP root at 0x103a8000 is outside NS Flash. */
MEMORY {
    FLASH : ORIGIN = 0x10100000, LENGTH = 0x2A8000
    RAM : ORIGIN = 0x20070000, LENGTH = 0x11FF0
    MARKER : ORIGIN = 0x20081FF0, LENGTH = 0x10
}
SECTIONS {
    .tz_marker (NOLOAD) : { KEEP(*(.tz_marker)); } > MARKER
}
