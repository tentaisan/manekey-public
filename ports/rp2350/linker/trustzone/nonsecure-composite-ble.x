/* Experimental 3AP/BLE split; runtime and isolation are not qualified. */
MEMORY {
    FLASH : ORIGIN = 0x10100000, LENGTH = 0x2A8000
    RAM : ORIGIN = 0x20060000, LENGTH = 0x21FF0
    MARKER : ORIGIN = 0x20081FF0, LENGTH = 0x10
}
SECTIONS {
    .tz_marker (NOLOAD) : { KEEP(*(.tz_marker)); } > MARKER
}
