/* Keep both card media areas and the original FIDO tail outside the image. */
ASSERT(LOADADDR(.data) + SIZEOF(.data) <= 0x30800, "card image overlaps reserved media");
