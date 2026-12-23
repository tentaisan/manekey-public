EXTERN(MG24_APPLICATION_PROPERTIES);

MEMORY
{
  FLASH : ORIGIN = 0x08006000, LENGTH = 0x138000
  RAM : ORIGIN = 0x20000008, LENGTH = 0x3fff8
}

/* Preserve the factory loader, candidate media, tail and reset word. */
ASSERT(ORIGIN(FLASH) + LENGTH(FLASH) == 0x0813e000, "reserved flash overlap");
