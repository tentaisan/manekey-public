/* Observed G8U6: 62 KiB Code Flash, 20 KiB SRAM. */
__app_length = DEFINED(__manekey_small_card_media) ? 57K :
               DEFINED(__manekey_card_media) ? 53K :
               (DEFINED(__manekey_media_1k) ? 61K : (DEFINED(__manekey_media_2k) ? 60K :
               (DEFINED(__manekey_media_4k) ? 58K : 54K)));
MEMORY
{
    CODE (rx)  : ORIGIN = 0, LENGTH = __app_length
    USR  (rwx) : ORIGIN = 0x08000000, LENGTH = __app_length
    RAM  (rwx) : ORIGIN = 0x20000000, LENGTH = DEFINED(__manekey_pmp_openpgp) ? 16K :
                                               (DEFINED(__manekey_pmp) ? 14K : 20K)
}
REGION_ALIAS("FLASH", CODE);
REGION_ALIAS("REGION_TEXT", CODE);
REGION_ALIAS("REGION_RODATA", CODE);
REGION_ALIAS("REGION_DATA", RAM);
REGION_ALIAS("REGION_BSS", RAM);
REGION_ALIAS("REGION_HEAP", RAM);
REGION_ALIAS("REGION_STACK", RAM);
