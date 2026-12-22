/* Link-only candidate: 20 Bank1 pages for separate PIV/OpenPGP media. */
MEMORY {
  FLASH : ORIGIN = 0x0c000000, LENGTH = 832K
  NSC   : ORIGIN = 0x0c0ff000, LENGTH = 4K
  RAM   : ORIGIN = 0x30000000, LENGTH = 256K
}
__composite_piv_root = 0x0c0d0000;
__composite_piv_banks = 0x0c0d4000;
__composite_openpgp_root = 0x0c0e4000;
__composite_openpgp_banks = 0x0c0e8000;
__composite_media_end = 0x0c0f8000;
__managed_keys_start = 0x0c0f8000;
__managed_keys_end = 0x0c0fc000;
SECTIONS {
  .nsc : ALIGN(32) { KEEP(*(.nsc)); } > NSC
} INSERT BEFORE .vector_table;
