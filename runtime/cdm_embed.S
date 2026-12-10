#ifdef VINE_EMBED_CDM

#if defined(__APPLE__)
  .const_data
#elif defined(_WIN32)
  .section .rdata,"dr"
#else
  .section .rodata
#endif

  .balign 16
  .globl vine_embedded_cdm_data
  .globl vine_embedded_cdm_size
#if defined(__ELF__)
  .hidden vine_embedded_cdm_data
  .hidden vine_embedded_cdm_size
#endif

vine_embedded_cdm_data:
  .incbin "vendor/widevinecdm.dll"
vine_embedded_cdm_end:

  .balign 8
vine_embedded_cdm_size:
  .quad vine_embedded_cdm_end - vine_embedded_cdm_data

#if defined(__linux__) && defined(__ELF__)
  .section .note.GNU-stack,"",@progbits
#endif

#endif /* VINE_EMBED_CDM */
