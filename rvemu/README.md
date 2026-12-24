a single-hart user-mode little-endian RV64IMAC emulator that loads ELF executables. some notes on behavior:

- only static, non-PIE executables with a soft-float ABI are supported
- executables of a filesize over 10MiB, executables with write-only or W+X `PT_LOAD` segments, or executables with `PT_LOAD` segments whose `p_memsz`s add up to over 10MiB are rejected
- decoding a reserved instruction traps
- unaligned memory accesses are not supported and trap accordingly
- held LR reservations are invalidated by stores/AMOs of the same (singular) hart and `ecall`
- all memory has the LR/SC eventuality property
- and probably more i'm forgetting
