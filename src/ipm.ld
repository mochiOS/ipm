ENTRY(domain_entry)

PHDRS {
    interface PT_LOAD FLAGS(6);
    executable PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
}

SECTIONS {
    /* mBoot と共有する固定番地をコード量から独立させる。 */
    .ea_mailbox 0x30000 (NOLOAD) : { KEEP(*(.ea_mailbox)) } :interface
    .ea_control 0x31000 (NOLOAD) : { KEEP(*(.ea_control)) } :interface
    .ea_mapping 0x32000 (NOLOAD) : { KEEP(*(.ea_mapping)) } :interface
    ASSERT(SIZEOF(.ea_mailbox) == 4096, "invalid mailbox page")
    ASSERT(SIZEOF(.ea_control) == 4096, "invalid control page")
    ASSERT(. <= 0x35000, "mapping overlaps the clock page")
    .ea_clock 0x35000 : { KEEP(*(.ea_clock)) } :interface
    ASSERT(SIZEOF(.ea_clock) == 4096, "invalid clock page")

    /* 実行可能な区間は一つ。私有データと同じページに置かない。 */
    .text ALIGN(4096) : { *(.text .text.*) *(.rodata .rodata.*) } :executable
    .data ALIGN(4096) : { *(.data .data.*) } :data
    .bss ALIGN(4096) : { *(.bss .bss.*) *(COMMON) } :data
    .ipm_devices ALIGN(4096) (NOLOAD) : { *(.ipm_devices) } :data
    __ipm_text = ADDR(.text);
    __ipm_private = ADDR(.bss);
    __ipm_end = ALIGN(4096);
    /DISCARD/ : { *(.eh_frame*) *(.note*) *(.comment) }
}
