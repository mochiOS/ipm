ENTRY(domain_entry)

PHDRS {
    executable PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
}

SECTIONS {
    . = 0x10000;
    .text : { *(.text .text.*) *(.rodata .rodata.*) } :executable
    .data ALIGN(4096) : { *(.data .data.*) } :data
    .bss : { *(.bss .bss.*) *(COMMON) } :data
    ASSERT(. <= 0x30000, "guest overlaps the protected mailbox page")
    .ea_mailbox 0x30000 (NOLOAD) : { KEEP(*(.ea_mailbox)) } :data
    .ea_control 0x31000 (NOLOAD) : { KEEP(*(.ea_control)) } :data
    .ea_mapping 0x32000 (NOLOAD) : { KEEP(*(.ea_mapping)) } :data
    /DISCARD/ : { *(.eh_frame*) *(.note*) *(.comment) }
}
