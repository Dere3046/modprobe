// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/elf.h>

#include "patch.h"

int __nocfi noinline patch_module(void *buf, size_t len, unsigned long (*resolve)(const char *name))
{
	Elf64_Ehdr *eh = buf;
	Elf64_Shdr *sections, *symsec = NULL, *strsec;
	Elf64_Sym *symbols;
	char *strings;
	size_t i, count;

	if (!buf || !resolve || len < sizeof(*eh) ||
	    !IS_ALIGNED((unsigned long)buf, __alignof__(*eh))) {
		return -EINVAL;
	}
	if (memcmp(eh->e_ident, ELFMAG, SELFMAG) || eh->e_ident[EI_CLASS] != ELFCLASS64 ||
	    eh->e_ident[EI_DATA] != ELFDATA2LSB || eh->e_type != ET_REL ||
	    eh->e_shentsize != sizeof(*sections) || !eh->e_shoff || !eh->e_shnum ||
	    eh->e_shoff > len || !IS_ALIGNED(eh->e_shoff, __alignof__(*sections)) ||
	    eh->e_shnum > (len - eh->e_shoff) / sizeof(*sections)) {
		return -EINVAL;
	}

	sections = buf + eh->e_shoff;
	for (i = 0; i < eh->e_shnum; i++) {
		if (sections[i].sh_type == SHT_SYMTAB) {
			symsec = &sections[i];
			break;
		}
	}
	if (!symsec || symsec->sh_link >= eh->e_shnum || symsec->sh_entsize != sizeof(*symbols) ||
	    symsec->sh_size % sizeof(*symbols) || symsec->sh_offset > len ||
	    symsec->sh_size > len - symsec->sh_offset ||
	    !IS_ALIGNED(symsec->sh_offset, __alignof__(*symbols))) {
		return -EINVAL;
	}
	strsec = &sections[symsec->sh_link];
	if (strsec->sh_type != SHT_STRTAB || strsec->sh_offset > len ||
	    strsec->sh_size > len - strsec->sh_offset) {
		return -EINVAL;
	}

	symbols = buf + symsec->sh_offset;
	strings = buf + strsec->sh_offset;
	count = symsec->sh_size / sizeof(*symbols);
	for (i = 1; i < count; i++) {
		const char *name;
		unsigned long addr;

		if (symbols[i].st_shndx != SHN_UNDEF) {
			continue;
		}
		if (symbols[i].st_name >= strsec->sh_size) {
			return -EINVAL;
		}
		name = strings + symbols[i].st_name;
		if (!memchr(name, 0, strsec->sh_size - symbols[i].st_name)) {
			return -EINVAL;
		}
		if (!*name) {
			continue;
		}
		addr = resolve(name);
		if (!addr) {
			pr_debug("[modprobe] unresolved in vmlinux: %s\n", name);
			continue;
		}
		symbols[i].st_value = addr;
		symbols[i].st_shndx = SHN_ABS;
	}
	return 0;
}
