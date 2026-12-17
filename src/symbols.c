#define _GNU_SOURCE
#include <elf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "debugger.h"

static int by_addr(const void *a, const void *b) {
    const struct symbol *x = a, *y = b;
    return (x->addr > y->addr) - (x->addr < y->addr);
}

static unsigned char *read_file(const char *path, size_t *size) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        return NULL;
    }
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    unsigned char *data = n > 0 ? malloc((size_t)n) : NULL;
    if (data && fread(data, 1, (size_t)n, f) != (size_t)n) {
        free(data);
        data = NULL;
    }
    fclose(f);
    *size = (size_t)n;
    return data;
}

static uint64_t load_base(pid_t pid) {
    char exe[512], maps_path[64], line[1024];
    snprintf(maps_path, sizeof maps_path, "/proc/%d/exe", pid);
    ssize_t n = readlink(maps_path, exe, sizeof exe - 1);
    if (n <= 0) {
        return 0;
    }
    exe[n] = '\0';
    snprintf(maps_path, sizeof maps_path, "/proc/%d/maps", pid);
    FILE *f = fopen(maps_path, "r");
    if (!f) {
        return 0;
    }
    uint64_t base = 0;
    while (fgets(line, sizeof line, f)) {
        unsigned long long start, offset;
        char path[512] = "";
        if (sscanf(line, "%llx-%*s %*s %llx %*s %*s %511s", &start, &offset, path) >= 2
            && offset == 0 && strcmp(path, exe) == 0) {
            base = start;
            break;
        }
    }
    fclose(f);
    return base;
}

int sym_load(struct symtab *t, const char *path, pid_t pid) {
    memset(t, 0, sizeof *t);
    size_t size;
    unsigned char *data = read_file(path, &size);
    if (!data) {
        return -1;
    }
    Elf64_Ehdr *eh = (Elf64_Ehdr *)data;
    if (size < sizeof *eh || memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0
        || eh->e_ident[EI_CLASS] != ELFCLASS64 || eh->e_machine != EM_X86_64
        || eh->e_shoff + (uint64_t)eh->e_shnum * sizeof(Elf64_Shdr) > size) {
        free(data);
        return -1;
    }
    Elf64_Shdr *sh = (Elf64_Shdr *)(data + eh->e_shoff);
    t->base = eh->e_type == ET_DYN ? load_base(pid) : 0;

    int want = SHT_SYMTAB;
    for (int pass = 0; pass < 2 && t->count == 0; pass++, want = SHT_DYNSYM) {
        for (int i = 0; i < eh->e_shnum; i++) {
            if (sh[i].sh_type != (Elf64_Word)want || sh[i].sh_link >= eh->e_shnum) {
                continue;
            }
            Elf64_Sym *syms = (Elf64_Sym *)(data + sh[i].sh_offset);
            size_t nsyms = sh[i].sh_size / sizeof(Elf64_Sym);
            const char *strtab = (const char *)(data + sh[sh[i].sh_link].sh_offset);
            t->syms = realloc(t->syms, (t->count + nsyms) * sizeof *t->syms);
            for (size_t j = 0; j < nsyms; j++) {
                int type = ELF64_ST_TYPE(syms[j].st_info);
                Elf64_Half sec = syms[j].st_shndx;
                int code_label = type == STT_NOTYPE && sec < eh->e_shnum
                                 && (sh[sec].sh_flags & SHF_EXECINSTR);
                if ((type != STT_FUNC && !code_label) || sec == SHN_UNDEF
                    || syms[j].st_value == 0 || strtab[syms[j].st_name] == '\0') {
                    continue;
                }
                struct symbol *s = &t->syms[t->count++];
                s->name = strdup(strtab + syms[j].st_name);
                s->addr = t->base + syms[j].st_value;
                s->size = syms[j].st_size;
            }
        }
    }
    free(data);
    qsort(t->syms, t->count, sizeof *t->syms, by_addr);
    return 0;
}

const struct symbol *sym_by_name(const struct symtab *t, const char *name) {
    for (size_t i = 0; i < t->count; i++) {
        if (strcmp(t->syms[i].name, name) == 0) {
            return &t->syms[i];
        }
    }
    return NULL;
}

const struct symbol *sym_by_addr(const struct symtab *t, uint64_t addr) {
    const struct symbol *best = NULL;
    for (size_t i = 0; i < t->count && t->syms[i].addr <= addr; i++) {
        const struct symbol *s = &t->syms[i];
        if (s->size ? addr < s->addr + s->size : addr - s->addr < 4096) {
            best = s;
        }
    }
    return best;
}

void sym_format(const struct symtab *t, uint64_t addr, char *buf, size_t n) {
    const struct symbol *s = sym_by_addr(t, addr);
    if (!s) {
        buf[0] = '\0';
    } else if (addr == s->addr) {
        snprintf(buf, n, "%s", s->name);
    } else {
        snprintf(buf, n, "%s+0x%llx", s->name, (unsigned long long)(addr - s->addr));
    }
}

void sym_list(const struct symtab *t) {
    if (t->count == 0) {
        puts("No function symbols.");
    }
    for (size_t i = 0; i < t->count; i++) {
        printf("  0x%llx  %s\n", (unsigned long long)t->syms[i].addr, t->syms[i].name);
    }
}

void sym_free(struct symtab *t) {
    for (size_t i = 0; i < t->count; i++) {
        free(t->syms[i].name);
    }
    free(t->syms);
    memset(t, 0, sizeof *t);
}
