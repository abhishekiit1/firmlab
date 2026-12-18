"""Read ELF metadata and security protections without executing the target."""

import hashlib
from pathlib import Path
import struct

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

PF_X = 0x1
DF_BIND_NOW = 0x8
DF_1_NOW = 0x1
DF_1_PIE = 0x08000000

RISKY_FUNCTIONS = frozenset(
    {"gets", "strcpy", "strcat", "sprintf", "vsprintf", "system", "popen"}
)
CANARY_SYMBOLS = frozenset({"__stack_chk_fail", "__stack_chk_fail_local", "__stack_chk_guard"})


def sha256_file(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read_protections(kind: str, stack_flags: int | None, has_relro: bool,
                     bind_now: bool, symbols: set[str]) -> dict:
    """Turn raw ELF facts into the four protections. None means unknown or not applicable."""
    if not has_relro:
        relro = "none"
    else:
        relro = "full" if bind_now else "partial"
    return {
        # Without a PT_GNU_STACK header, the kernel may make the stack executable.
        "nx": stack_flags is not None and not stack_flags & PF_X,
        "pie": None if kind == "library" else kind == "pie",
        # A static, stripped program has no symbols to look at.
        "canary": bool(symbols & CANARY_SYMBOLS) if symbols else None,
        "relro": relro,
    }


def dynamic_symbols(elf: ELFFile, segment):
    """Yield the symbols a binary shares with its libraries.

    ELF does not store the number of symbols directly. The older DT_HASH table
    reveals it, but DT_GNU_HASH leaves out imported functions, which are the
    ones we need. Then we use the section header, or if that was stripped, the
    space between the symbol table and the string table that follows it.
    """
    tags = {tag.entry.d_tag: tag.entry.d_val for tag in segment.iter_tags()}
    section = elf.get_section_by_name(".dynsym")
    if "DT_HASH" in tags:
        yield from segment.iter_symbols()
    elif section is not None:
        yield from section.iter_symbols()
    elif "DT_SYMTAB" in tags and "DT_STRTAB" in tags:
        entry_size = 24 if elf.elfclass == 64 else 16
        count = (tags["DT_STRTAB"] - tags["DT_SYMTAB"]) // entry_size
        if not 0 < count <= elf.stream_len // entry_size:
            raise ValueError("cannot find the end of the symbol table")
        for index in range(count):
            yield segment.get_symbol(index)


def inspect_binary(path: Path) -> dict:
    path = path.resolve(strict=True)
    try:
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            interpreter = None
            libraries = set()
            imports = set()
            symbols = set()
            stack_flags = None
            has_relro = bind_now = pie_flag = has_soname = False

            # Router firmware often strips section headers to save space, so
            # everything here comes from segments, which the loader needs.
            for segment in elf.iter_segments():
                segment_type = segment.header.p_type
                if segment_type == "PT_INTERP":
                    interpreter = segment.get_interp_name()
                elif segment_type == "PT_GNU_STACK":
                    stack_flags = segment.header.p_flags
                elif segment_type == "PT_GNU_RELRO":
                    has_relro = True
                elif segment_type == "PT_DYNAMIC":
                    for tag in segment.iter_tags():
                        name, value = tag.entry.d_tag, tag.entry.d_val
                        if name == "DT_NEEDED":
                            libraries.add(tag.needed)
                        elif name == "DT_SONAME":
                            has_soname = True
                        elif name == "DT_BIND_NOW":
                            bind_now = True
                        elif name == "DT_FLAGS":
                            bind_now |= bool(value & DF_BIND_NOW)
                        elif name == "DT_FLAGS_1":
                            bind_now |= bool(value & DF_1_NOW)
                            pie_flag = bool(value & DF_1_PIE)
                    for symbol in dynamic_symbols(elf, segment):
                        if symbol.name:
                            symbols.add(symbol.name)
                            if symbol.entry.st_shndx == "SHN_UNDEF":
                                imports.add(symbol.name)

            elf_type = elf.header.e_type
            if elf_type == "ET_EXEC":
                kind = "executable"
            elif elf_type == "ET_DYN":
                # PIE programs and shared libraries have the same ELF type. Some
                # libraries also name an interpreter, but only they have a SONAME.
                is_program = pie_flag or (interpreter and not has_soname)
                kind = "pie" if is_program else "library"
            else:
                kind = "other"
            return {
                "architecture": elf.get_machine_arch(),
                "bits": elf.elfclass,
                "byte_order": "little" if elf.little_endian else "big",
                "kind": kind,
                "interpreter": interpreter,
                "needed_libraries": sorted(libraries),
                "protections": read_protections(kind, stack_flags, has_relro, bind_now, symbols),
                "risky_functions": sorted(imports & RISKY_FUNCTIONS),
                # accept() is what a server calls to take an incoming connection.
                "accepts_connections": bool(imports & {"accept", "accept4"}),
            }
    # Firmware is untrusted input, and a damaged ELF can make the parser fail in
    # many ways. One bad file must not stop the whole scan.
    except (ELFError, ValueError, EOFError, KeyError, TypeError, AttributeError,
            IndexError, OverflowError, AssertionError, struct.error) as error:
        raise ValueError(f"Cannot inspect ELF file {path.name}: {error}") from error
