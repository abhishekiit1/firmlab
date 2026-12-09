"""Read ELF metadata without executing the target."""

import hashlib
from pathlib import Path

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile


def inspect_binary(path: Path) -> dict:
    path = path.resolve(strict=True)
    try:
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
            stream.seek(0)
            elf = ELFFile(stream)
            interpreter = None
            libraries = []
            for segment in elf.iter_segments():
                if segment.header.p_type == "PT_INTERP":
                    interpreter = segment.get_interp_name()
                if segment.header.p_type == "PT_DYNAMIC":
                    libraries.extend(
                        tag.needed for tag in segment.iter_tags()
                        if tag.entry.d_tag == "DT_NEEDED"
                    )
            return {
                "path": str(path),
                "sha256": digest,
                "architecture": elf.get_machine_arch(),
                "machine": elf.header.e_machine,
                "bits": elf.elfclass,
                "byte_order": "little" if elf.little_endian else "big",
                "elf_type": elf.header.e_type,
                "interpreter": interpreter,
                "needed_libraries": sorted(set(libraries)),
            }
    except (ELFError, ValueError, EOFError) as error:
        raise ValueError(f"Cannot inspect ELF file {path}: {error}") from error
