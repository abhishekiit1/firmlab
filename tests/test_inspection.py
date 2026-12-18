import struct

import pytest

from conftest import VULNERABLE, WEAK_FLAGS
from firmlab.inspection import inspect_binary, read_protections


def test_weak_program(weak):
    info = inspect_binary(weak)
    assert info["protections"] == {"nx": False, "pie": False, "canary": False, "relro": "none"}
    assert info["risky_functions"] == ["strcpy", "system"]
    assert info["accepts_connections"] is True


def test_strong_program(strong):
    info = inspect_binary(strong)
    assert info["protections"] == {"nx": True, "pie": True, "canary": True, "relro": "full"}
    assert info["risky_functions"] == []
    assert info["accepts_connections"] is False


@pytest.mark.parametrize("style", ["gnu", "sysv"])
def test_symbols_are_found_without_section_headers(build, tmp_path, style):
    # Firmware is often stripped this way. The "gnu" hash style hides imports.
    path = build(f"weak-{style}", VULNERABLE, [*WEAK_FLAGS, f"-Wl,--hash-style={style}"])
    data = bytearray(path.read_bytes())
    data[40:48] = struct.pack("<Q", 0)  # e_shoff
    data[60:64] = bytes(4)              # e_shnum and e_shstrndx
    stripped = tmp_path / "stripped"
    stripped.write_bytes(data)
    assert inspect_binary(stripped)["risky_functions"] == ["strcpy", "system"]


def test_pie_does_not_apply_to_libraries(library):
    info = inspect_binary(library)
    assert info["kind"] == "library"
    assert info["protections"]["pie"] is None


def test_library_with_an_interpreter_is_still_a_library(build):
    # Old uClibc libraries do this. They were once reported as PIE programs.
    source = 'const char interp[] __attribute__((section(".interp"))) = "/lib/ld.so";\nint f(void) { return 1; }\n'
    path = build("libinterp.so", source, ["-shared", "-fPIC", "-Wl,-soname,libinterp.so"])
    info = inspect_binary(path)
    assert info["interpreter"] == "/lib/ld.so"
    assert info["kind"] == "library"


def test_missing_symbols_means_unknown_canary():
    result = read_protections("executable", stack_flags=6, has_relro=True, bind_now=False, symbols=set())
    assert result == {"nx": True, "pie": False, "canary": None, "relro": "partial"}


def test_missing_stack_header_means_no_nx():
    assert read_protections("pie", None, True, True, {"main"})["nx"] is False


@pytest.mark.parametrize("content", [b"", b"hello", b"\x7fELF", b"\x7fELF" + b"\xff" * 200])
def test_damaged_files_raise_value_error(tmp_path, content):
    path = tmp_path / "bad"
    path.write_bytes(content)
    with pytest.raises(ValueError):
        inspect_binary(path)


def test_corrupted_programs_never_crash_the_parser(tmp_path, weak):
    original = weak.read_bytes()
    path = tmp_path / "corrupt"
    for position in range(0, 1200, 3):
        path.write_bytes(original[:position] + b"\xff\xff" + original[position + 2:])
        try:
            inspect_binary(path)
        except ValueError:
            pass
