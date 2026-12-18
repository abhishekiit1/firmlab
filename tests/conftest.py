"""Build real ELF files and firmware images, so tests do not rely on mocks."""

import shutil
import subprocess

import pytest

VULNERABLE = """
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/socket.h>
int main(int argc, char **argv) {
    char buffer[16];
    strcpy(buffer, argv[argc - 1]);
    accept(0, 0, 0);
    return system(buffer);
}
"""
SAFE = "#include <stdio.h>\nint main(void) { char b[64]; return fgets(b, 64, stdin) == 0; }\n"
WEAK_FLAGS = ["-no-pie", "-fno-stack-protector", "-z", "execstack", "-z", "norelro"]
STRONG_FLAGS = ["-fPIE", "-pie", "-fstack-protector-all", "-z", "noexecstack", "-z", "relro", "-z", "now"]


@pytest.fixture(scope="session")
def build(tmp_path_factory):
    if not shutil.which("gcc"):
        pytest.skip("gcc is not installed")
    folder = tmp_path_factory.mktemp("elf")

    def compile_file(name, source, flags):
        code, output = folder / f"{name}.c", folder / name
        code.write_text(source)
        # Fortify would replace strcpy with a checked version.
        subprocess.run(["gcc", "-O0", "-U_FORTIFY_SOURCE", "-w", *flags, str(code), "-o", str(output)],
                       check=True, capture_output=True)
        return output
    return compile_file


@pytest.fixture(scope="session")
def weak(build):
    return build("weak", VULNERABLE, WEAK_FLAGS)


@pytest.fixture(scope="session")
def strong(build):
    return build("strong", SAFE, STRONG_FLAGS)


@pytest.fixture(scope="session")
def library(build):
    return build("libdemo.so", "int demo(void) { return 1; }\n", ["-shared", "-fPIC", "-Wl,-soname,libdemo.so"])


@pytest.fixture
def firmware(tmp_path, weak, strong):
    if not shutil.which("mksquashfs"):
        pytest.skip("squashfs-tools is not installed")
    root = tmp_path / "source"
    (root / "bin").mkdir(parents=True)
    shutil.copy(weak, root / "bin/weak")
    shutil.copy(weak, root / "bin/weak-copy")
    shutil.copy(strong, root / "bin/strong")
    (root / "bin/link").symlink_to("/bin/sh")
    (root / "readme.txt").write_text("not a program")
    (root / "bin/broken").write_bytes(weak.read_bytes()[:200])
    image = tmp_path / "rootfs.squashfs"
    subprocess.run(["mksquashfs", str(root), str(image), "-quiet", "-no-progress"], check=True, capture_output=True)
    # Like a real image: a bootloader with a chance "hsqs", the filesystem, then padding.
    path = tmp_path / "firmware.bin"
    path.write_bytes(b"BOOT" * 500 + b"hsqs" + b"\xff" * 1000 + image.read_bytes() + b"\xff" * 500)
    return path
