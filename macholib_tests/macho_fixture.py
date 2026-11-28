"""Small synthetic Mach-O bundles used by the bundle comparison tests.

The files contain just enough of a Mach-O header and load command table for
``macholib.MachO`` to read their dependencies.  They are not executable
images.  Keeping the fixture synthetic makes the tests independent of a
compiler, a macOS SDK, and the libraries installed on the test machine.
"""

import os
import shutil
import struct

from macholib.mach_o import (
    LC_ID_DYLIB,
    LC_LOAD_DYLIB,
    LC_RPATH,
    LC_SEGMENT_64,
    MH_MAGIC_64,
)

CPU_TYPE_ARM64 = 0x0100000C
MH_EXECUTE = 2
MH_DYLIB = 6


def _align8(value):
    return (value + 7) & ~7


def _segment_command():
    return struct.pack(
        "<II16sQQQQIIII",
        LC_SEGMENT_64,
        72,
        b"__TEXT",
        0,
        0,
        0,
        0,
        7,
        5,
        0,
        0,
    )


def _dylib_command(command, name):
    raw_name = name.encode("utf-8") + b"\x00"
    cmdsize = _align8(24 + len(raw_name))
    payload = struct.pack("<IIIIII", command, cmdsize, 24, 2, 0x10000, 0x10000)
    payload += raw_name
    payload += b"\x00" * (cmdsize - len(payload))
    return payload


def _rpath_command(path):
    raw_path = path.encode("utf-8") + b"\x00"
    cmdsize = _align8(12 + len(raw_path))
    payload = struct.pack("<III", LC_RPATH, cmdsize, 12)
    payload += raw_path
    payload += b"\x00" * (cmdsize - len(payload))
    return payload


def write_macho(
    path,
    filetype=MH_EXECUTE,
    install_name=None,
    dependencies=(),
    rpaths=(),
):
    """Write a minimal Mach-O file and return *path*."""

    directory = os.path.dirname(path)
    if directory and not os.path.isdir(directory):
        os.makedirs(directory)
    commands = [_segment_command()]
    if install_name is not None:
        commands.append(_dylib_command(LC_ID_DYLIB, install_name))
    for dependency in dependencies:
        commands.append(_dylib_command(LC_LOAD_DYLIB, dependency))
    for rpath in rpaths:
        commands.append(_rpath_command(rpath))

    body = b"".join(commands)
    header = struct.pack(
        "<IIIIIIII",
        MH_MAGIC_64,
        CPU_TYPE_ARM64,
        0,
        filetype,
        len(commands),
        len(body),
        0,
        0,
    )
    with open(path, "wb") as fileobj:
        fileobj.write(header)
        fileobj.write(body)
    return path


def make_three_library_bundle(
    root,
    app_name="App",
    app_dependencies=None,
    extra_libraries=(),
):
    """Create ``<root>`` with an app executable and three dylibs.

    By default the app loads ``libA``, ``libB`` and ``libC`` and ``libA``
    loads ``libC``.  Passing *app_dependencies* replaces only the app's direct
    load commands, which is how the reference-edit fixture is produced.
    """

    app_root = os.path.join(root, app_name + ".app")
    macos_dir = os.path.join(app_root, "Contents", "MacOS")
    frameworks_dir = os.path.join(app_root, "Contents", "Frameworks")
    libraries = ["libA.dylib", "libB.dylib", "libC.dylib"]
    libraries.extend(extra_libraries)

    if app_dependencies is None:
        app_dependencies = [
            "@executable_path/../Frameworks/libA.dylib",
            "@executable_path/../Frameworks/libB.dylib",
            "@executable_path/../Frameworks/libC.dylib",
        ]

    write_macho(
        os.path.join(macos_dir, app_name),
        filetype=MH_EXECUTE,
        dependencies=app_dependencies,
        rpaths=["@executable_path/../Frameworks"],
    )
    for library in libraries:
        dependencies = []
        if library == "libA.dylib":
            dependencies = ["@loader_path/libC.dylib"]
        write_macho(
            os.path.join(frameworks_dir, library),
            filetype=MH_DYLIB,
            install_name="@rpath/" + library,
            dependencies=dependencies,
            rpaths=["@loader_path"],
        )
    return app_root


def copy_bundle(source_root, target_root):
    """Copy an ``.app`` tree to *target_root* and return the new root."""

    if os.path.exists(target_root):
        shutil.rmtree(target_root)
    parent = os.path.dirname(target_root)
    if parent and not os.path.isdir(parent):
        os.makedirs(parent)
    shutil.copytree(source_root, target_root, symlinks=True)
    return target_root
