from __future__ import absolute_import, print_function

import json
import os
import sys

from macholib import macho_dump, macho_standalone
from macholib.symbols import compare_symbols, format_comparison, read_symbol_slices
from macholib.util import is_platform_file

gCommand = None


def check_file(fp, path, callback):
    if not os.path.exists(path):
        print("%s: %s: No such file or directory" % (gCommand, path), file=sys.stderr)
        return 1

    try:
        is_plat = is_platform_file(path)

    except IOError as msg:
        print("%s: %s: %s" % (gCommand, path, msg), file=sys.stderr)
        return 1

    else:
        if is_plat:
            callback(fp, path)
    return 0


def walk_tree(callback, paths):
    err = 0

    for base in paths:
        if os.path.isdir(base):
            for root, _dirs, files in os.walk(base):
                for fn in files:
                    err |= check_file(sys.stdout, os.path.join(root, fn), callback)
        else:
            err |= check_file(sys.stdout, base, callback)

    return err


def print_usage(fp):
    print("Usage:", file=fp)
    print("  python -mmacholib [help|--help]", file=fp)
    print("  python -mmacholib dump FILE ...", file=fp)
    print("  python -mmacholib find DIR ...", file=fp)
    print("  python -mmacholib symbols FILE [FILE]", file=fp)
    print("  python -mmacholib standalone DIR ...", file=fp)


def print_symbols(path):
    for slice_ in read_symbol_slices(path):
        print(
            "[slice=%r arch=%r offset=%r stripped=%r]"
            % (
                slice_["slice_index"],
                slice_["arch"],
                slice_["offset"],
                slice_["is_stripped"],
            )
        )
        for observation in slice_["observations"]:
            print(
                "\t%d\t%s\t%s\t%r"
                % (
                    observation["symbol_index"],
                    observation["record_offset"],
                    observation["name"],
                    observation["symbol_class"],
                )
            )


def main():
    global gCommand
    if len(sys.argv) < 2:
        print_usage(sys.stderr)
        sys.exit(1)

    gCommand = sys.argv[1]

    if gCommand == "dump":
        walk_tree(macho_dump.print_file, sys.argv[2:])

    elif gCommand == "find":
        walk_tree(lambda fp, path: print(path, file=fp), sys.argv[2:])

    elif gCommand in ("symbols", "symbol-diff", "diff"):
        args = sys.argv[2:]
        as_json = "--json" in args
        args = [arg for arg in args if arg != "--json"]
        if len(args) == 1:
            if as_json:
                slices = read_symbol_slices(args[0])
                print(json.dumps([slice_.to_dict() for slice_ in slices], indent=2))
            else:
                print_symbols(args[0])
        elif len(args) == 2:
            comparison = compare_symbols(args[0], args[1])
            if as_json:
                print(json.dumps(comparison.to_dict(), indent=2, sort_keys=True))
            else:
                print(format_comparison(comparison))
        else:
            print_usage(sys.stderr)
            sys.exit(1)

    elif gCommand == "standalone":
        for dn in sys.argv[2:]:
            macho_standalone.standaloneApp(dn)

    elif gCommand in ("help", "--help"):
        print_usage(sys.stdout)
        sys.exit(0)

    else:
        print_usage(sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
