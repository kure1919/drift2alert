#!/usr/bin/env python3
"""Sync the vendored resolver body between drift2alert and activeban.

drift2alert's ``resolver.py`` and activeban's ``everytrust_resolver.py``
are two copies of the same IP->MAC identification code.  The products
deploy independently (detector host vs daemon host), so neither imports
the other at runtime; instead the module *body* -- everything below the
shebang + module docstring header -- is kept byte-identical in both
repositories.  Only the header differs (each copy explains its own
provenance).  If the bodies diverge, detection and enforcement can
disagree about which MAC an IP belongs to, which is exactly the
misidentification the vendoring exists to prevent.

Usage (from a checkout with both repositories side by side):

    python3 tools/sync_resolver.py            # drift2alert -> activeban
    python3 tools/sync_resolver.py --check    # exit 1 if bodies differ
    python3 tools/sync_resolver.py --reverse  # activeban -> drift2alert

Sibling checkouts are looked up next to this repository under the names
``activeban-oss`` / ``activeban`` (and ``lanlookout`` / ``drift2alert``
for this repository).  ``--source`` / ``--dest`` override the paths
explicitly.  The destination header is preserved; only its body is
replaced.  Writes are atomic (temp file + rename, mode preserved).

Edit whichever copy you are working in, then run this script and both
test suites.  ``tests/test_resolver_sync.py`` in each repository checks
the same byte-identity when the sibling checkout is present.
"""
import argparse
import ast
import os
import stat
import sys
import tempfile
from pathlib import Path

# Canonical-body invariants, checked before anything is written: the
# current-identification entry point stays, and the unused
# router-neighbor history helpers (removed 2026-12-18) stay removed.
REQUIRED = ("def resolve_current",)
FORBIDDEN = ("router_neigh_history_observations",
             "merge_router_neigh_history",
             "router_neighbor_history",
             "ROUTER_NEIGH_HISTORY_SECONDS")


def split_header(text, path="<resolver>"):
    """Return (header, body): shebang + module docstring, then the rest.

    The body is everything after the line that closes the module
    docstring, verbatim.  Raises ValueError if there is no module
    docstring to anchor the split on.
    """
    tree = ast.parse(text, filename=str(path))
    if not tree.body or not isinstance(tree.body[0], ast.Expr) \
            or not isinstance(tree.body[0].value, ast.Constant) \
            or not isinstance(tree.body[0].value.value, str):
        raise ValueError("%s: no module docstring header" % path)
    end_line = tree.body[0].end_lineno  # 1-based line closing the docstring
    lines = text.splitlines(keepends=True)
    header = "".join(lines[:end_line])
    body = "".join(lines[end_line:])
    if not body.strip():
        raise ValueError("%s: empty body below header" % path)
    return header, body


def check_invariants(body, path):
    for needle in REQUIRED:
        if needle not in body:
            raise ValueError("%s: canonical body lacks %r" % (path, needle))
    for needle in FORBIDDEN:
        if needle in body:
            raise ValueError(
                "%s: canonical body still contains removed %r"
                % (path, needle))


def first_difference(a, b):
    """Describe the first line where two bodies differ, or None."""
    a_lines = a.splitlines()
    b_lines = b.splitlines()
    for i, (x, y) in enumerate(zip(a_lines, b_lines), 1):
        if x != y:
            return "body line %d:\n  source: %s\n  dest:   %s" % (i, x, y)
    if len(a_lines) != len(b_lines):
        return "body line counts differ: source %d, dest %d" % (
            len(a_lines), len(b_lines))
    return None


def find_sibling(repo_root, names, filename):
    for name in names:
        candidate = repo_root.parent / name / filename
        if candidate.is_file():
            return candidate
    return None


def default_paths(reverse):
    repo_root = Path(__file__).resolve().parent.parent
    drift = repo_root / "resolver.py"
    if not drift.is_file():
        found = find_sibling(repo_root, ("lanlookout", "drift2alert"),
                             "resolver.py")
        drift = found if found is not None else drift
    activeban = find_sibling(repo_root, ("activeban-oss", "activeban"),
                             "everytrust_resolver.py")
    if activeban is None:
        activeban = repo_root.parent / "activeban-oss" \
            / "everytrust_resolver.py"
    if reverse:
        return activeban, drift
    return drift, activeban


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source", type=Path,
                        help="resolver copy to take the body from")
    parser.add_argument("--dest", type=Path,
                        help="resolver copy whose body is replaced "
                             "(its header is preserved)")
    parser.add_argument("--reverse", action="store_true",
                        help="sync activeban -> drift2alert instead of "
                             "the default drift2alert -> activeban")
    parser.add_argument("--check", action="store_true",
                        help="write nothing; exit 1 if the bodies differ")
    args = parser.parse_args(argv)

    source, dest = default_paths(args.reverse)
    if args.source is not None:
        source = args.source
    if args.dest is not None:
        dest = args.dest
    if source.resolve() == dest.resolve():
        print("error: source and dest are the same file: %s" % source,
              file=sys.stderr)
        return 2
    for path in (source, dest):
        if not path.is_file():
            print("error: not found: %s" % path, file=sys.stderr)
            return 2

    try:
        _src_header, src_body = split_header(
            source.read_text(encoding="utf-8"), source)
        dest_header, dest_body = split_header(
            dest.read_text(encoding="utf-8"), dest)
        check_invariants(src_body, source)
    except (ValueError, SyntaxError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2

    if src_body == dest_body:
        print("resolver bodies identical: %s == %s" % (source, dest))
        return 0
    if args.check:
        print("resolver bodies differ: %s != %s" % (source, dest),
              file=sys.stderr)
        print(first_difference(src_body, dest_body), file=sys.stderr)
        print("run tools/sync_resolver.py to sync", file=sys.stderr)
        return 1

    new_text = dest_header + src_body
    ast.parse(new_text, filename=str(dest))  # never write unparseable code
    mode = stat.S_IMODE(dest.stat().st_mode)
    fd, tmp = tempfile.mkstemp(dir=str(dest.parent),
                               prefix=dest.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(new_text)
        os.chmod(tmp, mode)
        os.replace(tmp, dest)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    print("synced resolver body: %s -> %s (dest header preserved)"
          % (source, dest))
    return 0


if __name__ == "__main__":
    sys.exit(main())
