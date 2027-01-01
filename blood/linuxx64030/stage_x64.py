"""Stage the official Blood 0.0.30 Linux x86_64 archive from its pinned digest.

The archive SHA-256 is the trust anchor. A full member census is independently
recomputed twice, preserving exact file bytes and timestamps during staging.
"""
import hashlib, os, stat, struct, sys, tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SHARED = HERE.parent / "macos030"
SHARED_SHA = "60fb933453a9d5e0dddef6c6349734ef1daa0e4cd1d1b2b02d1ecc499ffe72b6"
if (SHARED / "census_arm.py").is_symlink() or hashlib.sha256((SHARED / "census_arm.py").read_bytes()).hexdigest() != SHARED_SHA:
    raise RuntimeError("shared archive path validator pin differs")
sys.path.insert(0, str(SHARED))
from census_arm import ROOT, NOTICES, canonical, check_path, digest, need

# Official release asset metadata and successful producer job:
# https://github.com/anomalyco/blood/actions/runs/53073990239/job/164348007898
SIZE = 136224757
ARCHIVE = "634709a5df3dcea0b6922ad6d48c426cfe92987f1457c4a13e678ab4915cf1ab"
BANNER = "blood 0.0.30 (#b47e811c, store vintage #0a10e4f8)"
STORE_FILES = 41
STORE_ENTRIES = 55


def native_header(b):
    need(len(b) >= 64 and b[:7] == b"\x7fELF\x02\x01\x01" and
         struct.unpack_from("<H", b, 18)[0] == 62 and
         struct.unpack_from("<H", b, 16)[0] in (2, 3), "not an ELF64 x86-64 executable")
    return {"format": "ELF64", "machine": 62, "type": struct.unpack_from("<H", b, 16)[0]}


def census_pass(archive, dest=None, expected=None):
    archive = Path(archive)
    need(archive.is_file() and not archive.is_symlink() and
         archive.stat().st_size == SIZE and digest(archive) == ARCHIVE, "official tar pin mismatch")
    if dest is not None:
        dest = Path(dest)
        need(expected is not None and not dest.exists(), "new isolated staging required")
        dest.mkdir()
    members = {}
    seen = set()
    expanded = 0
    headers = {}
    dirs = []
    with tarfile.open(archive, "r|gz") as tar:
        for m in tar:
            name, mt = check_path(m)
            key = name.casefold()
            need(key not in seen, "duplicate casefold path")
            seen.add(key)
            expanded += m.size
            need(len(seen) <= 200 and expanded <= 1024**3, "archive bounds")
            row = {"type": "dir" if m.isdir() else "file", "bytes": m.size,
                   "mode": m.mode & 0o777, "mtime_ns": mt}
            if dest is not None:
                need(name in expected["members"] and
                     all(expected["members"][name].get(k) == v for k, v in row.items()),
                     "unexpected staged member metadata")
            p = dest.joinpath(*name.split("/")) if dest is not None else None
            if m.isdir():
                if p is not None:
                    p.mkdir(exist_ok=True)
                    dirs.append((p, row))
            else:
                sha = hashlib.sha256()
                count = 0
                first = b""
                f = p.open("xb") if p is not None else None
                try:
                    with tar.extractfile(m) as src:
                        while True:
                            block = src.read(1 << 20)
                            if not block:
                                break
                            if not first:
                                first = block[:64]
                            count += len(block)
                            need(count <= m.size, "archive member overflow")
                            sha.update(block)
                            if f is not None:
                                f.write(block)
                finally:
                    if f is not None:
                        f.close()
                need(count == m.size, "truncated archive member")
                row["sha256"] = sha.hexdigest()
                if name in ("blood", "blood-dev"):
                    headers[name] = native_header(first)
                if p is not None:
                    need(row == expected["members"][name] and digest(p) == row["sha256"],
                         "staged byte identity mismatch")
                    os.chmod(p, row["mode"])
                    os.utime(p, ns=(int(mt), int(mt)))
                    need(stat.S_IMODE(p.stat().st_mode) == row["mode"] and p.stat().st_mtime_ns == int(mt),
                         "staged mode or timestamp mismatch")
            members[name] = row
    need(set(n.split("/")[0] for n in members) == ROOT and len(headers) == 2,
         "archive root or executable census")
    for name, want in NOTICES.items():
        need(members[name]["sha256"] == want, "official notice mismatch")
    need(members["blood"]["bytes"] == 50794528, "upstream compiler byte size differs")
    for name, row in members.items():
        if "/" in name:
            parent = name.rsplit("/", 1)[0]
            need(parent in members and members[parent]["type"] == "dir", "missing or non-directory parent")
    store = [(n, row) for n, row in members.items() if n == "std-store" or n.startswith("std-store/")]
    st = [[n.removeprefix("std-store/"), row["bytes"], row["sha256"], row["mtime_ns"]]
          for n, row in sorted(store) if row["type"] == "file"]
    need(len(store) == STORE_ENTRIES and len(st) == STORE_FILES and "std-store/sysroot.k2" in members,
         "official store census differs")
    need(all(row["mode"] == 0o755 if row["type"] == "dir" else row["mode"] in (0o444, 0o555)
             for n, row in store), "unexpected official store mode")
    out = dict(target="linux-x86_64", archive_size=SIZE, archive_sha256=ARCHIVE,
               banner=BANNER, headers=headers, members=members, expanded_bytes=expanded,
               member_count=len(members), file_count=sum(row["type"] == "file" for row in members.values()),
               store_files=len(st), store_bytes=sum(row[1] for row in st),
               store_sha256=hashlib.sha256(canonical(st)).hexdigest(), store_rows=st)
    if dest is not None:
        for p, row in reversed(dirs):
            mt = int(row["mtime_ns"])
            os.chmod(p, row["mode"])
            os.utime(p, ns=(mt, mt))
            need(stat.S_IMODE(p.stat().st_mode) == row["mode"] and p.stat().st_mtime_ns == mt,
                 "staged directory mode or timestamp mismatch")
        need(out == expected and len([p for p in dest.rglob("*") if p.is_file()]) == out["file_count"],
             "staged full second census mismatch")
    return out


def stage(archive, dest):
    # This expected member profile is derived from the independently pinned
    # official archive, not an independently published per-member profile.
    expected = census_pass(archive)
    actual = census_pass(archive, dest, expected)
    actual["profile_sha256"] = hashlib.sha256(canonical(actual)).hexdigest()
    return actual
