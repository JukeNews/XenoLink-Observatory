"""Optional update companion. Python 3.10+, no third-party dependencies."""
import argparse
import hashlib
import platform
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import urllib.request
import urllib.parse
import webbrowser

PROJECT = "XenoLink-Observatory"
VERSION = "0.6.5"
ROOT = Path(__file__).resolve().parent
URL = "https://github.com/JukeNews/" + PROJECT


def git(*args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_TERMINAL_PROMPT"] = "0"
    cmd = ["git", "-c", "core.hooksPath=" + os.devnull, "-c", "protocol.allow=never",
           "-c", "protocol.https.allow=always", "-c", "fetch.recurseSubmodules=false"]
    return subprocess.check_output(cmd + list(args), cwd=ROOT, env=env, timeout=90).decode().strip()


def approve(question, check_only):
    print(question, flush=True)
    if check_only or not sys.stdin or not sys.stdin.isatty():
        return False
    return input("Type yes to approve, or press Enter to skip: ").strip().lower() == "yes"


def clean(head):
    if (git("symbolic-ref", "--short", "HEAD") != "main"
            or git("rev-parse", "HEAD") != head
            or git("status", "--porcelain", "--untracked-files=normal")):
        raise RuntimeError("Requires a clean, unchanged main checkout. No installation performed.")


def update_source(check_only):
    head = git("rev-parse", "HEAD")
    target = git("ls-remote", "--exit-code", URL + ".git", "refs/heads/main").split()[0]
    if not re.fullmatch("[0-9a-f]{40}", target):
        raise RuntimeError("Invalid Git revision")
    if head == target:
        print(PROJECT, "is current.")
        return
    if not approve(f"Review {URL}/compare/{head}...{target}\nInstall this source revision?", check_only):
        return
    clean(head)
    git("fetch", "--no-tags", "--no-recurse-submodules", URL + ".git", "refs/heads/main")
    if git("rev-parse", "FETCH_HEAD") != target:
        raise RuntimeError("Upstream changed. Check again before approving.")
    git("merge-base", "--is-ancestor", head, target)
    clean(head)
    git("merge", "--ff-only", "--no-overwrite-ignore", target)
    print("Source updated. Restart or rebuild as appropriate. Previous revision:", head)


def version(tag):
    if not re.fullmatch(r"v?[0-9]+\.[0-9]+\.[0-9]+", tag):
        return None
    return tuple(map(int, tag.lstrip("v").split(".")))


def release_tag(releases):
    tags = [r["tag_name"] for r in releases if not r.get("draft")
            and not r.get("prerelease") and version(r.get("tag_name", ""))]
    return max(tags, key=version, default=None)


MAC_CLI_ASSET = "xenolink-cli-macos-arm64.tar.gz"
CHECKSUM_ASSET = "SHA256SUMS.txt"
MAX_MAC_CLI_BYTES = 64 * 1024 * 1024
MAX_CHECKSUM_BYTES = 64 * 1024
MAC_TAG = re.compile(r"v(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}")


def _latest_mac_release(releases):
    """Only the newest canonical stable release may be offered; no fallback."""
    if not isinstance(releases, list) or any(not isinstance(r, dict) for r in releases):
        raise ValueError("Invalid release list")
    stable = [r for r in releases
              if r.get("draft") is False and r.get("prerelease") is False
              and isinstance(r.get("tag_name"), str)
              and MAC_TAG.fullmatch(r["tag_name"])]
    if not stable:
        return None
    newest = max(stable, key=lambda r: version(r["tag_name"]))
    if sum(r["tag_name"] == newest["tag_name"] for r in stable) != 1:
        raise ValueError("Ambiguous stable release metadata")
    return newest


def _mac_asset(release, name, cap):
    assets = release.get("assets")
    if not isinstance(assets, list) or any(not isinstance(a, dict) for a in assets):
        raise ValueError("Invalid release assets")
    matches = [a for a in assets if a.get("name") == name]
    if len(matches) != 1:
        raise ValueError("Missing or ambiguous " + name)
    asset = matches[0]
    expected = URL + "/releases/download/" + release["tag_name"] + "/" + name
    digest = asset.get("digest")
    size = asset.get("size")
    if (asset.get("state") != "uploaded"
            or asset.get("browser_download_url") != expected
            or not isinstance(digest, str)
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
            or type(size) is not int or not 1 <= size <= cap):
        raise ValueError("Unverified asset metadata: " + name)
    return expected, digest[7:], size


def _checksum_url_ok(url):
    parts = urllib.parse.urlsplit(url)
    return parts.scheme == "https" and parts.netloc in (
        "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com")


class _ChecksumRedirect(urllib.request.HTTPRedirectHandler):
    """Only official HTTPS asset endpoints; this never downloads an executable."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not _checksum_url_ok(newurl):
            raise ValueError("Unexpected checksum redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _read_mac_checksum(url, limit):
    if not _checksum_url_ok(url):
        raise ValueError("Unexpected checksum URL")
    req = urllib.request.Request(url, headers={"User-Agent": PROJECT + "-update-check"})
    with urllib.request.build_opener(_ChecksumRedirect()).open(req, timeout=12) as response:
        if not _checksum_url_ok(response.geturl()):
            raise ValueError("Unexpected checksum response URL")
        return response.read(limit + 1)


def _match_mac_checksum(raw, size, digest, package_digest):
    if len(raw) != size or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("Checksum file does not match release metadata")
    text = raw.decode("ascii")
    rows = []
    for line in text.splitlines():
        match = re.fullmatch(r"([0-9a-fA-F]{64}) [ *](.+)", line)
        if match and match.group(2) == MAC_CLI_ASSET:
            rows.append(match.group(1).lower())
    if rows != [package_digest]:
        raise ValueError("Mac package checksum missing, ambiguous or mismatched")


def review_mac_package(releases, check_only):
    release = _latest_mac_release(releases)
    if release is None or version(release["tag_name"]) <= version(VERSION):
        print(PROJECT, "has no newer stable release.")
        return
    tag = release["tag_name"]
    try:
        _, package_digest, _ = _mac_asset(release, MAC_CLI_ASSET, MAX_MAC_CLI_BYTES)
        checksum_url, checksum_digest, checksum_size = _mac_asset(
            release, CHECKSUM_ASSET, MAX_CHECKSUM_BYTES)
        raw = _read_mac_checksum(checksum_url, checksum_size)
        _match_mac_checksum(raw, checksum_size, checksum_digest, package_digest)
    except (ValueError, OSError) as exc:
        print(f"{PROJECT} {tag}: no verified macOS ARM64 CLI package offered ({exc}).")
        return
    page = URL + "/releases/tag/" + tag
    message = (f"{PROJECT} {tag}: macOS ARM64 CLI package {MAC_CLI_ASSET} available for review."
               f"\nDeclared SHA-256: {package_digest}"
               "\nRelease checksum matches declared package digest; still verify downloaded bytes."
               "\nCLI only. This check does not download or install the package.")
    if check_only:
        print(message)
    elif approve(message + "\nOpen the official release page? " + page, False):
        webbrowser.open(page)


def update_package(check_only):
    req = urllib.request.Request("https://api.github.com/repos/JukeNews/" + PROJECT + "/releases?per_page=30",
                                 headers={"User-Agent": PROJECT + "-update-check"})
    with urllib.request.urlopen(req, timeout=12) as response:
        raw = response.read(4_000_001)
    if len(raw) > 4_000_000:
        raise ValueError("Release list exceeds size limit")
    releases = json.loads(raw)
    if platform.system() == "Darwin":
        if platform.machine().lower() not in ("arm64", "aarch64"):
            print(PROJECT, "has no verified package for this macOS process architecture.")
            return
        return review_mac_package(releases, check_only)
    tag = release_tag(releases)
    if tag is None or version(tag) <= version(VERSION):
        print(PROJECT, "has no newer stable release.")
        return
    page = URL + "/releases/tag/" + tag
    if approve(f"{PROJECT} {tag} available. Open the official download page? {page}", check_only):
        webbrowser.open(page)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Report only, never prompt")
    parser.add_argument("--watch", action="store_true", help="Check now and daily while open")
    parser.add_argument("--release", action="store_true", help="Check releases even in a checkout")
    args = parser.parse_args()
    while True:
        try:
            source = (ROOT / ".git").exists() and not args.release
            (update_source if source else update_package)(args.check)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, EOFError, IndexError, KeyError) as exc:
            print("Update check failed:", exc, file=sys.stderr)
            if not args.watch:
                return 1
        if not args.watch:
            return 0
        time.sleep(86400)


if __name__ == "__main__":
    sys.exit(main())
