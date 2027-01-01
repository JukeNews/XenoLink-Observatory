# macOS ARM64 CLI update-review experiment

This detached candidate builds on the native Rust 0.6.5 CLI dry-run at `17e8be83e239c062bdd205b9be52ede9d3de3747`, verified by [run 53099437850](https://github.com/JukeNews/XenoLink-Observatory/actions/runs/53099437850) (seven selected pure tests and twelve extracted CLI cases). It is not a public macOS release. The stable v0.6.5 release lists Windows and Linux only.

For an eventual separately qualified ARM64 CLI release, the optional Python companion checks the new canonical stable tag and exact asset name `xenolink-cli-macos-arm64.tar.gz` (not the experimental `-test` archive). It requires unique uploaded assets with GitHub SHA-256 digest metadata, including `SHA256SUMS.txt`, official versioned download URLs, bounded checksum bytes matching that file's own digest, and exactly one line for the package matching the declared package digest. It does not fall back to an older release if the latest stable release lacks a verified Mac CLI package. macOS x86-64 / translated processes are not offered an ARM64 package.

`python3 -I update_check.py --release --check` only reports; the interactive mode can open the official release review page after you approve. It never downloads or installs the executable. The downloaded executable/archive itself must still be verified against the displayed SHA-256 before manual installation. No release is created or changed by this branch.

Existing Windows/Linux release-page behavior and approved clean Git source fast-forward are unchanged. Full Mac GUI, live/device support, OS-confinement support and updater installation remain outside qualification. Aegis on macOS currently reports process separation only; do not treat it as an OS-confined sandbox for untrusted payloads.

The branch tests use mocked release metadata, checksums and browser opening only; they do not make any live network request or access user data.
