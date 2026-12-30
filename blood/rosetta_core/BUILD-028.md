# XenoLink Observatory: Blood 0.0.28 experimental component

**Scope:** A standalone pure-helper CLI (rosetta_core), not the Observatory GUI, SDR/feeds, network services, hardware or complete Rust application. The current stable full app remains the Rust release.

This guide is for the Blood 0.0.28 candidate. Any older README in the source tree describes historical compiler qualifications. The package version remains 0.1.0 (component version); compiler version is independently fixed at 0.0.28. Qualified product source ref: `a80ec4ce345c31379b289067f8c96d7bde6f5b20`. [Existing three-route component CI](https://github.com/JukeNews/XenoLink-Observatory/actions/runs/52790317235).

## Latest qualification (2026-12-30)

The current full-application release is [v0.6.5](https://github.com/JukeNews/XenoLink-Observatory/releases/tag/v0.6.5), which remains the existing Rust application; current main is `7283ac64064fc10dc6f73346b878d621d64ccbe3`. This component is an independently versioned experimental source/portable package, not a relabeled full application, installer, or published release. Its compiler remains the latest tested official Blood **0.0.28** (Linux banner `#de7e0ab5`, Windows banner `#905363dd`, both store vintage `#b6a0044a`). Earlier component versions and historical release artifacts are unchanged.

The optional executable is `rosetta_core-windows-x64.exe`, not `XenoLink.exe`. The exact tested Rosetta source is historically based on v0.6.4-blood.1; the Rust `src/rosetta_compiler.rs` blob remains byte-identical to current v0.6.5. Each component route checked 23 valid and 19 rejecting CLI inputs (65 observed process calls including reference checks); this is not complete Observatory or hardware parity.

The [package CI at exact commit ad96f4cc2a1a](https://github.com/JukeNews/XenoLink-Observatory/actions/runs/52793498058) succeeded on all three routes. These are the previously verified temporary Actions artifact ZIP sizes and SHA-256 values, **not** permanent release assets. Independently verify the extracted package's `SHA256SUMS.txt`, build receipt, and architecture before use. The Windows host-ARM artifact is still an AMD64 executable/library; no native ARM64 claim.

| Route | Bytes | Artifact archive SHA-256 |
| --- | ---: | --- |
| Native Windows x64 | 93407 | `cf880d1c67d6175861ef1bec6d515bc1c7666cdddab23d6e33b4ffb7bb54bb13` |
| Linux x64 | 96598 | `20129c9b7be78187e57538a18a6c0ef8075f02872155342d4c9f96c283aab450` |
| Windows x64 on ARM (compatibility) | 92255 | `bb8b2986993c285849946a5f26c53afa49f25eb08db96476c423be9f01fec353` |

Windows x64 packages import `VCRUNTIME140.dll` and Windows UCRT API-set DLLs. Windows 10/11 normally supplies the UCRT; if the Visual C++ v14 x64 runtime is missing, [Microsoft's supported redistributable](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist/) may be required. No CRT binaries are bundled or installed by this kit. The compiler's supported link mode is dynamic CRT; do not claim a dependency-free executable or a clean consumer-PC install based on hosted CI.

### Separate current-main refresh

This branch is an additive experimental source overlay on exact v0.6.5 main `7283ac64064fc10dc6f73346b878d621d64ccbe3`. The temporary package records above are the earlier qualified historical-line artifacts, not evidence for the fresh overlay. Use its own branch-scoped CI at the exact new head for any fresh package; do not relabel the old archive. Rust and existing product releases remain unchanged.

## Requirements

* Official [Blood 0.0.28 compiler archive](https://github.com/anomalyco/blood/releases/tag/v0.0.28), without installing a new global toolchain. Use the exact Windows x64 ZIP or Linux x64 TAR.GZ, as appropriate. The builder verifies archive size, SHA-256, inner compiler hash, build identity and standard store. It does not download anything.
* Python 3.12+ x64 and Clang 16+ (including the matching linker). On Windows open an **x64 Native Tools Command Prompt for Visual Studio** with C++ build tools, Windows SDK, clang and lld-link on PATH. A Windows-on-ARM user needs an x64 Python/compiler/toolchain for compatibility, not a native ARM build.
* A new writable output location outside the extracted source. No real data is needed.

From the root of the extracted source kit, Windows command prompt:

```bat
python tools\blood\components\package_component.py build --kind xeno --archive "C:\Downloads\blood-0.0.28-windows-x86_64.zip" --out "C:\Temp\blood-xeno-028"
```

Example for Linux:

```sh
python3 tools/blood/components/package_component.py build --kind xeno --archive "$HOME/Downloads/blood-0.0.28-linux-x86_64.tar.gz" --out "$HOME/blood-xeno-028"
```

The output is created only after exact compiler tests and application-independent smoke checks pass. It contains rosetta_core-windows-x64.exe or rosetta_core-linux-x86_64, and licensing and receipt files. On Windows run `rosetta_core-windows-x64.exe stage 0` in the output directory; expected output: `Idle -> Presence legal=true`. The CLI is not XenoLink.exe.

No source installer or runtime is bundled. Existing licenses remain unchanged; retain notices with redistributed work and follow all restrictions. The source package remains experimental; no production release or native ARM64 build is claimed.
