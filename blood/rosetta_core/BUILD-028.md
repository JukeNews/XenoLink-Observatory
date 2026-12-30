# XenoLink Observatory: Blood 0.0.28 experimental component

**Scope:** A standalone pure-helper CLI (rosetta_core), not the Observatory GUI, SDR/feeds, network services, hardware or complete Rust application. The current stable full app remains the Rust release.

This guide is for the Blood 0.0.28 candidate. Any older README in the source tree describes historical compiler qualifications. The package version remains 0.1.0 (component version); compiler version is independently fixed at 0.0.28. Qualified product source ref: `a80ec4ce345c31379b289067f8c96d7bde6f5b20`. [Existing three-route component CI](https://github.com/JukeNews/XenoLink-Observatory/actions/runs/52790317235).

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
