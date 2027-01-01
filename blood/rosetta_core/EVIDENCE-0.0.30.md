# Rosetta Core — Blood 0.0.30 native CLI evidence

**Status: detached optional numerical component, verified on four native hosts.** The normal XenoLink application remains unchanged.

This is a bounded, offline demonstration of primality and semiprime factoring, SKI prefix-bit encoding/decoding and packing, and an abstract ordered-stage enum. The CLI reads command-line operands and writes fixed results or errors. It does not contact any service or radio, acquire observations, open application data, execute live protocol stages, test a sandbox, or control a device.

## Actual native results

Each listed public job completed successfully on 2027-01-01 with the exact same detached source, verified official Blood **0.0.30** compiler, and synthetic corpus. Each host passed 10 tests in VM, native development and native release modes (30 suite executions), then 42 actual native CLI processes: 23 exact positive results and 19 rejected requests.

| Native host | Pinned proof commit | Actual CI | Compiler build |
| --- | --- | --- | --- |
| Windows x64 | `b6c0895997f995d962858b8fd85d8f1640049669` | [53091985758](https://github.com/JukeNews/XenoLink-Observatory/actions/runs/53091985758) | `#29ac5249` |
| macOS ARM64 | `2f20139c83afb40e009c707801b99c33ca53c7d4` | [53096156286](https://github.com/JukeNews/XenoLink-Observatory/actions/runs/53096156286) | `#76630ce8` |
| Linux ARM64 | `a9b41b567204d15d90f62cd9993bde01b1e56400` | [53102571120](https://github.com/JukeNews/XenoLink-Observatory/actions/runs/53102571120) | `#a0f93d20` |
| Linux x64 | `75fa6543c9aa195e46d9354111ee4cb95fb62b65` | [53103002426](https://github.com/JukeNews/XenoLink-Observatory/actions/runs/53103002426) | `#b47e811c` |

The Linux x64 job supplies a reproducible public receipt; an earlier broad local component result is not being represented as independently retained exact evidence.

- Canonical 9,710-byte synthetic fixture SHA-256: `432b1390e7680f49f589ff9a3cf40d85e47b768f85c3c6653a5d7588c9a1a8a7`.
- **All four actual output ledgers match exactly:** `e9f574cc78d4cb3912adec9c2cc25bbb942c6a72099f37412b13527896febf29`. The ledger hashes ordered process exit codes and raw stdout/stderr. The Linux proofs explicitly checked each expected fixed diagnostic, including empty stdout, exit code 2 and no reflected synthetic private sentinel. An independent prediction using the 23 expected positive strings and all 19 fixed negative messages yields the same digest, matching the earlier native Windows and macOS ledgers.
- The native jobs ran against an empty isolated working directory; no hardware or live data entered the experiment.

## Official compiler and executable identities

All four jobs used store vintage `#0a10e4f8`. The official release archive hashes were checked before staging. The Linux x64 run's archive identity, expected banner and store census were pinned to the [upstream producer job](https://github.com/anomalyco/blood/actions/runs/53073990239/job/164348007898); two passes over that exact independently pinned archive established and verified the observed member-level profile (118 entries, 97 files, expanded size 257,343,802 bytes, profile SHA-256 `de7d43cda17292132e8af8f8caf2435a2ccd5aeb1897e2cbda3751762bba4c87`). That profile was not a separately published prior per-member manifest.

| Host | Official archive SHA-256 | Standard-store census SHA-256 |
| --- | --- | --- |
| Windows x64 | `cd2afe5aeeb4a63d72cf7800b27bb349a99b069ddbae7592852778dbf9fddbec` | `d38ca5365b9f53000c72fba54d249bae3fe527cb021a64beb2f229758f86518e` |
| macOS ARM64 | `302e8fa1c7cdf15822870f8c4577eb7fd1f4796f06beedba6f545f2ac55007ed` | `200a672d7c351b09bdfee10c856b131f05e7f9937d4a1aa6e0e0f8a2844b9024` |
| Linux ARM64 | `db755c912a1de54152ba1cb7bebcc0cf7266356416df4f29e650df3bae96a387` | `07907a13f59d6c757905e263680cfd702aa2190943c924c059077da155757414` |
| Linux x64 | `634709a5df3dcea0b6922ad6d48c426cfe92987f1457c4a13e678ab4915cf1ab` | `15566757746fd75ac8c4f19610eb5ddc523a4fc22cdfca8f5a33debdecf73364` |

| Host | Actual test executable SHA-256 |
| --- | --- |
| Windows x64 | `06a96b4576f28584f34b742639d6ec65993b903d48b57f1e5eefebcc6a8e99da` |
| macOS ARM64 | `0106dfd0ec12f6f9826963a77ff3ac540d36619a316d405d56b581aef5deb290` |
| Linux ARM64 | `8e3aedd344f49f6c2d74c44aa9d066d1e65f88a778e69afdc02029f16f9b2182` |
| Linux x64 | `31fe8df89987b8b8819d43630a89279e2beece4c6b9e28be2a558b1091741938` |

These identify tested ephemeral executables, not released packages.

## Exact source and boundaries

The core matches the existing optional Rosetta source line; these proof branches added validation only.

| File | SHA-256 |
| --- | --- |
| `blood/rosetta_core/lib.blood` | `469d109926bfcfb7344f62a8c6698d583b5febeaf95a9cc0113152d2c0f73ada` |
| `blood/rosetta_core/main.blood` | `580892fe1b14d056dd5f5b2a0d12090f25b1fed6355299cdcfb7355b33522980` |
| `blood/rosetta_core/package.blood` | `e636680d7f2fb1961945bd134226bacc26d1f7680a311e7b6d509513d6b1cdf4` |
| `tools/blood/components/windows_component_gate.py` (only the pure fixture definitions were executed by the Unix checks) | `30ac7cd875f71f25acf3abab19710df4920975d9c47a381c7bf12fc9d8dbc3d9` |

The historical 0.0.23/0.0.28 proofs and documentation remain separate. No default branch, application, tag, release, deployment or ordinary XenoLink user workflow was changed. This is only detached CLI compatibility evidence, not certification of the broader Rust application, radio stack, network, sandbox, or real observations.
