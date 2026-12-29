# Guardian — contributor verification checkpoint

29 December 2026 (AEDT).

**Pinned published commit:** [c7211541ce5c69a0cc30f96e6d1f460c3108c8b2](https://github.com/HenricHuntsman/DragonHub-Guardian/tree/c7211541ce5c69a0cc30f96e6d1f460c3108c8b2).

This is a documentation-only checkpoint for the exact published contributor commit. It records a repeat of the offline fixtures on 29 December in an isolated Debian 13 workspace (Python 3.12.16 and OpenSSL 3.5.10); it is neither a new source release nor a physical-device result.

The verification kit independently checked each retrieved Git blob and the published SHA-256 entries; it checked the complete pinned file inventory, including the checksum file itself, both before and after executing disposable copies. The tested WIM/VM/driver or live workstation environment was not modified. The public contributor-tree inventory and checksum files refer to the pinned 26 December source revision, not this later documentation commit.

The same test argv and working directories as the published workflow were used. The local adaptation omitted remote checkout, used a five-minute per-suite deadline (rather than CI's five-minute job deadline), and added an existing Bash version probe. No dependency installation or GPU/VM stress test was run. The reporting harness also passed 25 independent mocked/negative-case tests across both projects; these are not contributor-suite test counts.

## Results

| Exact offline step | Ran | Passed | Exit |
|---|---:|---:|---:|
| `cd crashwave && python3 -B -m unittest -v test_crashwave` | 11 | 11 | 0 |
| `cd research && python3 -B -m unittest discover -v` | 78 | 78 | 0 |
| Total | 89 | 89 | 0 |

Source integrity: 25/25 pinned files, including 24 entries in SHA256SUMS plus the checksum manifest itself. The 89 passes repeat the 26 December offline fixture counts; they are not 89 newly added tests.

## Separate evidence

- [Hosted Actions run 51893581914](https://github.com/HenricHuntsman/DragonHub-Guardian/actions/runs/51893581914): completed with failure; connector still returns null step and job-log fields. Cause unconfirmed.
- Fedora desktop native fixture execution: not verified in this repeat.
- Steam Deck native fixture execution: not verified in this repeat.
- Live service deployment, capture completeness, crash prediction, physical PCIe/GPU diagnosis and mitigation: unverified by these fixtures.

## Next gates

Run the exact offline steps as a non-root user on each intended Linux target using clean copies, record individual exit codes, skip counts, software versions and source hashes. Do not install a service or perform GPU stress testing as part of fixture reproduction. Keep anonymized synthetic evidence separate from private incident logs.

No source, license, workflow or historical release checksum has been changed in this documentation checkpoint.
