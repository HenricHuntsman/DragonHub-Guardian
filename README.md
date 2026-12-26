# DragonHub Guardian

Experimental Linux crash-evidence tooling. The source is published for review and offline fixture testing, not as a production service installer or a guarantee of detecting or preventing crashes.

## Components
- `crashwave/`: offline forensic timeline and analyzer. Distinguishes GPU/PCIe reports, clocksource timing observations, actual lockups and missing samples. No GPU probe or corrective action.
- `research/`: Alpha004-Fix01 observation-only primary/companion source, service definitions for review, and synthetic fixtures. The machine-specific privileged installer and disable script are intentionally absent.

## Run the offline tests (Linux, Python 3.10+, no sudo)

```sh
(cd crashwave && python3 -B -m unittest -v test_crashwave)
(cd research && python3 -B -m unittest discover -v)
```

No package install or live service start is part of these tests. To inspect the CrashWave options use `python3 crashwave/crashwave.py --help`. Only use your own reviewed copies of evidence. Journal access is optional; captured evidence may contain hardware and personal identifiers. Do not post raw reports.

## Validation boundary
The original private Alpha004-Fix01 and CrashWave packages passed their isolated regression suites. The contributor export is separately tested. The public fixture for installer isolation now checks that privileged installers are excluded, not a claim of deployment validation. Live service startup, sandbox enforcement, capture completeness, prediction, root-cause determination and real AMD/NVIDIA hardware behavior remain open. A complete freeze or power failure can prevent logging.

## Help wanted
Anonymized synthetic journal samples, safe telemetry parsing, independent time/counter handling, CPU-only portability (including Steam Deck), and review of AMD/NVIDIA evidence interpretation are especially welcome. See CONTRIBUTING.md and SECURITY.md. No affiliation with upstream hardware vendors or other projects is claimed.
