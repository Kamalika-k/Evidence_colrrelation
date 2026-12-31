# Forensic Monitor

Run **Start_Windows.bat** from this folder on Windows with 64-bit Python 3.12 or 3.13. First setup needs internet. Use one instance per project. For manual setup run these commands in PowerShell.

```powershell
py -3.12 -m venv .venv
.venv/Scripts/python.exe -m pip install -r requirements.txt
.venv/Scripts/python.exe main.py
```

## Repository contents

This repository includes the application, synthetic examples, Loghub research samples and selected benchmark outputs. Case databases, local captures, review worksheets and third-party Windows evidence stay on the investigator's machine. See the [public catalog](docs/catalog/PUBLIC_SOURCES.md) for sources and usage terms.

For tests, install pytest in the virtual environment. The local NTFS integration test requires a separate trial. To create one on Windows, run `evaluation/ntfs_trial/capture.ps1` on an NTFS volume and then `python -m evaluation.launch_validation` from the project root. The capture launches three harmless scripts and exports only their PowerShell startup events. Keep the resulting local files private.

## Review a case

1. Create a fresh case. Preview a file in Dataset Viewer, then use **Import evidence** to analyze it. Try [synthetic evidence](datasets/demo/Demo-Evidence.json) or [labeled Windows samples](datasets/Windows-Labeled/README.md).
2. Search Events with Ctrl+F. Inspect Findings, Evidence graph and Incidents. Select Entire case only for related sources. Check Integrity and Audit log before exporting.
3. Open **Evaluation → Incident study** or **Experiments** for dynamic results. Keep the app running and reopen tabs after restart. Scoring requires reference labels. [Saved experiments](evaluation/results/index.html) and the [reviewed incident](evaluation/results/investigation/index.html) are fixed research snapshots.

## Project guide

| Location | Contents |
|---|---|
| core/ and gui/ | Analysis, acquisition, storage and desktop interface |
| datasets/ | Windows logs, NIST captures, conference samples and demos |
| evaluation/ | Benchmark inputs, scripts, labels and saved results |
| data/ and forensics.db | Private case files, graphs and SQLite records |
| reports/ | Existing exports and examples |
| tests/ | Run `.venv/Scripts/python.exe -m pytest -q` with pytest installed |

Close the app before backing up the database and data directory together. Preserve case folder names. Stored acquisition paths are historical. The app resolves managed evidence relative to the active project. Keep private data and reports out of shared builds.

[Blind testing](docs/CONFERENCE.md) · [Sources and licenses](docs/catalog/PUBLIC_SOURCES.md) · [Research methods and limits](docs/RESEARCH_NOTES.md)

## Evidence handling

Keep evidence, reports and local case databases private. The conference source package excludes existing case data.

The program preserves imported bytes before parsing. JSON, JSON lines with a .json extension, CSV, dated key=value TXT/LOG, exported EVTX, Sysmon JSON and standalone visit databases are supported. Prefer ISO 8601 timestamps with offsets. Offset-free timestamps are treated as UTC. Invalid or missing dates are excluded and counted. Filesystem events capture metadata, not file contents. The live evidence hash covers the serialized event. Filesystem callbacks do not establish the user responsible for a change.

Live process and volume polling runs every two seconds and network polling every three seconds. Existing processes/connections are baselined. The app correlates live batches against up to 100 recent events with a 120-second window. Offline pair matching uses a five-minute window within each import. The graph combines case relationships. PID reuse, shared names, shared IPs and absent host information can produce false links. Scores are heuristic. The incident tree groups connected entities. Use the exported timeline for chronological order. Findings have analysis timestamps. Raw event times remain separately available.

Search and recent class counters cover up to 2,000 displayed events. The timeline shows 500 recent entries, audit shows 500, integrity initially shows 500 and verification checks all captured artifacts at query time. Large graph previews are capped at 180 nodes. Stop monitoring before verifying the complete case or exporting. Reports include all stored case events. Large dense imports may consume significant memory and CPU. An abrupt exit may leave evidence on disk without a committed index or graph link. Preserve the folder before investigating failures. The local SQLite audit uses role labels and is editable by anyone with sufficient disk access. Use independent custody controls and validated tools for formal forensic work.

## Rechecking custody

Use Chain of custody → Save database-wide custody receipt after intake. Store the JSON on independent read-only storage. Verify against that trusted receipt after transfers or restores. The check reads every case, verifies current files, and compares the historical audit prefix and acquisition metadata. A later transfer can extend the chain. A missing file, unsealed log, altered historical record or rollback before the receipt fails verification. Receipts are unsigned. Anyone controlling both copies could replace them. Stop monitoring before taking a checkpoint.

New correlation and detection logic applies on new imports. Use a fresh case to compare with historical reports. Standalone routine connection observations remain visible in the graph and Events. The [validation notes](docs/RESEARCH_NOTES.md#held-out-windows-review) describe the limitations.
