# Blind test guide

## Before the session

1. Use a clean writable study copy. Exclude private cases, reports and unlicensed samples from distribution.
2. Use the Python launcher with 64-bit Python 3.13 (tested) or 3.12. Double-click Start_Windows.bat while online to install dependencies. Confirm it opens before going offline. Use one app instance per folder.
3. Practice with datasets/demo/Demo-Evidence.json only. It is synthetic. Keep development examples separate from the held-out test set. Record the package digest, installed package versions, machine specifications and dataset source. Freeze the rules before receiving labels.

## During the blind test

1. Create a new case from the sidebar. Leave monitoring off. Use a separate case for each independent scenario. Import one file or select multiple related files together using Ctrl or Shift. Avoid duplicate uploads. The program preserves each acquisition separately.
2. Check rejected rows, unknown actions, timing and coverage under Evaluation. Inspect representative timestamps, hosts, actions and process IDs against the source before interpreting results. A parsed event can still be semantically wrong.
3. Choose one file in Review and export for isolated results. Choose Entire case to see combined results. A batch can contain both successful and failed imports. Review its summary and save any errors. The evaluation table only covers successful measured imports.
4. Open Integrity and verify hashes. Record exceptions before analysis. The artifact hash refers to the supplied export, not the disk it came from.
5. Select Findings to inspect supporting events. Review the graph and incident links. Each score is heuristic. ATT&CK references indicate candidate behaviors. A connection, shared entity, task registration or packet is not proof of an attack.
6. Export JSON before scoring to preserve all event-level predictions. PDF and TXT show up to 500 timeline entries, with full IDs for other references. Use JSON for dense datasets. Report generation rechecks integrity and records the report digest in Audit log.
7. Under Evaluation save the CSV template. Have an independent evaluator map ground truth to event_id using the artifact hash, time and original records. Use 1 for suspicious, 0 for benign, and blank for unknown. Preserve event IDs. IDs change on reimport. Do not use predicted findings or filename labels as truth.
8. Score independent labels against the same selection. Any event cited by a finding counts as predicted positive. Precision is TP/(TP+FP), recall is TP/(TP+FN), and F1 is 2TP/(2TP+FP+FN). Undefined denominators remain undefined. Report labeled counts and class distribution. Re-score after changes. Event metrics do not establish incident reconstruction accuracy. Compare incident links separately against known relationships. With no independent labels, report descriptive measurements only.

## Input limits

- CSV, TSV, pipe and semicolon tables need headers. JSON accepts objects, lists and events, records or data arrays. JSONL and NDJSON accept one object per line. Mapping uses common aliases and flattened keys. Unrecognized schemas require documented conversion. Preserve the original and conversion notes. Prefer ISO 8601 UTC. Numeric timestamps support common Unix seconds, milliseconds, microseconds and nanoseconds. Relative clocks require explicit conversion.
- EVTX, selected Sysmon records, structured dated logs and standalone supported browser snapshots are supported. Disk images, RAM dumps, encrypted archives and arbitrary SQLite schemas require preprocessing.
- PCAP and PCAPNG import IP packet headers from Ethernet, raw IP and Linux cooked v1 links. Use single-interface captures. Unsupported frames may be rejected. No payload analysis, decryption, session reconstruction or automatic endpoint attribution.
- Cross-file process-to-network matching requires matching host, image, PID and process GUID within five minutes, with up to 5,000 recent process starts. Other case-wide graph grouping can join shared entities without demonstrating causal links. Separate unrelated scenarios.
- PCAP, JSONL and large CSV, JSON and EVTX inputs use 500-record chunks. Pair matching in chunked mode uses 128 prior events, and behavioral context across boundaries is limited. Under load, relevant events can be missed. There are per-import caps of 5,000 within-file matches, 5,000 cross-file matches and 5,000 chunked record findings. A limited run needs follow-up. Split large inputs at documented boundaries and report limitations.
- TXT and browser reads, graph storage, labels, report rendering and the combined case remain memory dependent. The UI shows up to 2,000 recent events and previews 180 graph nodes. End-of-import RSS is a process snapshot. Import timing excludes later UI display and report generation.
- Never tune rules on held-out data and then present that same data as independent validation. Document missed cases, false alarms and unsupported inputs.

## Dataset viewer

Select Dataset viewer and choose a library row or Open file. The viewer lists case copies, bundled practice data and files in Conference-Datasets and EVTX-Conference-Samples beside main.py. External datasets are separate from the source archive.

Use Ctrl+F for full-record search, filter by activity, switch to newest first, or browse 100 records at a time. Select a record for Fields and Source. Source shows decoded EVTX XML, structured JSON or CSV values, log lines, browser visits or packet headers. It is not a byte-level viewer. File info shows SHA-256, time range and activity frequencies. Wait for indexing to finish before quoting totals. Some unsupported records cannot be decoded.

Close file releases the temporary SQLite index. Preview does not add case evidence or run detection. To analyze findings, return to Overview and use Import evidence.

See the [dataset catalog](catalog/PUBLIC_SOURCES.md) for attribution and permissions.
