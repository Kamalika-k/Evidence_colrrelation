# Investigation study and limits

## Open the demonstration

Open [the self-contained investigation](../evaluation/results/investigation/index.html) in a browser. Click a graph node or timeline entry to inspect matching evidence and the reason for each link. The desktop Evaluation page opens a separate live analysis of your selected data. The demonstration is a replay of measured results. It does not read your current case.

## Evidence and verification

[Open Threat Research Forge, Remote Scheduled Task Creation, SDWIN-201219070027](https://securitydatasets.com/notebooks/atomic/windows/lateral_movement/SDWIN-201219070027.html) documents a successful remote task creation exercise and its target. Credit the Security Datasets project by Roberto Rodriguez and Jose Luis Rodriguez. The published success message, rather than a score or filename, anchors this check. The [host acquisition](https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/lateral_movement/host/schtask_create.zip) contains a single JSON stream. Its SHA-256 after extraction is b206c5200ccbe96eecf99d6f96c2362fa45035df2d3a6417f3ae11a1779473d8. The archive SHA-256 is 74394c64b660d5b229936d00ea8b3ceb900126cd9e261f58fa2be766579ec5de.

The study splits the 1,041 original records by their three channels inside a temporary directory. It retains a one-based nonempty object ordinal for evaluation only. The desktop pipeline analyzes these channel files in one explicitly isolated SQLite database. No evidence is imported into the current case. The run produced 12 groups. The graph focuses on eight reviewed records from one 46-record group.

| Collector time on 2020-12-19 UTC | Source records | Observation |
|---|---|---|
| 07:00:22.176–.177 | 60 and 466 | Security and Sysmon recorded the launcher on WORKSTATION5 |
| 07:00:22.190–.191 | 66 and 480 | The client process requested the published task on WORKSTATION6 |
| 07:00:22.228–.233 | 73 and 75 | Security 5156 recorded network authorizations for that client to ports 135 and 49671 |
| 07:00:22.263–.264 | 603 and 578 | Task Scheduler 106 and Security 4698 recorded the same task on WORKSTATION6 |

This corroborates registration through two providers and the external exercise record. It does not establish successful network delivery from a firewall authorization alone, subsequent execution, malicious intent or independent human adjudication. Collector timestamps are used across channels because the Sysmon payload clock differs. Millisecond order is observational.

## Two different evaluation questions

**1. Which reviewed events did the suspicious activity detector cite?** The [reference file](../evaluation/task_reference.json) records project annotations based on the published scenario, the task name, destination, actor process and two Windows providers. Of 39 candidate process starts, network authorizations and registration records, the two ambiguous server RPC events were excluded. The 29 controls are other actions outside the target behavior. Their status as generally benign is unknown. These annotations were made during development, are not publisher-issued binary labels, and must not be presented as independent blind validation. Unreviewed events are unscored.

| Outcome | TP | FP | TN | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Direct detector citations | 1 | 0 | 29 | 7 | 1.000 | 0.125 | 0.22222 |
| Coverage after following the incident | 8 | 0 | 29 | 0 | 1.000 | 1.000 | 1.000 |

The latter row measures investigative reach only. One direct positive makes the precision estimate particularly fragile. The [separate Loghub study](../evaluation/results/index.html) uses publisher-supplied operational alert labels, which do not provide Windows attack ground truth.

**2. Which process starts and subsequent observations belong to the same process instance?** Each matcher receives the same Cartesian product of 10 starts and 405 activity records. The reference uses equal nonzero Sysmon process GUIDs. Prediction receives no GUID, original message, template, label or record ordinal as a feature. Two zero-GUID connections are excluded. The remaining activities comprise 391 module loads, ten file creations and four connections. Of the 391 true links, 390 are module loads and one is a file creation. There are no verified positive network links in this subset. The GUID reference tests process identity only. It cannot validate all graph edges, task semantics, or NTFS history.

| Matcher | Correct links | False links | Correct rejections | Missed links | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Forward time window | 391 | 1,840 | 1,819 | 0 | 0.17526 | 1 | 0.29825 |
| Host and PID | 391 | 0 | 3,659 | 0 | 1 | 1 | 1 |
| Host, PID and forward time | 391 | 0 | 3,659 | 0 | 1 | 1 | 1 |
| Framework process matcher with GUID withheld | 391 | 0 | 3,659 | 0 | 1 | 1 | 1 |

The time window is zero through 300 seconds. The framework additionally requires a compatible executable basename when GUIDs are withheld. Simple host and PID matching tied it and was faster on this short recording. No superiority or generalization claim follows. Production joins also apply stop barriers, source scoping and GUID checks where available. Those additional stages are not timed by this matcher comparison.

[Performance results](../evaluation/results/investigation/relationships.csv) give mean wall time, CPU time and CPU percentage over repeated prediction passes in a fresh process per method. CPU percentage equals process CPU time divided by elapsed time times 100. Memory columns show working set before and after prediction and process peak on Windows, including application startup. Input preparation, label generation, import, scoring and visualization are outside the timed loop. Each condition runs for at least 1.2 seconds. This is one machine and one session. The saved [run data](../evaluation/results/investigation/study.json) contains both confusion matrices and the environment. Matrix rows are actual negative and positive, columns predicted negative and positive. Undefined ratios remain null.

## Why some files produce no links

- Security 4688 reports the creator PID and the newly created PID separately. The importer now selects the new PID, including hexadecimal values. Windows Filtering Platform 5156 provides application and destination fields. Flat Sysmon exports are normalized by channel.
- A second time-ordered, case-scoped pass joins across imported sources. It uses the same host and PID plus GUID or matching image within five minutes. It checks full Windows paths for NTFS creation, object access and execution. A creation time and path alone cannot establish that the same bytes executed. A request can span hosts only when the destination and task path match a registration within a minute. Scheduler and Security corroboration requires the same host and task within five seconds.
- Exported MFT rows need a host identifier, absolute path or ParentPath and FileName, and a timestamp such as Created0x10. Raw disk images and raw MFT binaries require prior extraction. No authenticated, same-case NTFS export was available. Four-source integration is tested with synthetic fixtures only.
- Select **Entire case** to see relationships spanning files. Single-file views intentionally exclude support from other sources. Import into a new case to apply new mappings to old data. Case evidence is never automatically rewritten. No host, missing paths, conflicting identifiers, time skew, event limits and standalone alerts can legitimately yield no incident. Monitoring data is excluded from the offline case join. Do not combine different investigations.

## Historical 92 findings

The three original CSV exports, stable event-level list for the 92 reported findings and corresponding independent annotations could not be located. The [Mendeley collection](https://data.mendeley.com/datasets/8dfh724hvc/1) documents a related Windows corpus, but the root file listing returned no files. The historical result remains unverified. None of the figures above estimate it. Validation would require the original exports, matching detector version, event identities and independently reviewed labels including negatives and missed positives.

## Reproduce

On Windows, extract the project, run Start_Windows.bat once to set up dependencies and close the app. Use PowerShell from the extracted root. The OTRF repository has conflicting license notices, so its raw file is acquired from the publisher on request. Review the [source notes](catalog/PUBLIC_SOURCES.md) before use. The local demonstration works offline.

~~~powershell
.\.venv\Scripts\python.exe -m evaluation.restore_study
.\.venv\Scripts\python.exe -m evaluation.investigation_study
.\.venv\Scripts\python.exe -m pip install pytest
.\.venv\Scripts\python.exe -m pytest -q
~~~

The download helper verifies both hashes and refuses to overwrite a differing file. The study replaces its generated result files on rerun. Archive prior timings first. To inspect the original stream manually, import datasets/Conference-Datasets/schtask_create.jsonl into a fresh case. The saved study splits the same stream by channel to test cross-source joins. Record identifiers and group numbers can change across imports.

To score a separate investigation use **Score independent labels**. Event CSV headers are event_id,label. Relationship CSV headers are source_event_id,target_event_id,relationship_type,label. Provide one ordered pair per independently adjudicated candidate, including rejected links and missed links. Use the two event IDs in support order and uppercase relationship type. Repeated observations are scored once per ordered pair and type. Blank labels are ignored. A value of 1 means present and 0 means absent. Avoid building the candidate universe from predicted links alone. Single-record and multi-record supports other than pairs are excluded. Previously stored scores are snapshots and must be recomputed when evidence changes.


## Live dashboard scope

Open Incident study and Experiments from Evaluation. Each browser tab polls the local application for selection changes. Only imported case evidence is included. Previewing a file in the dataset viewer does not import it. Click Entire case to include cross-file evidence. After closing the desktop app, reopen dashboards from Evaluation on the next launch. Treat local dashboard URLs and exports as private.

The pages use the selected graph, normalized event timeline and recorded import measurements. Each timeline page covers 40 events, with an 18-entity and 100-line graph preview. If there are no supported links on that page, the recorded activity view shows fields from individual events. These are never counted as correlations. Interactive process comparisons use at most 200,000 candidate pairs and require usable process GUIDs. Timing covers one prediction pass and memory is current application RSS.

Event matrices use recognized binary fields such as ground_truth, is_malicious, is_anomaly or label. Check their provenance before making accuracy claims. Structured Loghub records use the published dash/category convention. Independent labels can also be supplied through Score independent labels. Missing labels leave metrics unscored. Direct findings and incident coverage are separate. The matrix for reviewed relationships uses the supplied pair labels, while the process comparison uses withheld identifiers. Archived HTML files remain fixed research records.

## Held-out Windows review

The [LMD sources](../datasets/Windows-Labeled/README.md) retain their original archives. The preparation script with --holdout excludes the four demo dates, selects supported Sysmon types and keeps the first 1,500 unique projections per binary author class in each archive. The samples are balanced, order-dependent and come from the same collections used in development. They cannot establish independent external generalization. Author labels can reflect activity during an attack period. Quotas do not reproduce normal prevalence.

Run python -m evaluation.heldout from the root. The scorer removes class, binary label and source ordinal before normalization. It scores directly cited records only. Both [baseline](../evaluation/results/heldout-before.json) and [updated results](../evaluation/results/heldout-after.json) show TP 0, FP 0, TN 1500, FN 1500 per sample. Precision is undefined. Recall and F1 are zero. No tuning used these test records. Reusing them for tuning would require a new test split.

In isolated full imports, the November 30 and December 7 development files produced 3 and 26 reconstructed groups respectively. The 2022 and 2023 held-out files produced 45 and 74. Group counts do not measure incident accuracy. Original study outputs remain historical snapshots. Direct rule citations rose from 1 to 2 and 4 to 8 on the development files. Do not present this as a blind accuracy improvement.

A single synthetic 20,000-row JSONL process ingestion trial in separate Windows Python processes measured 3.20 s and 91.46 MiB peak working set before bulk storage versus 2.48 s and 90.03 MiB after. This measures parsing, normalization and storage through commit only. Repeat on target hardware before drawing performance conclusions.
