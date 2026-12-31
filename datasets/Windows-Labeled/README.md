# Windows Sysmon demo imports

Restart the application. Import one JSONL per fresh case using Import evidence. Open Evaluation → Experiments and Incident study. Viewer preview alone does not import.

[Authors' collection](https://github.com/ChristosSmiliotopoulos/Lateral-Movement-Dataset--LMD_Collections) · [Download folder](https://drive.google.com/drive/folders/1PkJiGpD0Kn1rV8GC9m2b_eWvqQTSa1eH?usp=sharing). Public academic lateral movement experiments by C. Smiliotopoulos, K. Barbatsalou and G. Kambourakis. See [2022 paper](https://doi.org/10.3390/app12157746) and [2023 paper](https://doi.org/10.1007/s10207-023-00725-8). No explicit redistribution license located. Check permissions before sharing.

| Import | Source time window | Normal | Attack | Rule findings | Links | Reconstructed groups |
|---|---|---:|---:|---:|---:|---:|
| LMD23-Dec07-with-control.jsonl | 2023-12-07 11:00–11:59 plus separate control host 2022-10-11 10:00–10:09 | 600 | 1681 | 4 | 354 | 737 |
| LMD22-Nov30.jsonl | 2021-11-30 09:00–09:59 | 346 | 271 | 1 | 50 | 535 |

Source contains original archives, checks.json and an extra Dec02 subset with no positive process pairs. Run prepare.py with Python 3.11+ and Windows tar to regenerate subsets. Archive SHA-256 values are pinned in the script. It projects Sysmon IDs 1,3,5,7,11,13, removes duplicate projections and retains source ordinals and author_class. Ground truth maps normal to 0 and both attack classes to 1. Zone-free times display as UTC.

Labels may describe attack periods. Process GUID references evaluate process relationships only. Groups are inferred, not verified compromises. Two detection rules were added after inspection. Use these samples for demonstrations only. Direct rule recall was 4/1681 and 1/271 respectively.

## Import SHA-256

    032047d4f177250043d27d6d7094e1425b3823d8197b031bae7069d4710152a1  LMD23-Dec07-with-control.jsonl
    3293257f6f03cd2f7c68ecdb13a140a0b04c9313a77ed4b83990e4de3547a44b  LMD22-Nov30.jsonl
