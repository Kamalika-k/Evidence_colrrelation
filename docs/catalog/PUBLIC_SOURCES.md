# Dataset sources and verification

Inventory date **27 December 2026**. Each file inherits its collection’s authorship, usage terms, ground-truth status, purpose and citation. Public access and permission to redistribute are separate questions. The file-level SHA-256 values identify the exact bytes examined.

Current inputs are under `datasets/`, with practice files in `datasets/demo/` and Loghub in `evaluation/inputs/`. Historical manifests retain their original paths.

## Verification scope

The original catalog covers **21 distinct test inputs**. Twelve are from the original four public collections, three are traces from one NIST CFReDS scenario, two are Loghub research samples and four are local fixtures. The [download checks](DATASET_URL_CHECKS.csv) record 20 successful HTTPS downloads, including five upstream mirror comparisons. Each download matched the expected SHA-256. Archives and their extracted members count only once. See [validation results](DATASET_VALIDATION.csv) for file paths, counts and hashes.

| Review goal | Inputs | Interpretation |
|---|---|---|
| Routine Windows activity | [Benign workstation](../../datasets/Conference-Datasets/benign-workstation.csv) | Synthetic negative control |
| Suspicious Windows activity | [Attack samples](../../datasets/EVTX-Conference-Samples/), DeepBlueCLI and OTRF | Scenario context only. Individual events may be benign. |
| Independently labeled alerts | [Loghub samples](../../evaluation/inputs/) | BGL includes alerts and non-alerts. Thunderbird contains only non-alerts in this sample. |
| Network investigation | [Rhino Hunt](../../datasets/NIST-CFReDS/) and Nitroba | Inspect packet flows. Neither supplies binary labels per packet. |

**Validation.** The readers examined 128,484 records and normalized 124,453. The 4,031 excluded Nitroba frames comprise 4,026 ARP and five LLC frames. The packet reader accepts IP traffic. Both ZIP archives passed CRC checks and all four extracted streams matched their members byte for byte. Run `python -m evaluation.validate_inputs` to recount the test files. Private case inventory verification covers SHA-256 and acquisition metadata separately.

Counts use EVTX record enumeration, nonblank JSONL objects, array entries, CSV rows excluding headers, or packet frames including non-IP traffic. These counts precede normalization. The OTRF archive and extracted member are one dataset. Copies with equal hashes count once. No label was inferred from filenames, activity scores or scenario titles.

The original experimental CSVs were unavailable. Section 6 distinguishes the publication from the historical exports. The local-only appendix lists private and uncertain artifacts without exposing raw event contents. The source distribution excludes private case files and third-party datasets.

## 1. Digital Corpora

**Public, staged academic scenario.** Digital Corpora is the publishing organization. The [publisher’s usage statement](https://digitalcorpora.org/) permits use of its public packet captures for forensic education and research. No separate per-file redistribution license was verified. Link to the publisher for distribution.

**Purpose and labels.** Test network decoding, timestamps, IP relationships and indexing volume. The scenario includes investigation questions and [restricted solutions](https://digitalcorpora.org/corpora/scenarios/obtaining-solutions/). No packet-by-packet attack labels are supplied. Packet headers alone cannot establish authorship of a message.

**C1.** Digital Corpora, [2008 Nitroba University Harassment Scenario](https://digitalcorpora.org/corpora/scenarios/nitroba-university-harassment-scenario/), file nitroba.pcap. Also cite S. Garfinkel, P. Farrell, V. Roussev and G. Dinolt, “Bringing science to digital forensics with standardized forensic corpora,” *Digital Investigation*, 6, S2–S11, 2009. [Publisher-requested paper](https://doi.org/10.1016/j.diin.2009.06.016).

Directory `Conference-Datasets/`.

#### nitroba.pcap

Dormitory network traffic in a fictional university investigation. The digest matches the SHA-256 published on the scenario page.

- Ethernet PCAP · **94,410 frames** · Citation C1
- [Original download](https://downloads.digitalcorpora.org/corpora/scenarios/2008-nitroba/nitroba.pcap)
- SHA-256 `2b77a9eaefc1d6af163d1ba793c96dbccacb04e6befdf1a0b01f8c67553ec2fb`

## 2. Open Threat Research Forge (OTRF)

**Public, simulated Windows activity.** The [Security Datasets repository](https://github.com/OTRF/Security-Datasets) credits Roberto Rodriguez and Jose Luis Rodriguez as project authors. Individual file authorship is not separately established.

**Usage.** The [LICENSE file](https://github.com/OTRF/Security-Datasets/blob/master/LICENSE) says MIT, while the project README names GPL-3.0. The applicable dataset-specific grant is **unverified**. Cite the source, retain notices and obtain clarification before redistribution.

**Purpose and labels.** Inspect Windows host telemetry from remote task creation, test schema mapping and compare events in time. The scenario identifies an activity. No independently reviewed event-level binary labels were found. Import the JSONL file once.

**C2.** Open Threat Research Forge, [Remote Scheduled Task Creation](https://securitydatasets.com/notebooks/atomic/windows/lateral_movement/SDWIN-201219070027.html), *Security Datasets*, SDWIN-201219070027, schtask_create.zip. Directory `Conference-Datasets/`.

#### schtask_create.zip

Original archive containing one Windows event stream.

- ZIP / newline-delimited JSON · **1,041 events** · Citation C2
- [Original download](https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/lateral_movement/host/schtask_create.zip)
- SHA-256 `74394c64b660d5b229936d00ea8b3ceb900126cd9e261f58fa2be766579ec5de`

#### schtask_create.jsonl

Unchanged member `schtask_create_2020-12-1907003032.json`, saved with a .jsonl extension. ZIP CRC and byte equality verified.

- JSONL · **1,041 events** · Citation C2
- [Original download](https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/lateral_movement/host/schtask_create.zip)
- SHA-256 `b206c5200ccbe96eecf99d6f96c2362fa45035df2d3a6417f3ae11a1779473d8`

## 3. DeepBlueCLI event logs

**Public Windows examples.** Eric Conrad, Backshore Communications, LLC, is credited by [DeepBlueCLI](https://github.com/sans-blue-team/DeepBlueCLI). The [Yamato Security collection](https://github.com/Yamato-Security/hayabusa-sample-evtx) is the acquisition mirror. Its files match the upstream EVTX files byte for byte. The provenance of individual hosts and whether all activities were staged are unverified.

**Usage.** DeepBlueCLI lists GPL-3.0 at repository level. No distinct EVTX license was verified. Retain attribution and consult the upstream terms before sharing.

**Purpose and labels.** Exercise native event decoding and compare different Windows channels. Scenario names identify examples. No per-record truth labels were supplied. The larger logs are mixed test inputs with unknown class balance.

**C3.** E. Conrad, [DeepBlueCLI](https://github.com/sans-blue-team/DeepBlueCLI), Windows event logs, GitHub, relevant filename below. Acquired through Yamato Security, *hayabusa-sample-evtx*, revision `0845333ecb4afcf64c55c6e10946383f168f308c`. Directory `Conference-Datasets/`.

#### many-events-security.evtx

Security channel sample for bulk ingestion and search.

- EVTX · **13,223 records** · Citation C3
- [Original download](https://raw.githubusercontent.com/sans-blue-team/DeepBlueCLI/master/evtx/many-events-security.evtx) · [Acquired mirror](https://raw.githubusercontent.com/Yamato-Security/hayabusa-sample-evtx/0845333ecb4afcf64c55c6e10946383f168f308c/DeepBlueCLI/many-events-security.evtx)
- SHA-256 `e1bb83d4583aaee2144f37afd8ce9b647ae7f34a636b85ce4a75683fba93f30e`

#### many-events-system.evtx

System channel sample for volume and timestamp testing.

- EVTX · **8,414 records** · Citation C3
- [Original download](https://raw.githubusercontent.com/sans-blue-team/DeepBlueCLI/master/evtx/many-events-system.evtx) · [Acquired mirror](https://raw.githubusercontent.com/Yamato-Security/hayabusa-sample-evtx/0845333ecb4afcf64c55c6e10946383f168f308c/DeepBlueCLI/many-events-system.evtx)
- SHA-256 `cac38c40a0420f2d1c71f6dd13143edab1ead77b9bb4cf6e9cea34c9f3bcf3da`

#### metasploit-psexec-native-target-security.evtx

Native-target PsExec scenario, Security channel. Compare authentication and process records.

- EVTX · **4 records** · Citation C3
- [Original download](https://raw.githubusercontent.com/sans-blue-team/DeepBlueCLI/master/evtx/metasploit-psexec-native-target-security.evtx) · [Acquired mirror](https://raw.githubusercontent.com/Yamato-Security/hayabusa-sample-evtx/0845333ecb4afcf64c55c6e10946383f168f308c/DeepBlueCLI/metasploit-psexec-native-target-security.evtx)
- SHA-256 `0c3547836951912d0645b7496f79424d383c2f8287a7159950931acc93e6376d`

#### metasploit-psexec-native-target-system.evtx

Native-target PsExec scenario, System channel. Inspect service-related evidence.

- EVTX · **7 records** · Citation C3
- [Original download](https://raw.githubusercontent.com/sans-blue-team/DeepBlueCLI/master/evtx/metasploit-psexec-native-target-system.evtx) · [Acquired mirror](https://raw.githubusercontent.com/Yamato-Security/hayabusa-sample-evtx/0845333ecb4afcf64c55c6e10946383f168f308c/DeepBlueCLI/metasploit-psexec-native-target-system.evtx)
- SHA-256 `a6f285b356850395b8171cb526d10d86adeeb2e74a3bfa3d8a2eae40d310b040`

#### new-user-security.evtx

Account creation example for account-management event review.

- EVTX · **4 records** · Citation C3
- [Original download](https://raw.githubusercontent.com/sans-blue-team/DeepBlueCLI/master/evtx/new-user-security.evtx) · [Acquired mirror](https://raw.githubusercontent.com/Yamato-Security/hayabusa-sample-evtx/0845333ecb4afcf64c55c6e10946383f168f308c/DeepBlueCLI/new-user-security.evtx)
- SHA-256 `6f9fe51d0a5dec63dc68f819e23bc14da5db0b75db4a68dfdf6b39f02868a379`

## 4. Windows Events Attack Samples

**Public technique examples.** The original repository account is **sbousseaden**. No inference is made about a natural person or real-world victim. The [repository and license](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) identify GPL-3.0. No distinct file-level grant was verified.

**Purpose and labels.** Detection development and regression testing. The repository maps techniques and provides scenario context. It does not establish a binary label for each record. These five files informed rule development and are ineligible as independent holdouts for this version.

**C4.** sbousseaden, [Windows Events Attack Samples](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES), GitHub, revision `4ceed2f4706daf601c212a8f91c113dd85349a2c`, relevant filename below. Directory `EVTX-Conference-Samples/`.

#### CA_4624_4625_LogonType2_LogonProc_chrome.evtx

Chrome-associated logon sample for failed and successful authentication handling.

- EVTX · **4 records** · Citation C4
- [Original download](https://raw.githubusercontent.com/sbousseaden/EVTX-ATTACK-SAMPLES/4ceed2f4706daf601c212a8f91c113dd85349a2c/Credential%20Access/CA_4624_4625_LogonType2_LogonProc_chrome.evtx)
- SHA-256 `75f199b68d473172705bf874720b01820317fdd7aa4843545c98720dd6de197f`

#### DE_1102_security_log_cleared.evtx

Security-log clearing example for checking audit alerts.

- EVTX · **112 records** · Citation C4
- [Original download](https://raw.githubusercontent.com/sbousseaden/EVTX-ATTACK-SAMPLES/4ceed2f4706daf601c212a8f91c113dd85349a2c/Defense%20Evasion/DE_1102_security_log_cleared.evtx)
- SHA-256 `a0615707b547a2ac254688fd725c3c590f62440fc9b7947c2843dd40498a39e8`

#### LM_Remote_Service02_7045.evtx

Service-installation records for reviewing Windows service rules.

- EVTX · **3 records** · Citation C4
- [Original download](https://raw.githubusercontent.com/sbousseaden/EVTX-ATTACK-SAMPLES/4ceed2f4706daf601c212a8f91c113dd85349a2c/Lateral%20Movement/LM_Remote_Service02_7045.evtx)
- SHA-256 `af758eb492b6d5ab6665f7e4c44b31490f57be78c37dc0a8b1da714bb0d3d458`

#### LM_sysmon_psexec_smb_meterpreter.evtx

Sysmon process, registry and network activity for comparing process ancestry and connections.

- EVTX · **10 records** · Citation C4
- [Original download](https://raw.githubusercontent.com/sbousseaden/EVTX-ATTACK-SAMPLES/4ceed2f4706daf601c212a8f91c113dd85349a2c/Lateral%20Movement/LM_sysmon_psexec_smb_meterpreter.evtx)
- SHA-256 `18ffdda9c24e593d6b1414b6e05c7f7a5dbffb8588a387c165431b61ab52d76f`

#### LM_sysmon_remote_task_src_powershell.evtx

Sysmon task-related activity for testing whether module and network evidence align.

- EVTX · **3 records** · Citation C4
- [Original download](https://raw.githubusercontent.com/sbousseaden/EVTX-ATTACK-SAMPLES/4ceed2f4706daf601c212a8f91c113dd85349a2c/Lateral%20Movement/LM_sysmon_remote_task_src_powershell.evtx)
- SHA-256 `3b047a264a341faa16e33af4cbf4097f6db3aec75e5c87082f7b9551a3cc0e5b`

## 5. Project demonstrations

**Local fixtures.** No original public download is known. The project generated the two demo files during development. The bundled Sysmon fixture predates this work. No independent per-event ground truth or separate data license was identified. Use these fixtures for demonstrations and regression tests only. The project code carries an MIT notice, which alone does not establish ownership of outside data.

**C5.** *Digital Forensics Evidence Integrity Graph*, local test fixture, cite the exact filename and SHA-256 below. Attribute the two demos to the project and indicate unknown original authorship for test_sysmon.json.

#### benign-workstation.csv

Project-created synthetic Windows baseline with **5 CSV records**. One user signs in, opens and closes a text editor, and signs out. All five activities are benign by construction. Use for local false-positive checks. No independent labels, public download or separate license. Cite C5.

- SHA-256 `4f99ca5ac85e631b3dc004975bb68627fb91cadf8335ad2bc86c29fb11f93b9b`

#### test_sysmon.json

Bundled Sysmon-style process, file and connection records. Original creator and synthetic versus collected status **unverified**.

- JSON · **6 events** · Citation C5
- Local project root. External source unverified.
- SHA-256 `f59f12e3ead5c8fb9942eb47c06a9cace28b24a4d5803a356a74d56b57729951`

#### demo_windows.csv

Project-generated synthetic logons, service installation and audit clearing.

- CSV · **5 rows** · Citation C5
- Generated locally. No URL.
- SHA-256 `67889fbdad7cc805506498179d1804c66a9fc99516e0e7e214ea5ea55bbc3b9c`

#### Demo-Evidence.json

Project-assembled demonstration combining test_sysmon.json and demo_windows.csv. It overlaps both inputs.

- JSON · **11 events** · Citation C5
- Generated locally. No URL.
- SHA-256 `249f836e52212f27ec68d336d77b4690534670e19d831cd0f4f986f2fb92360f`

The script `evaluation/run_evaluation.py` generates two ephemeral synthetic sequences (5 and 4 events). It specifies expected relationship counts of 4 and 3, respectively. These are assertions for software testing. No fixed record-file checksum exists because timestamps vary. Cite C5 with generator SHA-256 `4c5066562f4d3e4e0e6ea00023f1a2b6a79b8d782a1984f6ba16a770fa2f97bc`. Other temporary unit-test data have no archived dataset file.

## 6. Research paper datasets

**C6.** E. Marková, P. Sokol, S. P. Krišáková and K. Kováčová, [Dataset of Windows operating system forensics artefacts](https://data.mendeley.com/datasets/8dfh724hvc/1), Mendeley Data, v1, 2024, DOI 10.17632/8dfh724hvc.1. The publisher lists CC BY 4.0 for the collection. The authors describe 13 NTFS and event-log CSVs derived from Windows images. The publication is verified. The root file listing returned no files during this check.

The following are historical inputs named in the manuscript. Reported counts come from the manuscript and were not recounted. For **each** row, the exact CSV creator, original download URL, public or synthetic status, usage permission, SHA-256 and ground-truth availability are **unverified**. No matching CSV was available in the project. Cite C6 for collection context only. Obtain the original export and its acquisition notes before claiming replication.

| Manuscript dataset | Format | Reported records | Purpose and source context |
|---|---|---:|---|
| Magnet CTF 2022 Windows Laptop | CSV | 251,666 | Windows timeline normalization and alert review. [Magnet event context](https://www.magnetforensics.com/blog/update-on-magnet-summit-2022-capture-the-flag-contests/) |
| Magnet CTF 2019 Windows Desktop | CSV | 111,102 | Windows timeline normalization and alert review. Exact upstream challenge unverified. |
| NIST Data Leakage Case | CSV | 1,907,945 | File-system timeline normalization. [NIST CFReDS scenario](https://cfreds-archive.nist.gov/data_leakage_case/data-leakage-case.html) describes forensic images. Image hashes cannot authenticate the derived CSV. |

## 7. Private acquisitions

Local custody records, device details and inventories are excluded from this repository.

## 8. Independent system alert benchmarks

Loghub publishes these 2,000-row public research samples. BGL was collected at Lawrence Livermore National Laboratory and Thunderbird at Sandia National Laboratories. Each publisher-supplied Label field uses a dash for a non-alert and a category for an alert. These operational labels are independent of the evaluation code. They do not identify malicious activity. The samples are for local research. The [Loghub license](https://github.com/logpai/loghub/blob/master/LICENSE) permits academic and research use with repository attribution and citation. Keep the [license notice](../../evaluation/inputs/LICENSE) with every copy.

| Collection | Download | Alerts | Non-alerts | SHA-256 |
|---|---|---:|---:|---|
| [BGL](https://github.com/logpai/loghub/tree/master/BGL) | [Structured CSV](https://raw.githubusercontent.com/logpai/loghub/master/BGL/BGL_2k.log_structured.csv) | 143 | 1857 | 3fe74103c0b02a28514534e2a47257a3f770135ca61afd425bbd3b9d6a31fe26 |
| [Thunderbird](https://github.com/logpai/loghub/tree/master/Thunderbird) | [Structured CSV](https://raw.githubusercontent.com/logpai/loghub/master/Thunderbird/Thunderbird_2k.log_structured.csv) | 0 | 2000 | c62196d8a3449de765501bbf58c2093452e9d1add439053301d29fdad8a06809 |

Cite A. J. Oliner and J. Stearley, *What Supercomputers Say: A Study of Five System Logs*, DSN 2007, and J. Zhu et al., [Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics](https://arxiv.org/abs/2008.06448), ISSRE 2023. See the [experimental results](../../evaluation/results/index.html) for the comparison protocol.

## 9. NIST CFReDS Rhino Hunt

**Public challenge scenario.** The [NIST archive](https://cfreds-archive.nist.gov/dfrws/Rhino_Hunt.html) credits Golden G. Richard III as the image contributor. Individual capture authorship is unverified. NIST hosts the [original ZIP](https://cfreds-archive.nist.gov/dfrws/DFRWS2005-RODEO.zip) for forensic testing. No separate redistribution license was verified. Use the official link when sharing. The challenge has [scenario answers](https://cfreds-archive.nist.gov/dfrws/DFRWS2005-answers.pdf) without independent per-packet labels.

**C9.** NIST Computer Forensic Reference Data Sets, [Rhino Hunt](https://cfreds.nist.gov/all/NIST/RhinoHunt), DFRWS 2005 Rodeo Challenge. Cite the trace filename and digest below. The PCAP files preserve the original bytes with a new extension. The archive also contains a USB image outside the application’s supported formats.

| Original member | Local file | Frames or bytes | SHA-256 |
|---|---|---:|---|
| RHINOUSB.dd | Archive only | 259,506,176 bytes | ce550424200a997c61b413941c8ef4df9619a2f96579674952294a176a32be65 |
| rhino.log | rhino.pcap | 6,557 frames | 64e6d55b76660eb3aaa41572c1d04e4452510a343bbf42e844424827dedfddb2 |
| rhino2.log | rhino2.pcap | 370 frames | 41939d5de0556b70279056572dee44b6fd84cd05b0788cfd0b6f52f37b161dde |
| rhino3.log | rhino3.pcap | 295 frames | 7b0304f5e88a30c305a99b5a1e2977bced5b9c94da6f458f887bb39966bbfc46 |

Archive SHA-256 `e83459a800baed6a3c37551d413ab59fe8dac54c879ed5408001cfed171a0aaa`.

## Supplemental Windows samples

See [LMD-2022 and LMD-2023](../../datasets/Windows-Labeled/README.md) for labeled Sysmon imports outside the original inventory, provenance, checksums and evaluation limits.
