"""Label-blind direct rule evaluation on author-labeled Sysmon JSONL."""
import json
import hashlib
import time
from pathlib import Path
from core.services.readers import adapt
from core.services.normalization import normalize_records
from core.services.behavior import behavior_findings
from core.services.suspicious import windows_findings


def measure(path, extended=True):
    truth, events = {}, []
    start = time.perf_counter()
    for number, line in enumerate(path.open(encoding="utf8")):
        row = json.loads(line)
        label = row.pop("ground_truth")
        row.pop("author_class")
        row.pop("source_ordinal")
        if label is None:
            continue
        event, = normalize_records([adapt(row)], "windows_log", "study", "sample")
        event.id = str(number)
        truth[event.id] = label
        events.append(event)
    events.sort(key=lambda e:e.timestamp)
    findings = windows_findings(events) + behavior_findings(events, include_proxy=extended)
    predicted = {i for f in findings for i in f["event_ids"]}
    counts = dict(TP=0,FP=0,TN=0,FN=0)
    for key, label in truth.items():
        positive = key in predicted
        counts[("T" if positive == label else "F")+("P" if positive else "N")] += 1
    tp,fp,tn,fn = counts.values()
    return dict(file=path.name,sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                **counts, precision=tp/(tp+fp) if tp+fp else None,
                recall=tp/(tp+fn) if tp+fn else None,
                f1=2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None,
                seconds=time.perf_counter()-start)


if __name__ == "__main__":
    files = sorted(Path("datasets/Windows-Labeled/Source").glob("holdout-*.jsonl"))
    if not files:
        raise SystemExit("Prepare holdouts first.")
    print(json.dumps([measure(p) for p in files],indent=2))

