"""Run as python -m evaluation.review_windows --prepare or --score REVIEW.csv."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
from core.services.behavior import behavior_findings
from core.services.suspicious import windows_findings
from core.services.normalization import normalize_records
from core.services.readers import mapped_rows

BASE=Path(__file__).resolve().parent
ROOT=BASE/"inputs"/"windows-review"
FIELDS=["identity","timestamp","type","image","parent","command","label","reviewer","reason"]


def metrics(actual,predicted):
    positives={k for k,v in actual.items() if v}
    guessed=set(actual)&predicted
    tp=len(positives&guessed)
    return dict(TP=tp,FP=len(guessed)-tp,TN=len(actual)-len(guessed|positives),
                FN=len(positives)-tp,precision=tp/len(guessed) if guessed else None,
                recall=tp/len(positives) if positives else None,
                f1=2*tp/(len(positives)+len(guessed)) if positives or guessed else None)


def safe(value):
    s=str(value or "")
    return "'"+s if s.lstrip().startswith(("=","+","-","@")) else s


def review():
    records={}
    coverage=[]
    predictions=[set(),set()]
    for item in json.loads((ROOT/"manifest.json").read_text()):
        path=ROOT/item["file"]
        digest=hashlib.sha256(path.read_bytes()).hexdigest()
        if digest!=item["sha256"]:
            raise ValueError(f"Changed evidence: {path}")
        events=[]
        total=0
        for index,row in enumerate(mapped_rows(path,"EVTX")):
            total+=1
            if not row:
                continue
            for event in normalize_records([row],"windows_log","isolated",digest):
                key=hashlib.sha256(f"{digest}:{index}".encode()).hexdigest()
                if key in records:
                    raise ValueError("Repeated evidence")
                event.id=key
                events.append(event)
                records[key]=[key,event.timestamp.isoformat(),event.event_type,safe(event.process),
                              safe(event.parent_process),safe(row.get("command_line"))]
        events.sort(key=lambda e:e.timestamp)
        entry=dict(file=path.name,read=total,normalized=len(events))
        for i,method in enumerate(("baseline","extended")):
            findings=windows_findings(events)+behavior_findings(events,include_proxy=bool(i))
            ids={key for f in findings for key in f["event_ids"]}
            predictions[i].update(ids)
            entry[method]=len(ids)
        coverage.append(entry)
    return records,coverage,predictions


def adjudicate(path,records):
    actual={}
    with path.open(encoding="utf-8-sig",newline="") as f:
        for row in csv.DictReader(f):
            if not row["label"].strip():
                continue
            k=row["identity"]
            if (k in actual or k not in records or row["label"] not in ("0","1")
                    or not row["reason"].strip() or not row["reviewer"].strip()
                    or [row[field] for field in FIELDS[:6]]!=records[k]):
                raise ValueError("Unknown, modified, duplicate or incomplete review")
            actual[k]=int(row["label"])
    if not actual:
        raise ValueError("No independently reviewed labels")
    return actual


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--prepare",action="store_true")
    parser.add_argument("--score",type=Path)
    args=parser.parse_args()
    records,coverage,predictions=review()
    if args.prepare:
        with (BASE/"results"/"blind-review.csv").open("x",newline="",encoding="utf-8-sig") as out:
            writer=csv.writer(out)
            writer.writerow(FIELDS)
            for key in sorted(records):
                writer.writerow(records[key]+["","",""])
    report=dict(scope="Execution collection. Files with any direct citation. No event labels implied.",
                files=len(coverage),events=len(records),details=coverage)
    for name in ("baseline","extended"):
        report[name]=sum(bool(x[name]) for x in coverage)
    if args.score:
        labels=adjudicate(args.score,records)
        report["reviewed"]=len(labels)
        report["metrics"]=[metrics(labels,p) for p in predictions]
        report["review_sha256"]=hashlib.sha256(args.score.read_bytes()).hexdigest()
    output=BASE/"results"/("review-"+report["review_sha256"]+".json" if args.score else "scenario-coverage.json")
    output.write_text(json.dumps(report,indent=2))
    print({k:v for k,v in report.items() if k!="details"})

