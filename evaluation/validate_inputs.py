"""Read-only validation of importable research files. Run from the project root."""
from pathlib import Path
import csv, hashlib, zipfile
from core.services.readers import mapped_rows
from core.services.report_parser import detect_format
from core.services.normalization import normalize_records


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()


def validate():
    paths = [Path("datasets/demo")/n for n in ("test_sysmon.json","Demo-Evidence.json","demo_windows.csv")]
    for folder in ("datasets/EVTX-Conference-Samples","datasets/Windows-Labeled","datasets/Conference-Datasets","evaluation/inputs","datasets/NIST-CFReDS"):
        paths.extend(p for p in Path(folder).glob("*") if p.suffix in {".csv",".jsonl",".evtx",".pcap",".json"})
    seen = {}
    for path in sorted(paths):
        fmt = detect_format(str(path))
        count = valid = accepted = 0
        for row in mapped_rows(path,fmt):
            count += 1
            if row:
                valid += 1
                accepted += sum(1 for _ in normalize_records([row],"windows_log","validation","validation"))
        sha = digest(path)
        if sha in seen:
            raise ValueError(f"Duplicate inputs {path} and {seen[sha]}")
        seen[sha] = path
        print(path, count, valid, accepted, flush=True)
        yield path.as_posix(),fmt,count,valid,accepted,sha
    for name in ("datasets/Conference-Datasets/schtask_create.zip","datasets/NIST-CFReDS/Source/DFRWS2005-RODEO.zip"):
        with zipfile.ZipFile(name) as z:
            assert z.testzip() is None
            for member in z.namelist():
                if member.endswith(".dd") or member.endswith("/"):
                    continue
                target = Path("datasets/NIST-CFReDS") / Path(member).with_suffix(".pcap").name if member.endswith(".log") else Path("datasets/Conference-Datasets/schtask_create.jsonl")
                assert z.read(member)==target.read_bytes(),member


if __name__=="__main__":
    rows=list(validate())
    with open("docs/catalog/DATASET_VALIDATION.csv","w",newline="",encoding="utf8") as f:
        writer=csv.writer(f)
        writer.writerow(["path","format","records","parsed","normalized","sha256"])
        writer.writerows(rows)
