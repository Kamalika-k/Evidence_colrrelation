import csv
from pathlib import Path
import pytest
from evaluation.launch_validation import measure
from evaluation.review_windows import adjudicate, FIELDS, metrics
from core.services.behavior import proxy_execution


def test_trial_import_order():
    trial=Path(__file__).resolve().parents[1]/"evaluation"/"ntfs_trial"
    paths=list(trial.glob("*/scores.json"))
    if not paths:
        pytest.skip("Local NTFS capture required. See README.md")
    for path in paths:
        for reverse in (False, True):
            s=measure(path.parent, reverse)
            assert s["TP"]>0 and s["TN"]>0 and not s["FP"] and not s["FN"]


def test_no_implicit_ground_truth(tmp_path):
    target=tmp_path/"review.csv"
    fields=["example","date","event","image","parent","command"]
    def write(label,reviewer):
        with target.open("w",newline="") as out:
            w=csv.writer(out)
            w.writerow(FIELDS)
            w.writerow(fields+[label,reviewer,"test"])
    for label,reviewer in [("","reviewer"),("1",""),("maybe","reviewer")]:
        write(label,reviewer)
        with pytest.raises(ValueError):
            adjudicate(target,{"example":fields})
    write("1","reviewer")
    labels=adjudicate(target,{"example":fields})
    assert metrics(labels,{"unreviewed"})["FN"]==1
    assert metrics(labels,{"unreviewed"})["FP"]==0


def test_proxy_context():
    assert not proxy_execution("mshta.exe","mshta.exe local.hta")
    assert not proxy_execution("rundll32.exe","rundll32.exe shell32.dll,Control_RunDLL")
    assert proxy_execution("mshta.exe","mshta.exe https://example.invalid/demo.hta")
    assert not proxy_execution("other.exe","other.exe https://example.invalid/demo.hta")
