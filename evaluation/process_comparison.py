from pathlib import Path
import json
from evaluation.heldout import measure
if __name__ == "__main__":
    files=sorted(Path("datasets/Windows-Labeled/Source").glob("process-test-*.jsonl"))
    assert files
    scores={p.name:{name:measure(p,flag) for name,flag in [("baseline",False),("extended",True)]} for p in files}
    Path('evaluation/results/process-comparison.json').write_text(json.dumps(scores,indent=2))
    for key,v in scores.items():
     print(key,[(name,x['TP'],x['FP'],x['FN'],x['TN'],x['recall']) for name,x in v.items()])
