"""Retrieve only the published OTRF study input. Never overwrite evidence."""
from pathlib import Path
from hashlib import sha256
from io import BytesIO
from urllib.request import urlopen
from zipfile import ZipFile
import json

ROOT=Path(__file__).resolve().parents[1]
URL="https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/lateral_movement/host/schtask_create.zip"
ARCHIVE="74394c64b660d5b229936d00ea8b3ceb900126cd9e261f58fa2be766579ec5de"


def restore():
    expected=json.loads((ROOT/"evaluation/task_reference.json").read_text(encoding="utf-8-sig"))["sha256"]
    folder=ROOT/"datasets"/"Conference-Datasets"
    folder.mkdir(exist_ok=True)
    target=folder/"schtask_create.jsonl"
    if target.exists():
        if sha256(target.read_bytes()).hexdigest()!=expected:
            raise ValueError("Existing input differs. Choose a clean workspace. Nothing overwritten.")
        return target
    archive=folder/"schtask_create.zip"
    if archive.exists():
        payload=archive.read_bytes()
    else:
        with urlopen(URL,timeout=60) as response:
            payload=response.read(16*1024*1024)
    if sha256(payload).hexdigest()!=ARCHIVE:
        raise ValueError("Download differs from the documented release. Stopped.")
    with ZipFile(BytesIO(payload)) as z:
        data=z.read("schtask_create_2020-12-1907003032.json")
    if sha256(data).hexdigest()!=expected:
        raise ValueError("Event stream digest mismatch.")
    with target.open("xb") as f:
        f.write(data)
    return target


if __name__=="__main__":
    print(restore())
