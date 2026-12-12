import json
from pathlib import Path

DATASET_PATH = (
    Path(__file__).parent.parent
    / "datasets"
    / "cve_dataset.json"
)

def lookup_cve(cve_id):
    """
    Search for a CVE in the local dataset.
    """

    try:
        with open(DATASET_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)

        return data.get(cve_id.upper())

    except Exception as e:
        print(f"CVE lookup error: {e}")
        return None