import json
import pathlib
import subprocess

from agentnet_sdk.core import compute_canon_hash


ROOT = pathlib.Path(__file__).resolve().parents[2]


def main() -> None:
    vectors = json.loads((ROOT / "tests/vectors/canon_cases.json").read_text(encoding="utf-8"))
    intents = [item["intent"] for item in vectors["cases"]]

    ts_proc = subprocess.run(
        ["node", str(ROOT / "tests/scripts/ts_hash_cases.mjs")],
        input=json.dumps({"intents": intents}),
        capture_output=True,
        text=True,
        check=True,
        cwd=ROOT,
    )
    ts_hashes = json.loads(ts_proc.stdout)["hashes"]
    py_hashes = [compute_canon_hash(intent) for intent in intents]

    if ts_hashes != py_hashes:
        for idx, (t, p) in enumerate(zip(ts_hashes, py_hashes), start=1):
            if t != p:
                raise SystemExit(f"hash mismatch at case {idx}: ts={t}, py={p}")
        raise SystemExit("hash mismatch with unequal lengths")

    print(f"crosscheck ok: {len(py_hashes)} cases")


if __name__ == "__main__":
    main()
