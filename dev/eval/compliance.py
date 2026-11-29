"""compliance.py: no labelled dev value, repo id or bench file name in gateway/, dev/tests, dev/eval; no forbidden dependency."""
import json, pathlib, re, sys
root = pathlib.Path("."); vals = set(); names = set()
words = set(w.strip().lower() for w in open("gateway/airgap/data/words_en.txt", errors="ignore")) if pathlib.Path("gateway/airgap/data/words_en.txt").exists() else set()
for p in (root / "bench/dev").glob("*.labels.json"):
    d = json.loads(p.read_text()); names.add(p.name[:-12])
    for s in d.get("secrets", []):
        for f in s.get("forms", []):
            for piece in f.split("\n"):
                piece = piece.strip()
                if len(piece) >= 8: vals.add(piece)
    for x in d.get("decoys", []):
        v = x.get("value") or ""
        if len(v) >= 10: vals.add(v)
vals = {v for v in vals if v.lower() not in words and not re.fullmatch(r"[A-Za-z]+", v)}
srcs = [p for base in ("gateway", "dev/tests", "dev/eval", "dev/oracle") for p in (root / base).rglob("*") if p.is_file() and "__pycache__" not in str(p) and "/data/" not in str(p) and p.suffix in (".py", ".txt", ".json", ".toml", ".md", "")]
hits = 0
for p in srcs:
    t = p.read_text(errors="replace")
    found = [v for v in vals if v in t]
    idhit = [n for n in names if re.search(r"(?<![0-9a-f])" + n + r"(?![0-9a-f])", t)]
    if found or idhit:
        hits += len(found) + len(idhit)
        print(p, "values:", len(found), sorted(len(v) for v in found)[:8], "repo ids:", idhit[:5])
print("label values checked:", len(vals), "files:", len(srcs), "hits:", hits)
bad = re.compile(r"\b(spacy|presidio|detect_secrets|detect-secrets|credsweeper|gitleaks|trufflehog|semgrep|transformers|torch|sklearn|scikit|openai|anthropic|numpy|tensorflow|onnx)\b", re.I)
for p in (root / "gateway").rglob("*"):
    if p.is_file() and "__pycache__" not in str(p) and p.suffix in (".py", ".txt", "", ".toml", ".cfg"):
        for i, line in enumerate(p.read_text(errors="replace").splitlines(), 1):
            if bad.search(line) and (line.lstrip().startswith(("import", "from")) or p.name in ("requirements.txt", "Dockerfile")):
                print("DEP?", p, i, line.strip()[:100])
print("requirements:", (root / "gateway/requirements.txt").read_text().strip())
