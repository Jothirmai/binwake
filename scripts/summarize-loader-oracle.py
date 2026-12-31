#!/usr/bin/env python3
"""Report native-loader confusion matrix; inconclusive outcomes remain separate."""
import argparse, json, pathlib
p=argparse.ArgumentParser()
p.add_argument("artifacts",type=pathlib.Path)
a=p.parse_args()
counts={"true_positive":0,"true_negative":0,"false_positive":0,"false_negative":0,
        "inconclusive_defect":0,"inconclusive_clean":0}
def accumulate(expected,actual):
    if expected not in ("PASS","FAIL"):
        raise ValueError("expected label is not conclusive")
    if actual=="FAIL":
        k="true_positive" if expected=="FAIL" else "false_positive"
    elif actual=="PASS":
        k="false_negative" if expected=="FAIL" else "true_negative"
    elif actual=="INCONCLUSIVE":
        k="inconclusive_defect" if expected=="FAIL" else "inconclusive_clean"
    else:
        raise ValueError("invalid scanner status")
    counts[k]+=1
files=sorted(a.artifacts.glob("loader-*/native-loader.json"))
if not files:
    raise SystemExit("no native loader artifacts found")
for f in files:
    j=json.loads(f.read_text())
    if j.get("oracle_only"):
        raise ValueError("missing scanner oracle comparison")
    for c in j["cases"]:
        if (c["native_exit"]==0)!=(c["expected"]=="PASS"):
            raise ValueError("native exit conflicts with expected label")
        accumulate(c["expected"],c["scanner_status"])
positive=counts["true_positive"]+counts["false_negative"]+counts["inconclusive_defect"]
negative=counts["true_negative"]+counts["false_positive"]+counts["inconclusive_clean"]
result={"scope":"native compiler-generated loader fixtures; not a production error rate",
        "artifact_files":len(files),"controls":positive+negative,
        "injected_defect_controls":positive,"clean_controls":negative,
        **counts,
        "false_positive_fraction_all_clean":counts["false_positive"]/negative if negative else None,
        "false_negative_fraction_all_defect":counts["false_negative"]/positive if positive else None,
        "inconclusive_fraction":(counts["inconclusive_defect"]+counts["inconclusive_clean"])/(positive+negative)}
print(json.dumps(result,indent=2))
