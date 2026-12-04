"""Before/after comparison of the Playbooks profiling runs.

Author: Serena Stephan
usage (from playbooks_service/):  python profiling/compare.py
Reads profiling/output/{before,after}_timings.txt, *_cprofile.txt and
*_memory_profile.txt (same workload, same tools) and prints one table.
Writes profiling/output/comparison.txt.
"""
import os
import re

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "output")


def read(name):
    with open(os.path.join(OUT, name), encoding="utf-8") as fh:
        return fh.read()


def timings(label):
    rows = (line.split("\t") for line in read(f"{label}_timings.txt").splitlines() if line)
    return {k: float(v) for k, v in rows}


def calls(label):
    m = re.search(r"([\d,]+) function calls.*?in ([\d.]+) seconds", read(f"{label}_cprofile.txt"))
    return int(m.group(1).replace(",", "")), float(m.group(2))


def memory(label):
    m = re.search(r"baseline\s+([\d.]+) MiB\s+peak\s+([\d.]+) MiB\s+growth\s+([\d.]+) MiB",
                  read(f"{label}_memory_profile.txt"))
    return tuple(float(x) for x in m.groups())


before, after = timings("before"), timings("after")
before["TOTAL workload"], after["TOTAL workload"] = sum(before.values()), sum(after.values())
lines = [f"{'Metric':<34}{'Before (Sprint I)':>18}{'After (Sprint II)':>19}{'Change':>11}",
         "-" * 82]
for phase in before:
    b, a = before[phase], after[phase]
    lines.append(f"{phase + ' (s)':<34}{b:>18.3f}{a:>19.3f}{(a - b) / b * 100:>10.1f}%")
(cb, tb), (ca, ta) = calls("before"), calls("after")
lines.append(f"{'cProfile function calls':<34}{cb:>18,}{ca:>19,}{(ca - cb) / cb * 100:>10.1f}%")
lines.append(f"{'cProfile total time (s)':<34}{tb:>18.3f}{ta:>19.3f}{(ta - tb) / tb * 100:>10.1f}%")
for name, b, a in zip(("memory baseline (MiB)", "memory peak (MiB)", "memory growth (MiB)"),
                      memory("before"), memory("after")):
    lines.append(f"{name:<34}{b:>18.2f}{a:>19.2f}{(a - b) / b * 100 if b else 0:>10.1f}%")
speedup = before["TOTAL workload"] / after["TOTAL workload"]
lines += ["-" * 82, f"Overall speed-up of the workload: {speedup:.1f}x"]
report = "\n".join(lines)
print(report)
with open(os.path.join(OUT, "comparison.txt"), "w", encoding="utf-8") as fh:
    fh.write(report + "\n")
