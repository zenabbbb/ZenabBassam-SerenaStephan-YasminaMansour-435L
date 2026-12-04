"""CPU profiling of the Threat Intelligence workload with cProfile.

Author: Serena Stephan
usage (from threats_service/):  python profiling/profile_cpu.py before|after
("after" installs threats_service/sprint2/optimizations.py, as serve.py does)

Writes profiling/output/<label>_cprofile.prof (binary, for snakeviz/pstats),
<label>_cprofile.txt (top functions) and <label>_timings.txt (phase timings).
"""
import cProfile
import io
import os
import pstats
import sys
import warnings

warnings.filterwarnings("ignore", message="The HMAC key is")  # Sprint I 25-byte key, see report

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "output")
sys.path.insert(0, HERE)
import workload  # noqa: E402

label = sys.argv[1] if len(sys.argv) > 1 else "before"
os.makedirs(OUT, exist_ok=True)
workload.prepare(label)

profiler = cProfile.Profile()
profiler.enable()
timings = workload.run()
profiler.disable()

prof_file = os.path.join(OUT, f"{label}_cprofile.prof")
profiler.dump_stats(prof_file)
buf = io.StringIO()
stats = pstats.Stats(profiler, stream=buf).strip_dirs()
stats.sort_stats("tottime").print_stats(12)
stats.sort_stats("cumulative").print_stats(r"(app|models|optimizations)\.py", 8)
report = buf.getvalue()
print(report)
with open(os.path.join(OUT, f"{label}_cprofile.txt"), "w", encoding="utf-8") as fh:
    fh.write(report)
with open(os.path.join(OUT, f"{label}_timings.txt"), "w", encoding="utf-8") as fh:
    for name, secs in timings.items():
        fh.write(f"{name}\t{secs:.4f}\n")
print(f"saved {prof_file}")
