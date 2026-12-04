"""Line-level profiling of the Threat Intelligence service with line_profiler.

Author: Serena Stephan
usage (from threats_service/):  python profiling/profile_lines.py before|after [route|model|search]

Groups (one per screenshot, each a complete run):
  route   the POST /threats route (add_threat)
  model   ThreatModel.create, get_by_id and find_duplicate
("after" profiles the optimised functions from threats_service/sprint2/optimizations.py)
  search  ThreatModel.search

Profiles, line by line, the functions on the hot path found by cProfile:
the POST /threats route and the ThreatModel methods it calls, plus search.
The workload is the same deterministic workload as profile_cpu.py but with
500 threats (line tracing adds overhead).
"""
import io
import os
import sys
import warnings

warnings.filterwarnings("ignore", message="The HMAC key is")  # Sprint I 25-byte key, see report
os.environ.setdefault("WORKLOAD_THREATS", "500")

from line_profiler import LineProfiler  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "output")
sys.path.insert(0, HERE)
import workload  # noqa: E402

label = sys.argv[1] if len(sys.argv) > 1 else "before"
group = sys.argv[2] if len(sys.argv) > 2 else "route"
os.makedirs(OUT, exist_ok=True)
ThreatModel = workload.prepare(label)   # Sprint I model (before) or optimised model (after)

route = workload.threats_app.app.view_functions["add_threat"]
while hasattr(route, "__wrapped__"):          # unwrap @roles_required
    route = route.__wrapped__

GROUPS = {"route": [route],
          "model": [ThreatModel.create, ThreatModel.get_by_id, ThreatModel.find_duplicate],
          "search": [ThreatModel.search]}
lp = LineProfiler()
for fn in GROUPS[group]:
    lp.add_function(fn)
lp.runcall(workload.run, int(os.environ["WORKLOAD_THREATS"]), False)

buf = io.StringIO()
lp.print_stats(stream=buf, output_unit=1e-3, stripzeros=True)
report = buf.getvalue()
print(report)
with open(os.path.join(OUT, f"{label}_line_profile_{group}.txt"), "w", encoding="utf-8") as fh:
    fh.write(report)
