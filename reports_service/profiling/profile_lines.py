"""Line-level profiling of the Reports service with line_profiler.

Author: Serena Stephan
usage (from reports_service/):  python profiling/profile_lines.py before|after [summary|activity]

Groups (one per screenshot, each a complete run):
  summary   the summary report (7 numbers) and the query helpers used by every report
  activity  the activity report alone (login counters, top actions, recent events)
"before" profiles the Sprint I ReportModel and its scalar()/rows() helpers;
"after" profiles OptimizedReportModel and its helpers
(reports_service/sprint2/optimizations.py).

Same deterministic data as profile_cpu.py, 100 requests per report
(line tracing adds overhead).
"""
import io
import os
import sys
import warnings

warnings.filterwarnings("ignore", message="The HMAC key is")  # Sprint I 25-byte key, see report
os.environ.setdefault("WORKLOAD_REPEATS", "100")

from line_profiler import LineProfiler  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "output")
sys.path.insert(0, HERE)
import workload  # noqa: E402
from reports_service import models as base  # noqa: E402
from reports_service.sprint2 import optimizations  # noqa: E402

label = sys.argv[1] if len(sys.argv) > 1 else "before"
group = sys.argv[2] if len(sys.argv) > 2 else "summary"
os.makedirs(OUT, exist_ok=True)
model = workload.prepare(label)

if label == "before":
    helpers = [base.scalar, base.rows]
else:
    helpers = [optimizations.connection, optimizations._one, optimizations._all]
GROUPS = {"summary": [model.summary] + helpers,
          "activity": [model.activity]}          # helpers already shown by "summary"

lp = LineProfiler()
for fn in GROUPS[group]:
    lp.add_function(fn)
lp.runcall(workload.run, int(os.environ["WORKLOAD_REPEATS"]), False)

buf = io.StringIO()
lp.print_stats(stream=buf, output_unit=1e-3, stripzeros=True)
report = buf.getvalue()
print(report)
with open(os.path.join(OUT, f"{label}_line_profile_{group}.txt"), "w", encoding="utf-8") as fh:
    fh.write(report)
