"""Line-level profiling of the Playbooks service with line_profiler.

Author: Serena Stephan
usage (from playbooks_service/):  python profiling/profile_lines.py before|after [route|model|get]

Groups (one per screenshot, each a complete run):
  route   the POST /playbooks/<id>/actions route (add_action)
  model   PlaybookModel.get_by_id, step_exists and add_action
  get     the GET /playbooks/<id> route (get_playbook) and get_actions
("after" profiles the optimised functions from playbooks_service/sprint2/optimizations.py)

The workload is the same deterministic workload as profile_cpu.py but with
100 playbooks / 1000 actions (line tracing adds overhead).
"""
import io
import os
import sys
import warnings

warnings.filterwarnings("ignore", message="The HMAC key is")  # Sprint I 25-byte key, see report
os.environ.setdefault("WORKLOAD_PLAYBOOKS", "100")

from line_profiler import LineProfiler  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "output")
sys.path.insert(0, HERE)
import workload  # noqa: E402

label = sys.argv[1] if len(sys.argv) > 1 else "before"
group = sys.argv[2] if len(sys.argv) > 2 else "route"
os.makedirs(OUT, exist_ok=True)
PlaybookModel = workload.prepare(label)  # Sprint I model (before) or optimised model (after)


def view(endpoint):
    fn = workload.playbooks_app.app.view_functions[endpoint]
    while hasattr(fn, "__wrapped__"):          # unwrap @roles_required
        fn = fn.__wrapped__
    return fn


GROUPS = {"route": [view("add_action")],
          "model": [PlaybookModel.get_by_id,
                    PlaybookModel.step_exists, PlaybookModel.add_action],
          "get": [view("get_playbook"), PlaybookModel.get_actions]}
lp = LineProfiler()
for fn in GROUPS[group]:
    lp.add_function(fn)
lp.runcall(workload.run, int(os.environ["WORKLOAD_PLAYBOOKS"]), False)

buf = io.StringIO()
lp.print_stats(stream=buf, output_unit=1e-3, stripzeros=True)
report = buf.getvalue()
print(report)
with open(os.path.join(OUT, f"{label}_line_profile_{group}.txt"), "w", encoding="utf-8") as fh:
    fh.write(report)
