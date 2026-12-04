"""Memory profiling of the Reports service with memory_profiler.

Author: Serena Stephan
usage (from reports_service/):  python profiling/profile_memory.py before|after

1. memory_usage() samples the process every 0.05 s during the whole
   deterministic workload (6 reports x 200 requests) and reports
   baseline/peak/growth.
2. memory_profiler's line-by-line profiler then measures the two reports
   that read the most rows: the activity report (20,000 log entries) and
   the vulnerability report.

"before" profiles the Sprint I code; "after" first installs the Sprint II
corrections and optimisations, exactly as the Sprint II entry point serve.py does.

The __main__ guard is required: on Windows memory_usage() starts its monitor
with multiprocessing, which re-imports this script in the child process.
"""
import io
import os
import sys
import warnings

warnings.filterwarnings("ignore", message="The HMAC key is")  # Sprint I 25-byte key, see report

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "output")


def main(label):
    from memory_profiler import LineProfiler, memory_usage, show_results

    sys.path.insert(0, HERE)
    import workload
    workload.prepare(label)
    from common.auth import AUDITOR, create_token

    model = workload.reports_app.ReportModel  # Sprint I class or Sprint II optimised class
    samples = memory_usage((workload.run, (), {"verbose": False}), interval=0.05)
    baseline, peak = samples[0], max(samples)
    summary = (f"[{label}] model={model.__module__}.{model.__name__}\n"
               f"memory_usage over full workload (6 reports x {workload.REPEATS} requests, "
               f"{len(samples)} samples):\n"
               f"  baseline {baseline:8.2f} MiB   peak {peak:8.2f} MiB   "
               f"growth {peak - baseline:7.2f} MiB\n")
    print(summary)

    mlp = LineProfiler()
    original_activity, original_vulns = model.activity, model.vulnerabilities
    model.activity = staticmethod(mlp(original_activity))
    model.vulnerabilities = staticmethod(mlp(original_vulns))
    client = workload.reports_app.app.test_client()
    headers = {"Authorization": "Bearer " + create_token(3, "auditor", AUDITOR)}
    client.get("/reports/activity", headers=headers)
    client.get("/reports/vulnerabilities", headers=headers)
    model.activity = staticmethod(original_activity)
    model.vulnerabilities = staticmethod(original_vulns)

    buf = io.StringIO()
    show_results(mlp, stream=buf, precision=2)
    print(buf.getvalue())
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, f"{label}_memory_profile.txt"), "w", encoding="utf-8") as fh:
        fh.write(summary + buf.getvalue())


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "before")
