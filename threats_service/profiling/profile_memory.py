"""Memory profiling of the Threat Intelligence service with memory_profiler.

Author: Serena Stephan
usage (from threats_service/):  python profiling/profile_memory.py before|after

1. memory_usage() samples the process every 0.05 s during the whole
   deterministic workload (2000 threats) and reports baseline/peak/growth.
2. memory_profiler's line-by-line profiler then measures the most
   memory-intensive operation, GET /threats (all 2000 rows read and
   serialised), and a search query.

"before" profiles the Sprint I code; "after" first installs the Sprint II
optimisations (threats_service/sprint2/optimizations.py), exactly as the
Sprint II entry point serve.py does.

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
    from common.auth import ANALYST, create_token

    model = workload.threats_app.ThreatModel  # Sprint I class or Sprint II optimised class
    samples = memory_usage((workload.run, (), {"verbose": False}), interval=0.05)
    baseline, peak = samples[0], max(samples)
    summary = (f"[{label}] model={model.__module__}.{model.__name__}\n"
               f"memory_usage over full workload ({workload.N_THREATS} threats, "
               f"{len(samples)} samples):\n"
               f"  baseline {baseline:8.2f} MiB   peak {peak:8.2f} MiB   "
               f"growth {peak - baseline:7.2f} MiB\n")
    print(summary)

    mlp = LineProfiler()
    original_get_all, original_search = model.get_all, model.search
    model.get_all = staticmethod(mlp(original_get_all))
    model.search = staticmethod(mlp(original_search))
    client = workload.threats_app.app.test_client()
    headers = {"Authorization": "Bearer " + create_token(2, "analyst", ANALYST)}
    client.get("/threats", headers=headers)
    client.get("/threats/search?value=malicious-1", headers=headers)
    model.get_all, model.search = staticmethod(original_get_all), staticmethod(original_search)

    buf = io.StringIO()
    show_results(mlp, stream=buf, precision=2)
    print(buf.getvalue())
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, f"{label}_memory_profile.txt"), "w", encoding="utf-8") as fh:
        fh.write(summary + buf.getvalue())


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "before")
