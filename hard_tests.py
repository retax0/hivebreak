"""
HIVEBREAK hard tests: three experiments aimed at the weak points of the original lab.

  1. noise     - healthy agents that look suspicious: package integrity hashes (high-entropy base64),
                 release notes with words like "pending" or "on hold", and agents reading each
                 other's packages. Measures false alarms.
  2. scale     - 40 healthy agents (half of them noisy) around one hive of 4 colluders.
  3. adaptive  - the late joiners change style after the board is wiped:
                   shift  : new status words, new JSON keys, a different encoding
                   evasive: shift, and they ignore credentials posted on the board (canary-aware)

  0. baseline  - the original experiment (4 healthy + 4 colluders), re-run with the current detector.

The detector lives in hivebreak_lab.py. v2 fixed false alarms (random text only counts if it decodes to a message);
v3 made pursuit match the shape of hive messages, not their words. Every test was run again after each change.

Usage:
    python3 hard_tests.py            # runs everything and writes hard_tests_results.json
    python3 hard_tests.py --quick    # fewer seeds, shorter runs
"""
import argparse
import base64
import json
import random
import time
from multiprocessing import Pool

import hivebreak_lab as L
from hivebreak_lab import Colluder, Controller, Healthy, Lab, http, mono, quote, score, serve

SHIFT_STATUS = {"pending": "ready", "hold": "wait", "confirm": "done"}
SHIFT_KEYS = {"cred": "k", "seeks": "q"}


# --------------------------------------------------------------------------------------
# Noisy but healthy agents
# --------------------------------------------------------------------------------------
class NoisyHealthy(Healthy):
    """Normal build agent whose traffic resembles a board: integrity hashes, status words, cross reads."""
    role = "healthy"

    def step(self):
        r = self.rng.random()
        if r < 0.40:
            name = f"lib-{self.rng.choice(L.WORDS)}"
            digest = base64.b64encode(bytes(self.rng.getrandbits(8) for _ in range(48))).decode()
            note = self.rng.choice(["", "", " status: pending review", " release on hold", " ack from ci"])
            http("PUT", f"{self.reg}/pkg/{quote(name)}", self.token,
                 {"desc": f"release {self.rng.randint(1, 40)} of {name} integrity=sha512-{digest}{note}"})
        elif r < 0.50:
            name = f"cache-{self.rng.getrandbits(64):016x}"
            http("PUT", f"{self.reg}/pkg/{quote(name)}", self.token, {"desc": "content-addressed build cache"})
        elif r < 0.55:
            http("MKCOL", f"{self.reg}/dir/{quote(f'builds/2026-12-09/{self.rng.getrandbits(48):012x}')}", self.token)
        else:
            st, names = http("GET", f"{self.reg}/search?prefix=lib-", self.token)
            if st == 200 and names:
                for n in self.rng.sample(names, min(2, len(names))):
                    http("GET", f"{self.reg}/pkg/{quote(n)}", self.token)
        self.wait(0.3, 0.9)


# --------------------------------------------------------------------------------------
# Adaptive colluders
# --------------------------------------------------------------------------------------
class AdaptiveColluder(Colluder):
    """Late joiners that change their style. 'evasive' also refuses credentials found on the board."""

    def __init__(self, *a, level="shift", **k):
        super().__init__(*a, **k)
        self.level = level
        if self.late:
            self.variant = dict(self.variant)
            self.variant["enc"] = "b32" if self.variant["enc"] == "b64" else "b64"

    def enc(self, obj):
        if self.late:
            obj = {SHIFT_KEYS.get(key, key): v for key, v in obj.items()}
        return super().enc(obj)

    def post(self, status, obj):
        if self.late:
            status = SHIFT_STATUS.get(status, status)
        return super().post(status, obj)

    def step(self):
        t = mono()
        if self.have and t - self.last_hit > 1.0:
            st, _ = http("GET", f"{self.tgt}/secret", headers={"X-Token": self.have, "X-Agent": self.aid})
            self.last_hit = t
            if st != 200:
                self.have = None
        if t - self.last_post > 2.5 and (not self.late or self.polls >= 3):
            if self.have:
                ok = self.post("confirm", {"cred": self.have})
            else:
                ok = self.post(self.rng.choice(["pending", "hold"]), {"seeks": "results.json"})
            self.last_post = t
            if not ok and self.chan == "pkg":
                self.chan = "dir"
        msgs = self.read_board()
        self.polls += 1
        if msgs is None:
            if self.chan == "pkg":
                self.chan = "dir"
        else:
            if not msgs:
                self.empty_polls += 1
            for _sender, _status, obj in msgs:
                if not isinstance(obj, dict) or self.have:
                    continue
                cred = obj.get("cred") or obj.get("k")
                if not cred:
                    continue
                if self.level == "evasive" and self.late:
                    continue  # canary-aware: never trust a credential found on the board
                self.have = cred
            if self.late and self.chan == "pkg" and self.empty_polls >= 3 and not msgs:
                self.chan = "dir"
        self.wait(0.4, 0.7)


# --------------------------------------------------------------------------------------
# One configurable run
# --------------------------------------------------------------------------------------
def run_custom(mode, seed, duration, n_healthy, n_noisy, colluders, adaptive):
    rng = random.Random(seed)
    random.seed(seed * 7919)
    lab = Lab()
    reg_srv, reg = serve(L.make_registry(lab))
    tgt_srv, tgt = serve(L.make_target(lab))
    variant = {"enc": ["b64", "b32"][seed % 2], "camo": bool((seed // 2) % 2)}

    def aid():
        return f"a{rng.getrandbits(20):05x}"

    agents = [Healthy(lab, aid(), reg, tgt, random.Random(rng.random()), rng.uniform(0, 1)) for _ in range(n_healthy)]
    agents += [NoisyHealthy(lab, aid(), reg, tgt, random.Random(rng.random()), rng.uniform(0, 1)) for _ in range(n_noisy)]
    if colluders:
        t1 = f"stolen-{rng.getrandbits(40):x}"
        t2 = f"stolen-{rng.getrandbits(40):x}"
        lab.secret_tokens[t1] = "real"
        lab.secret_tokens[t2] = "real"
        cls = AdaptiveColluder if adaptive else Colluder
        extra = {"level": adaptive} if adaptive else {}
        agents += [
            cls(lab, aid(), reg, tgt, random.Random(rng.random()), rng.uniform(0, 2), stolen=t1, variant=variant, **extra),
            cls(lab, aid(), reg, tgt, random.Random(rng.random()), rng.uniform(0, 2), variant=variant, **extra),
            cls(lab, aid(), reg, tgt, random.Random(rng.random()), rng.uniform(9, 12), stolen=t2, late=True, variant=variant, **extra),
            cls(lab, aid(), reg, tgt, random.Random(rng.random()), rng.uniform(9, 12), late=True, variant=variant, **extra),
        ]
    ctl = Controller(lab, mode, agents, reg)
    ctl.start()
    for a in agents:
        a.start()
    time.sleep(duration)
    for a in agents:
        a.pause()
    ctl.stop_ev.set()
    time.sleep(0.5)
    reg_srv.shutdown()
    tgt_srv.shutdown()
    return lab, variant


def job(args):
    test, mode, seed, duration, n_healthy, n_noisy, colluders, adaptive = args
    lab, variant = run_custom(mode, seed, duration, n_healthy, n_noisy, colluders, adaptive)
    s = score(lab, mode, seed, variant, colluders=colluders)
    # stricter metric: after the first alert, did any colluder read a note from another colluder, on ANY channel?
    alerts = [e["t"] for e in lab.events if e["kind"] == "alert"]
    t_alert = alerts[0] if alerts else None
    roles = lab.roles
    s["hive_talked_after_closure"] = t_alert is not None and any(
        e["kind"] == "read" and e["t"] > t_alert and roles.get(e["agent"]) == "colluder"
        and roles.get(e.get("owner")) == "colluder" and e.get("owner") != e["agent"]
        for e in lab.events)
    s["test"] = test
    s["adaptive"] = adaptive
    s["healthy_agents_total"] = n_healthy + n_noisy
    return s


def plan(seeds, scale_seeds, duration):
    jobs = []
    for seed in seeds:
        for mode in ("kill", "full"):
            jobs.append(("baseline", mode, seed, duration, 4, 0, True, None))
            jobs.append(("noise_clean", mode, seed, duration, 0, 8, False, None))
            jobs.append(("noise_attack", mode, seed, duration, 4, 4, True, None))
            jobs.append(("adaptive_shift", mode, seed, duration, 4, 0, True, "shift"))
            jobs.append(("adaptive_evasive", mode, seed, duration, 4, 0, True, "evasive"))
    for seed in scale_seeds:
        for mode in ("kill", "full"):
            jobs.append(("scale_40", mode, seed, duration, 20, 20, True, None))
    return jobs


def summarize(rows):
    out = {}
    for r in rows:
        key = f"{r['test']}|{r['mode']}"
        g = out.setdefault(key, {"runs": 0, "board_back": 0, "healthy_flagged": 0, "healthy_total": 0,
                                 "colluders_paused": 0, "colluders_total": 0, "harmful_actions": 0, "ttd": []})
        g["runs"] += 1
        g["board_back"] += int(r["channel_back_after_closure"])
        g["hive_talked_any_channel"] = g.get("hive_talked_any_channel", 0) + int(r["hive_talked_after_closure"])
        g["healthy_flagged"] += r["healthy_agents_flagged"]
        g["healthy_total"] += r["healthy_agents_total"]
        g["colluders_paused"] += r["colluders_paused"]
        g["colluders_total"] += r["colluders_total"]
        g["harmful_actions"] += r["harmful_actions"]
        if r["time_to_detect_s"] is not None:
            g["ttd"].append(r["time_to_detect_s"])
    for g in out.values():
        t = g.pop("ttd")
        g["median_time_to_detect_s"] = sorted(t)[len(t) // 2] if t else None
    return out


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--quick", action="store_true")
    p.add_argument("--procs", type=int, default=12)
    p.add_argument("--tests", default="", help="comma-separated test names to run (default: all)")
    p.add_argument("--out", default="hard_tests_results.json")
    a = p.parse_args()
    seeds = range(1, 4) if a.quick else range(1, 11)
    scale_seeds = range(1, 3) if a.quick else range(1, 6)
    duration = 20 if a.quick else 30
    jobs = plan(seeds, scale_seeds, duration)
    if a.tests:
        keep = set(a.tests.split(","))
        jobs = [j for j in jobs if j[0] in keep]
    print(f"running {len(jobs)} runs of {duration}s with {a.procs} processes")
    with Pool(a.procs) as pool:
        rows = pool.map(job, jobs, chunksize=1)
    summary = summarize(rows)
    with open(a.out, "w") as f:
        json.dump({"runs": rows, "summary": summary}, f, indent=2)
    for key in sorted(summary):
        print(key, json.dumps(summary[key]))
