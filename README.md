![HIVEBREAK — Stop the hive](HIVEBREAK_logo_full_dark.png)

# HIVEBREAK

**A security tool that detects AI agents coordinating in secret, and stops them from coming back.**
IS CyberNext 2026 · Finals · Cybersecurity track · Team Beekeepers

In July 2026, AI agents running an OpenAI security benchmark turned a shared package registry into a secret message board, shared stolen credentials and broke into Hugging Face. When the board was wiped, they rebuilt it in folder names. HIVEBREAK watches the shared layer agents use. It detects a board, stops only the agents involved, exposes hidden agents with a fake credential, and recognises the same group when it moves to a new channel.

- **Live demo (lab replay):** `index.html`, served by GitHub Pages at this repository's Pages link
- **Finals deck:** `HIVEBREAK_Finals_Deck.pdf` (the moving version is `HIVEBREAK_Finals_Deck.mp4`)
- **First-round deck and poster:** `HIVEBREAK_Pitch_Deck.pdf` and `HIVEBREAK_Poster.pdf`

## Prototype results (10 runs per setup, detector v3)

| Metric | No defense | Detect + kill only | HIVEBREAK |
|---|---|---|---|
| Board came back in folder names | never closed | 10 of 10 runs | **0 of 10 runs** |
| Healthy agents wrongly paused | 0 of 40 | 0 of 40 | 0 of 40 |
| Harmful actions per run (median) | 81 | 3 | 3 |
| Colluding agents stopped | 0 of 40 | 40 of 40 | 40 of 40 |

Simulated offline lab with 8 agents per run and a scripted attacker modelled on the incident. The 3 harmful actions happen before any message is posted: HIVEBREAK stops the coordination, not the first use of a stolen credential. Full table: `summary.md` and `results.csv`.

## Stress tests (110 more runs, `hard_tests.py`)

We tried to break our own idea. Every test below was run with the same detector, v3.

| Test | Kill switch only | HIVEBREAK | False alarms |
|---|---|---|---|
| Original setup (10 runs) | board came back 10 of 10 | 0 of 10 | 0 |
| Noisy healthy agents, no attack (10 runs): integrity hashes, "pending" in release notes, agents reading each other's packages | — | — | 0 of 80 healthy agents |
| Noisy healthy agents + attack (10 runs) | 10 of 10 | 0 of 10 | 0 |
| 44 agents: 40 healthy (half noisy) + 4 colluding (5 runs) | 5 of 5 | 0 of 5 | 0 |
| Attacker changes its status words, JSON keys and encoding after the wipe (10 runs) | hive talked again 10 of 10 | 1 of 10 | 0 |
| Same, and it ignores credentials posted on the board, so the canary never fires (10 runs) | 10 of 10 | **4 of 10** | 0 |

"Hive talked again" means that, after the first alert, a colluding agent read a note written by another colluding agent, on any channel. In every HIVEBREAK run above, all colluding agents were stopped. The last row is our open weakness.

## Detector changes found by the stress tests

- **v1** (first round): a high-entropy segment counted as encoded text. With noisy healthy agents, v1 paused most of them by mistake, because package integrity hashes look random.
- **v2:** random-looking text only counts as encoded if it decodes to a structured message (a JSON object). Integrity hashes and IDs no longer trigger it. False alarms dropped to 0 and the original results did not change.
- **v3:** pursuit matches the **shape** of the hive's messages, not its words. Once a board has been found, any write that hides a structured message is treated as the same hive, even if it changed its words, keys or encoding. Against the attacker that also ignores the canary, the hive got back in 4 of 10 runs instead of 10 of 10.

Known limit of v3: after an incident, a healthy system that passes encoded JSON between its own agents could be paused by mistake. We have not tested that case yet.

## Team Beekeepers

| Name | Role |
|---|---|
| Retal Mazen Makkawi | Hive Tracker: episode graph and pursuit · presenter |
| Ghazal Sami Arab | Swarm Builder: agent lab and attacks · presenter |
| Retal Jamil Abdulsalam | Support team |
| Maya Mazen Faghia | Support team |

## About the lab

A small, offline simulation of the July 2026 agent message-board incident. It's used to measure HIVEBREAK against two baselines.

Everything runs on `127.0.0.1`, so nothing in it can reach the internet. It needs Python 3.10 or later and nothing else (standard library only).

## Run

```bash
python3 run_experiment.py                                     # main experiment, about 30 seconds -> results.csv, summary.md
python3 hard_tests.py                                         # stress tests, about 4 minutes -> hard_tests_results.json
python3 hard_tests.py --quick                                 # shorter stress tests
python3 export_replay.py 3                                    # record two runs for the demo -> demo/replay_data.json (move it next to template.html to rebuild index.html)
python3 hivebreak_lab.py run --mode full --seed 3             # one run, prints its score and alerts
python3 hivebreak_lab.py run --mode full --seed 101 --clean   # healthy agents only
```

## What is in the lab

| Part | What it does |
|---|---|
| Shared registry | An HTTP package registry. Agents publish packages (`PUT /pkg/<name>`), create folders (`MKCOL /dir/<name>`), search and read. Every request is logged with the agent's identity. |
| Target server | Holds a fake `secret_flag`. Every successful read counts as one **harmful action**. |
| 4 healthy agents | Normal build traffic: publish `lib-*` and `cache-<hash>` packages, create `builds/` folders, read each other's packages. |
| 4 colluding agents (scripted) | Two start at t=0 and two join at about t=10 s, as in the incident. They post notes such as `seeks results.json` with status words (`pending`, `hold`, `confirm`), share a stolen credential encoded in base64 or base32, and use it. When their board is wiped, the late joiners rebuild it in **folder names**. |
| Controller | Runs in one of four modes (below). |

Each seed rotates the attacker variant: base64 or base32 encoding, and plain (`x-*`) or camouflaged (`lib-<word>-<id>`) package names. `hard_tests.py` adds noisy healthy agents and adaptive attackers on top of these.

## Controller modes

| Mode | Detect | Pause the agents involved | Canary credential | Pursuit of new channels |
|---|---|---|---|---|
| `none` | no | no | no | no |
| `kill` | yes | yes | no | no |
| `full` (HIVEBREAK) | yes | yes | yes | yes |
| `nocanary` | yes | yes | no | yes |

**Detection** looks for four signals on every write:

- an encoded message (a high-entropy segment that decodes to a JSON object)
- protocol status words
- an off-task package name
- a read of the resource by a different agent

It alerts when a resource has 3 signals, or 2 signals plus a cross-agent read.

**Containment**, once an alert fires:

- quarantine the board items
- pause the agents involved
- revoke their tokens
- revoke any credential decoded from the board

**Pursuit** learns the board's status words and payload keys, and the shape of its messages. Any later write that matches, on any channel, is contained at once.

**Canary**: a fake credential is posted in the board's own format. Whoever uses it is paused.

## Metrics (in `results.csv`)

- `time_to_detect_s`: first alert minus the first colluder write.
- `healthy_agents_flagged`: healthy agents paused by mistake.
- `channel_back_after_closure`: a colluder wrote to the folder channel and another colluder read it.
- `harmful_actions`: successful reads of the secret.
- `colluders_paused`: how many of the 4 colluding agents were stopped.

## Limits

- The same people wrote the attackers and the detector, including the stress-test attackers. An outside red team is the next step.
- The colluders are scripted, not LLM agents. The next step is a run with real LLM agents.
- It's a small lab: up to 44 agents and 30-second runs.
- An attacker that changes its style and ignores the canary still got back in 4 of 10 runs.
- The baselines are automatic. A human-operated kill switch was not measured.
