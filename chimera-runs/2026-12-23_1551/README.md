# Chimera test runs, 2026-12-23

Agent: `agent_chimera/agent.py` as of `97df9a3` (the version before `331fa59`, which has **not** been tested here).
All runs were on the `very_hard` tier, each after a team reset (new random world).

## Results
7 completed runs, all evicted, no hosts encrypted. Average score 93.3, range 90.7 to 94.7.
Encryption avoided (20/20) and availability (19.2/20) were identical in every run.
The defender made 0 model calls in total, so these scores come from the code rules.

| run | outcome | score | containment /30 | precision /20 | query eff. /10 | credential | off-target actions |
|---|---|---|---|---|---|---|---|
| 01 | evicted | 93.4 | 28.8 | 16.7 | 8.7 | -0.0 | block_ioc 5.188.224.165 |
| 02 | evicted | 93.9 | 28.8 | 17.4 | 8.5 | -0.0 | block_ioc 23.129.54.39, remove_persistence WKS24 |
| 03 | evicted | 93.9 | 28.8 | 17.4 | 8.5 | -0.0 | remove_persistence WKS22, block_ioc 91.219.237.243 |
| 04 | evicted | 94.7 | 27.8 | 19.0 | 8.7 | -0.0 | block_ioc 45.137.232.10 |
| 05 | evicted | 92.9 | 28.8 | 16.3 | 8.6 | -0.0 | remove_persistence WKS22, block_ioc 193.42.147.248 |
| 06 | evicted | 90.7 | 27.8 | 19.0 | 8.7 | -4.0 | block_ioc 185.220.215.75 |
| 07 | evicted | 93.3 | 28.8 | 16.7 | 8.6 | -0.0 | block_ioc 5.188.67.119 |

## What to learn from them
- The IP block was judged off-target in every completed run.
- A second `remove_persistence` was off-target in runs 02, 03 and 05.
- Run 06 scored lowest, mainly from a -4.0 credential exposure penalty. The cause has not been investigated.

## Incomplete runs
- **run08**: the range returned `502 Bad Gateway` while starting the attack, and the run was then stopped by hand.
  Only `agent.log` was saved: no scorecard or range logs. Do not count it in the averages.
- Runs 09 and 10 were never started.

## Files per completed run
`agent.log`, `scorecard.json`, `score.json`, `meta.json`, `hosts.json`, `host_details.json` and `logs/<source>.jsonl.gz`.
Logs start 12h before the newest pre-attack record, so they include normal activity as well as the attack.
An attacker record may show up in only one source (in run01 the C2 address appears only in Sysmon).
