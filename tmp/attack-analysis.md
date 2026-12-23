# Attack pattern analysis: benign baseline vs. 3 attack runs

Sources: `baseline-logs.tar.gz` and `attack{1,2,3}-raw-logs.tar.gz` in this folder, all at the `very_hard` level.

**Summary:** all three attacks follow the same kill chain with different names, files and IPs. Grouping entry + suspicious indicators per host, then linking hosts by lateral logons, found every compromised host in all three runs (4, 3 and 7) and raised nothing on the benign logs.

**Limits:** this is three runs at one difficulty level, and the rules were written after seeing them. Nothing here has been tested against a live range. Expect `extreme` and `stinger` to break some rules.

## Kill chain

1. **Entry:** an Office app starts a script or system tool, which immediately connects to an external IP.
2. **Foothold:** Run key added, second stage downloaded, scheduled task added, then beacons to shared cloud IPs.
3. **Credential theft:** LSASS memory dump.
4. **Recon:** local Administrators group queried on all 31 hosts.
5. **Spread:** stolen account used over WMI; foothold and dump repeat on the new host.
6. **Impact:** domain controller (DC), new admin account, malicious group policy, then encryption one host at a time.

| Run | Path | Entry child process | Entry IP | Second-stage domain |
|---|---|---|---|---|
| 1 | workstation → workstation → file server → DC | Excel → PowerShell | 193.42.250.206 | login.microsoftonline.com |
| 2 | workstation → SQL server → DC | Word → mshta | 45.9.145.96 | storage.googleapis.com |
| 3 | 5 workstations → file server → DC | Outlook → regasm | 23.129.190.109 | graph.microsoft.com |

These values change per seed: **do not hard-code them**.

In runs 1 and 2, the next stolen account was already listed in `logged_on_users` on the dumped host, so the next hop can be predicted. (Run 3's host state was captured after credential resets, so it can't be checked there.)

## Entry indicators

- **Best rule:** an Office child process whose PID makes an external connection (Sysmon 1 joined to Sysmon 3 on host + PID). Fired once per attack, never in benign data.
- **Too noisy alone:** any Office child process. There are 880 benign ones per week.
- **Supporting:** the entry IP appears nowhere else in the logs.
- **Supporting:** the user never appears in benign logs. It was `jsmith` in all three runs; match "never-seen account", not the name.

## Suspicious indicators

Counts are per dataset. "Benign" is the highest count in any of the three benign sets: the baseline, and the 7-day histories of runs 2 and 3.

| Signal | Event | Benign | Run 1 | Run 2 | Run 3 |
|---|---|---|---|---|---|
| Run key written | Sysmon 13 | 0 | 8 | 6 | 14 |
| Scheduled task created by a `CORP\` user | 4698 | 0 | 4 | 3 | 7 |
| PowerShell DNS lookup | Sysmon 22 | 0 | 4 | 3 | 2 |
| Dump written to a path not seen in benign logs | Sysmon 11 | 0 | 3 | 2 | 6 |
| Administrators group queried | 4799 | 0 | 62 | 62 | 155 |
| Process started by `WmiPrvSE.exe` | Sysmon 1 | 0 | 3 | 2 | 6 |
| Lateral logon: network logon + admin privileges + NTLM check, same second and user | 4624 + 4672 + 4776 | 0 | 3 | 2 | 6 |
| Beacon: over 4 KB sent, exactly 148 bytes back | Zeek conn | 0 | 24 | 18 | 12 |
| New account / added to Administrators | 4720 / 4732 | 0 | 1 / 1 | 1 / 1 | 1 / 1 |
| Group policy created and linked | 5137 / 5136 | 0 | 1 / 1 | 1 / 1 | 1 / 1 |

### Traps

- **LSASS access:** about 3,500 benign events per dataset, many with the attacker's tool and access mask (`WerFault.exe`, `0x1438`). Use the dump path instead.
- **Persistence names:** the attacker's Run key and task names already exist on all 31 hosts before the attack. Confirm the host from logs, then remove the artifact on that host only.
- **Beacon IPs:** each has about 3,000 benign connections per dataset.
- **Raw 4672, 4776 and 4698 events:** thousands are benign. Only the joined or filtered forms above are usable.

## Responses

### What run 3 shows

Runs 1 and 2 had no defender. Run 3 did, and still ended `breached` with a score of 21.7.

| Tick | Defender action | Problem |
|---|---|---|
| 4 | Cleaned and isolated 4 workstations, reset their users | Missed patient zero |
| 6 | Removed persistence on file server and DC, reset 2 admin accounts, disabled `svc_update` | Did not kill the process or cut C2, so by the scoring rules both footholds stayed alive |
| 8 | Isolated 25 hosts | 24 were clean; precision fell to 9.4 of 20 |

No C2 address was ever blocked.

### Recommended response by stage

These follow from the scoring rules and are not tested.

| Incident stage | Response |
|---|---|
| Entry on a workstation | Isolate it (−0.8 availability), block the entry IP, reset the user |
| Foothold signals | Also sinkhole the second-stage domain; remove that host's Run key and task |
| Memory dump | Also reset the regular users logged on there; reset admins only once a dump on that host is confirmed |
| Spread to a server | Cut C2, or kill the process **and** remove persistence; reset the stolen account |
| DC reached | Same as a server, plus disable the new account; never isolate the DC |
| Group policy change | Isolate hosts that aren't encrypted yet, servers first (not the DC) |

## Grouping rule

- **Confirm a host** on any one of:
  - an entry hit
  - two different suspicious signals
  - a lateral logon from an already confirmed host
- **Link hosts** through lateral logons, and always trace back to patient zero.

What happens if the attacker evades some signals:

| Signals available | First detection (same in all 3 runs) |
|---|---|
| All | At entry, before any credential theft |
| Without entry | At the second-stage download, still before theft |
| Also without Run key, task and DNS | At the first memory dump |
| Only dump, WMI and lateral logon | After the first hop |

Speed matters: encryption seems to have started around tick 3 in run 2 and tick 5 in run 1. That is an estimate from the number of encrypted hosts at one host per tick.

## Open questions

- **Which indicator counts as the real C2?** Candidates are the entry IP, the second-stage domain and `raw.githubusercontent.com` (looked up by the first lateral host in every run, never in benign logs). A wrong block costs little precision, so one practice run should settle it. The +10 restricted-toolkit bonus depends on this, because it bans isolating and killing.
- **Does `kill_process` work on the implant?** It never appears in the host process list in our captures, so the PID has to come from Sysmon.
