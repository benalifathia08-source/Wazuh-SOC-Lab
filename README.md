# Wazuh SOC Lab: how my own rule hid a break-in

A small SOC lab with Wazuh: Linux and Windows machines, my own detection rules, and an automatic block.

My first SSH rule worked in every test I did. Later I tested the step after the alert, the attacker getting in, and found that **it hid a successful break-in**. This repository shows the cause, the fix, and the tests that now prove it.

| Result | First version | Now |
|---|---|---|
| Replayed attack and normal sequences that give the right result | 4 of 10 | **14 of 14** (4 added) |
| Login after a brute force on a real account | level 3, looks like a normal login | **level 14, "possible break-in"** |
| First login of a new account reaches Wazuh | 0 of 4 | **3 of 3** |
| Guest account enabled under its French name | missed (the rule looks for the word "Guest") | detected |
| Automatic block | permanent | lifted after 10 minutes |

## 1. The rule that hid a break-in

Rule 100101 alerted after 3 wrong SSH passwords, to block an attacker earlier than Wazuh's own rule 5763, which needs 8.

Wazuh keeps **one** rule per event. Every third failure was counted as 100101 and no longer as 5760, the "wrong password" event that rule 5763 counts. So 5763 never reached 8, and the built-in "failures followed by a success" alert (40112), which waits for a rule like 5763, stayed silent.

12 wrong passwords and then the right one, replayed through the rule engine:

| Event | 1 | 2 | 3 | 4 to 7 | 8 | 9 to 12 | Login |
|---|---|---|---|---|---|---|---|
| **With my rule** | 5760 | 5760 | 100101 | same pattern | 5760 | same pattern | **5715, level 3** |
| **Now** | 5760 | 5760 | 5760 | 5760 | **5763, level 10** | 5760 | **100112, level 14** |

The rule also had a second gap: it ignored attempts with user names that do not exist.

**The fix was to delete my rule.** The built-in rules already handle fast attacks. My new rules cover what the built-in ones miss: slow attacks, and a login up to an hour later.

## 2. The login that never arrived

With the new rules every replayed test passed. The live attack did not: the attacker logged in, and Wazuh showed nothing.

- The Linux log had the login. Wazuh's archive of all events did not. About 2 seconds of log lines were missing.
- The gap began at the account's **first login**. I repeated it: 3 of 3 first logins of new accounts were lost, 3 of 3 repeat logins arrived.
- Cause: Linux creates a new journal file at a user's first login. The Wazuh 4.14.8 agent then jumps to the newest entry and skips the unread ones. It is a known bug ([wazuh/wazuh#39621](https://github.com/wazuh/wazuh/issues/39621)), reported before I ran into it.
- Workaround: read logins from `/var/log/auth.log` and leave them out of the journal ([config](config/README.md)). After that, 3 of 3 first logins arrived.

An attacker who creates an account and logs in with it is exactly this case.

## 3. Rules

All rules are in [rules/soc_lab_rules.xml](rules/soc_lab_rules.xml).

| Rule | Level | Detects | Why the built-in rules are not enough | ATT&CK |
|---|---|---|---|---|
| 100110 | 10 | 10 wrong passwords in an hour from one address | 5763 needs 8 in 2 minutes | T1110.001 |
| 100111 | 10 | The same with unknown user names | 5712 needs 8 in 2 minutes | T1110.001 |
| 100112 | 14 | Login within an hour after a brute force | 40112 looks back 4 minutes | T1110.001, T1078 |
| 100120 | 10 | SSH key file added or changed | General "file changed" alert, level 5 or 7 | T1098.004 |
| 100121 | 12 | Administrator rights (sudo) file added or changed | General "file changed" alert, level 5 or 7 | T1548.003 |
| 100122 | 12 | `usermod` adds a user to an administrator group | No alert at all | T1098 |
| 100123 | 12 | `gpasswd` does the same | Level 5 for sudo, level 2 for docker | T1098 |
| 100200 | 12 | Windows Guest account enabled | General alert, level 8 | T1078.001 |

Rule 100200 checks the account's fixed number (`-501`) and not its name, so it also works on a French Windows ("Invité") or after renaming.

## 4. Live tests

24 December 2026, Wazuh 4.14.8, real logins between virtual machines in a closed network.

| Test | Result |
|---|---|
| Fast attack on a real account | 5763 at the 8th failure, address blocked 0.3 s later. The right password no longer got through |
| Fast attack with unknown names | 5712, address blocked |
| Slow attack (10 tries in 3 minutes), then login to a new account | 100110, then 100112 at level 14 |
| 10 wrong passwords from my own computer | Alert 5763, **not** blocked (allowlist) |
| SSH key added, sudo file added | 100120, 100121 |
| User added to sudo and docker | 100122, 100123 |
| Guest enabled, then enabled again as "Invité" | 100200 both times |
| Harmless changes: `known_hosts`, group `video`, an ordinary Windows user | None of my rules fired |
| Block expiry | Blocked at 18:54:04, unblocked at 19:04:04. A login after that raised 100112 |

Slow attacks raise an alert but no block, because a person who forgot a password can look the same.

In my lab the direct block is now switched off again: my [SOC Automation Pipeline](https://github.com/benalifathia08-source/SOC-Automation-Pipeline) asks an analyst first.

## 5. Run the tests

```bash
sudo bash scripts/install_rules.sh            # on a Wazuh 4.14 test server; restores the old rules if the check fails
sudo python3 tests/run_sequences.py           # 14 sequences, about 3 minutes (--fast: 11, a few seconds)
```

[tests/sequences.json](tests/sequences.json) lists the attacks and the expected rules. Three are negative tests, where one of my alerts would be wrong. GitHub installs the same Wazuh version and runs these tests at every change. File monitoring and Windows rules need real machines, so they are tested live only.

## 6. Lab

```mermaid
flowchart LR
  H["My computer<br/>192.168.145.1<br/>never blocked"]
  S["Wazuh server 4.14.8<br/>192.168.145.128"]
  L["Ubuntu 24.04<br/>192.168.145.20<br/>SSH target"]
  W["Windows 10<br/>192.168.145.130<br/>Guest account test"]
  A["Test attackers<br/>.66 .67 .68<br/>extra addresses of the server"]
  A -->|"password guessing"| L
  L -->|"logs"| S
  W -->|"logs"| S
  S -->|"block for 10 minutes"| L
  H -.->|"management"| S
```

The [first version](docs/first-version.md) has the original build, the screenshots, the dashboard and the triage notes.

## 7. Limits

- Few machines and no normal office traffic, so the false alarm rate in a real company is unknown.
- An attacker who changes address for every try stays below all of these limits.
- Restarting the agent lifts its blocks early. I saw this when automatic updates restarted it.
- After a brute force from an address, **every** login from it within the hour raises 100112, including a legitimate one behind the same address.
- The auth.log workaround protects login and sudo lines. Other journal lines can still be lost at a first login. I did not test newer agent versions.
- `/etc/sudoers` itself is only checked every 12 hours, `/etc/sudoers.d` in real time.

## 8. What I learned

1. A rule can work and still make the system worse. Test what it does to the other rules.
2. Do not stop testing at the first alert. Go on until the attacker is in.
3. Replayed logs prove the rule. Only a live attack proves that the log arrives.

## 9. Attribution

The lab began with the [MyDFIR Wazuh SOC Analyst Challenge](https://www.youtube.com/playlist?list=PLR6URv8tFDJE). The build steps come from the challenge. The rules above, the tests, the fault analysis and the write-up are my own work, tested only in my own lab. [MIT License](LICENSE).

---
**Author:** Fathia Ben Ali · [LinkedIn](https://www.linkedin.com/in/fathia-ben-ali) · [All projects](https://github.com/benalifathia08-source)
