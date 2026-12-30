# 🔐 Failed Login Detector (Python)

Attackers often guess passwords again and again until one works. This is called a **brute-force attack**, and it leaves a trail of failed logins in the log files. This command-line tool reads those logs and points out the addresses that look like an attack.

It works with **Linux SSH logs** and **Windows login events**, and needs only Python (no extra packages).

![The detector reading the sample Linux log and printing five alerts](screenshot.png)

## What it finds

| Alert | Level | Meaning |
|---|---|---|
| Login after failures | HIGH | A login worked right after 5 or more failures from the same address. The password may have been guessed. |
| Password spray | MEDIUM | One address failed on 5 or more different usernames. |
| Brute force | MEDIUM | One address had 5 or more failed logins within 10 minutes. |

## How to run it
You need Python 3.11 or newer. Open a terminal in this folder.

```bash
# Try the made-up sample logs
python detect_failed_logins.py samples/auth.log
python detect_failed_logins.py samples/windows-logins.csv

# Be stricter: alert at 3 failures within 30 minutes
python detect_failed_logins.py samples/auth.log --failures 3 --minutes 30

# Print JSON, for use in other tools
python detect_failed_logins.py samples/auth.log --json
```

The exit code is `0` for no alerts, `1` for alerts found and `2` for a file that could not be read.

### Use it on your own Windows PC
Open PowerShell as administrator. The first script only reads the Security log.

```powershell
.\Export-LoginEvents.ps1 -Hours 24 -OutputPath .\my-logins.csv
python detect_failed_logins.py my-logins.csv
```

### Use it on Linux
On Ubuntu and Debian the log is usually `/var/log/auth.log`, and reading it needs admin rights.

> ⚠️ Only check systems you own or have permission to check. Real logs contain usernames and addresses, so do not upload them. The `.gitignore` file here blocks new log and CSV files outside `samples/`.

## How it works
1. **Read:** each log line is turned into the same simple record: time, address, username, and success or failure.
2. **Group:** records are grouped by address and sorted by time.
3. **Check:** a 10-minute "sliding window" moves through each group and counts the failures inside it.
4. **Report:** alerts are printed with the most serious first.

Two safety details in the code:
- An attacker can type a fake address **inside the username** to blame someone else. The tool uses only the address written by the server.
- An attacker can put hidden control characters in a username. The tool removes them before printing.

## Run the tests
```bash
python -m unittest
```

## Limits
- It misses **slow attacks** (one guess every few minutes) and attacks spread over **many addresses**.
- Several people behind one office address can look like one attacker. A person who forgets their password can also cause an alert. Every alert needs a human check.
- It skips Windows events that have no address recorded.
- It reads files when you run it. It does not watch live or block anyone.

## Questions to be ready for
- **Why is a login after failures more serious?** Failures alone mean someone is trying. A success after them may mean they got in.
- **What would you do with a HIGH alert?** Ask the user if it was them. If not, disable the account or reset the password, end its sessions, block the address, and check what the account did.
- **How do you stop these attacks?** Multi-factor login, account lockout or rate limits, SSH keys instead of passwords, and no remote login open to the whole internet.
- **What are Windows events 4625 and 4624?** 4625 is a failed login and 4624 is a successful one.
- **Which MITRE ATT&CK technique is this?** T1110, Brute Force. Password spraying is T1110.003.

## Tools used
Python (standard library only) · unittest · PowerShell · Windows Security log · Linux auth.log

*All sample logs are made up. The addresses are reserved for documentation and belong to nobody.*
