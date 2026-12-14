Microsoft 365 Identity Investigation

Investigating a password spray, MFA fatigue attack and cloud account takeover in Microsoft Entra ID / Microsoft 365 sign-in and audit logs, written up the way a SOC Tier 1 analyst would hand it to an incident response lead.

Dataset note: the logs in this repository are synthetic. They were generated for this exercise (with the help of an AI assistant, Claude) and modelled on the fields of real Entra sign-in and audit logs. The company, users and tenant are fictional, and every IP address comes from a reserved documentation range (198.51.100.x, 203.0.113.x, 192.0.2.x), so none of them points at a real system. This is not a real incident and no live Microsoft 365 tenant was investigated. The investigation, analysis and write-up are my own work.

Full report: report/M365_Identity_Investigation_Report.pdf

Scenario

An alert for unusual activity fires overnight at Northwind Lab, a fictional company with 11 accounts. Given 377 sign-in events and 13 audit events from 7 to 9 December 2026, I had to work out what happened, what is harmless, and what to do about it.

What I found

An attacker working from Amsterdam compromised a helpdesk account and used it to take over the tenant:

Time (UTC, 8 Dec)	What happened
02:10	Password spray: one IP, 10 accounts, scripted client (python-requests)
02:31	tunde.bello returns 50074 (MFA required), which means the password was already correct
02:41 to 02:58	Seven failed MFA prompts (500121): MFA fatigue
03:02	A prompt is approved and the attacker is in
03:07 to 03:17	Attacker adds their own phone as an MFA method, creates backdoor account svc-backup, makes it Global Administrator, and grants a mail-reading app tenant-wide consent
03:31	The "Require MFA for all users" Conditional Access policy is disabled
03:33	A Finance Lead's password is reset by the attacker's account
08:20	Impossible travel: sign-in from Bucharest 15 minutes after the real user signed in from Lagos
08:24	tunde.bello is promoted to Global Administrator

Verdict: confirmed account compromise with privilege escalation. Escalate to the incident response lead.

Suspicious-looking but harmless
Item	Verdict	Key evidence
svc-scanner, 144 failed logins	Benign (misconfiguration)	Printer user agent, fixed 15-minute schedule, usual IP, never a success
chidi.eze, 4 failed logins	Benign	Usual IP, then a self-service password reset in the audit log, then a successful login
ngozi.adebayo signing in from Ghana	Likely benign, verify	Same device type, MFA passed, normal hours, no audit changes. Confirm the trip with her manager
Evidence

Password spray: 19 failures from one IP across 10 accounts

Password spray

One "MFA required" result, then seven failed MFA prompts

MFA required and fatigue

Persistence actions in the audit log

Audit persistence

More screenshots (success after fatigue, actions by svc-backup, the timeline, triage and containment sheets) are in screenshots/.

Skills demonstrated
Reading Entra ID sign-in logs: result codes 0, 50126, 50074, 500121, authentication requirement, Conditional Access status, client app and user agent
Telling a password spray (one IP, many users) from a brute force (one user, many passwords)
Spotting MFA fatigue and understanding why a 50074 result matters
Reading audit logs for account creation, role assignment, MFA method changes, policy changes and OAuth app consent
Impossible-travel analysis and baselining normal behaviour from a user roster
Triage: separating real attacks from false positives with at least two pieces of evidence each
Building an incident timeline, a containment plan, detection rules and an ATT&CK mapping
Writing down limitations and open questions instead of overclaiming
Repository contents
m365-identity-investigation/
  README.md
  report/
    M365_Identity_Investigation_Report.pdf   full write-up (7 pages)
  data/
    SigninLogs.csv                           377 synthetic sign-in events
    AuditLogs.csv                            13 synthetic audit events
    Users.csv                                roster of 11 accounts (baseline)
  screenshots/                               evidence and worksheet screenshots
Reproduce the analysis
In a spreadsheet (what I used)
Open SigninLogs.csv and turn on filters (Data, then Filter).
Filter ResultType to one value at a time (0, 50126, 50074, 500121) and read the row count. This shows the shape of the data first: 202 successes, 167 wrong-password failures, 7 failed MFA prompts and 1 "MFA required".
Filter 50126 and untick svc-scanner in UserPrincipalName. This removes the noisy printer account so the 23 other failures stand out.
Filter 50074 and 500121, then filter to tunde.bello and sort by TimeGenerated to see what happened right after the failed prompts.
In AuditLogs.csv, filter InitiatedBy to tunde.bello, then svc-backup. Sign-in logs show access, audit logs show what the attacker changed.
In Python (pandas)
python
import pandas as pd

s = pd.read_csv("data/SigninLogs.csv")
print(s["ResultType"].value_counts())

read_csv loads the file into a table. value_counts() counts how often each result code appears. Expected: 0 = 202, 50126 = 167, 500121 = 7, 50074 = 1.

python
fails = s[s["ResultType"] == 50126]
print(fails.groupby("IPAddress")["UserPrincipalName"].nunique().sort_values(ascending=False))

The first line keeps only wrong-password failures. groupby("IPAddress") groups them by source IP, nunique() counts how many different users each IP tried, and sort_values(ascending=False) puts the biggest at the top. One IP hitting many users is the spray signature. Expected: 203.0.113.45 tried 10 different users, while 198.51.100.200 (the printer) and 198.51.100.31 (one user who forgot a password) tried 1 each.

python
a = pd.read_csv("data/AuditLogs.csv")
ops = ["Add member to role", "Update conditional access policy", "Consent to application"]
print(a[a["OperationName"].isin(ops)][["TimeGenerated", "OperationName", "InitiatedBy"]])

isin(ops) keeps only the high-risk operations, and the final list of column names prints just the three columns that matter. Expected: 4 rows, at 03:14, 03:17, 03:31 and 08:24 on 8 December.

Limitations and open questions
The data is synthetic. Real tenants contain far more noise, and attackers are rarely this tidy.
svc-backup's first two sign-ins (03:21 and 03:28) were already single-factor, before the MFA policy was disabled at 03:31. The logs do not explain this. In a real case I would ask the tenant owner whether the account was excluded from the policy or never had MFA registered. It may also be an artefact of how the synthetic data was generated.
There are no mailbox or file audit logs, so I cannot say whether any mail was actually read or taken.
No containment steps were performed. The containment plan is a plan, and every step is marked "Planned".
Author

John Segun
