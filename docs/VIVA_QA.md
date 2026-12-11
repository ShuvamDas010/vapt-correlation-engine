# Viva questions and answers

Short, honest answers. Say "future work" for anything not built.

## The project

**1. What does your project do?**
It joins two sources: a vulnerability scan (what is weak) and security logs (what is happening). When a weak machine also shows attack-like activity, it creates an incident with a risk score, an explanation and evidence.

**2. Why is combining them useful?**
A scan alone lists problems nobody can prioritise. Logs alone are noise. Together they show which weakness is actually being attacked.

**3. Why Rust?**
Memory safety without a garbage collector, strong typing, and errors handled with `Result`, so whole classes of bugs are caught at compile time. It also suits security tooling that parses untrusted input.

**4. Walk me through the data flow.**
Register an asset, run an Nmap scan, parse the XML, store ports, apply exposure rules to create findings. Separately, ingest a log, parse it into normalized events, store them. The correlation engine reads events and findings, applies rules, and writes incidents with evidence. Everything is exposed through a REST API.

## Scanner

**5. How do you run Nmap safely?**
The target is first parsed as a single IP address, so text like `-oN file` or `1.2.3.4; whoami` is rejected. Nmap is started without a shell, with a fixed list of safe options (connect scan, service detection, top 100 ports) and a timeout that kills the process.

**6. Which targets are allowed?**
Only registered assets with a private or loopback IP. Registering an asset is how the user declares authorization. Public addresses return 403, and this check runs again right before Nmap starts.

**7. Why `-sT` and not `-sS`?**
The connect scan works without administrator rights. It is also less stealthy, which is fine for an authorized lab.

**8. Why did you add `-Pn`?**
In my lab Nmap's host discovery wrongly reported the machine as down. `-Pn` skips discovery, but it makes Nmap treat every host as up. So I save the host as `up` only if some port answered open or closed, otherwise `unknown`.

**9. Can the scanner prove a service version?**
Not always. Each port stores the detection method and confidence. A guess from the port number alone (confidence 3 of 10) is shown as a guess.

## Findings and risk

**10. Why are findings only "potential"?**
An open port is exposure, not proof of a vulnerability. Our own rules can never attach a CVE or CVSS and can never say "confirmed". That would be claiming something we did not verify.

**11. Where would real CVEs come from?**
From a scanner that supplies them (OpenVAS, imported from a report). That is future work. The data model already supports CVE, CVSS and "confirmed", with validation: the CVE format is checked and severity must match the CVSS band.

**12. How is an asset's risk score calculated?**
Open findings only. Points per severity (critical 40, high 25, medium 10, low 3, info 1), potential findings count at 60 percent, multiplied by asset criticality (0.75 to 1.5), capped at 100. The response lists each finding's contribution.

## Correlation engine

**13. Explain your correlation rules.**
Rule 1: a successful login preceded by at least 5 failures from the same address within 10 minutes. Rule 2: such a burst with no success after it. Rule 3: failed logins, unknown users or web requests against an asset that already has open findings. Window, threshold and severity are stored in the database and can be changed by an admin.

**14. How is the incident risk score computed?**
Base points by rule severity (high 65), plus 10 for each factor: external source address, high intensity, privileged account, the account that logged in had failed just before, an open serious finding; 5 or 10 for a high or critical asset. 90 or more makes it critical. The explanation stores the full breakdown.

**15. How do you avoid duplicate incidents?**
Each incident has a unique dedup key (rule, asset, address and the triggering event). Running the engine again updates the existing incident instead of creating a new one. An analyst's status such as `resolved` is never overwritten.

**16. Why does an incident need evidence?**
So an analyst can see why it was raised. An incident without evidence is rejected. Each evidence row keeps a short summary, so the proof survives even if the original event is deleted.

**17. A failed-login burst followed by a success could trigger two rules. What happens?**
The "attempt" rule skips bursts already covered by the "success" rule, so you get one incident, not two. If the success rule is disabled, the attempt rule reports it.

## Logs

**18. Which log formats do you support?**
Linux auth logs (`sshd`, `sudo`), JSON events and application logs. All become one event model (time, source and destination IP, user, type, severity, description, raw line). Windows logs are future work.

**19. Old syslog lines have no year or timezone. How do you handle it?**
The parser gets the current time and a timezone offset. If the guessed date is more than a day in the future, it uses the previous year.

**20. What if someone sends a malicious log?**
Log text is untrusted. Control characters are removed, lengths are capped, IPs are validated, the upload is limited to 2 MB and 50,000 lines. A log cannot choose its own `source` name.

**21. What if the same log is sent twice?**
Each event has a fingerprint (SHA-256 of source, asset and raw line). A duplicate is counted but not stored.

## Security of the application

**22. How are passwords stored?**
Argon2id with a random salt per password. The database never holds the real password. A short password (under 12 characters) is rejected.

**23. How does login work?**
Correct credentials return a signed JWT valid for 8 hours. It is verified with a pinned algorithm (HS256) and a secret from the environment, never in the code.

**24. Why is the login error the same for a wrong username and a wrong password?**
So an attacker cannot learn which usernames exist. For unknown users a dummy hash is still computed so the response time does not reveal it either.

**25. How do you prevent SQL injection?**
Every query uses bound parameters (`$1`, `$2`) and never builds SQL from user text. The SQLx version I use even requires the query text to be a compile-time constant.

**26. What roles exist?**
`admin` and `analyst`. Only an admin can create users, change correlation rules or accept a risk.

**27. What are the security limits of the current version?**
No login rate limiting, no password change, tokens cannot be revoked before expiry, and role changes only take effect after the token expires.

## Engineering and testing

**28. How did you test it?**
300+ automated tests: unit tests for parsers, validation and scoring; database tests that run against isolated temporary databases; and API tests that call the real router (login required, 401 and 403 cases, bad input).

**29. What Rust concepts did you use?**
Ownership and borrowing (parsers return references to events), enums and `Result` for errors with `thiserror`, async with Tokio, `Arc` to share state, traits for Axum extractors, and `#[derive(Serialize)]` for JSON.

**30. Why PostgreSQL and migrations?**
Relational data with foreign keys and constraints (checks on severity, status, ports). Migrations make the schema reproducible. Constraints in the database are a second line of defence after the Rust validation.

## Honesty questions

**31. What did you not build?**
OpenVAS and ZAP integration, real CVE import, Windows logs, the React dashboard, HTML/PDF reports, login rate limiting. The API is complete enough to build a dashboard on top of it.

**32. What would you do next?**
Import OpenVAS reports for real CVEs, add a dashboard and reports from the existing API, add Windows event logs, rate limiting, and a per-asset incident timeline.

**33. What was the hardest part?**
Making the correlation honest: separating guesses from proof, avoiding double incidents, and making every score explainable.

## Five-minute demo script

1. `GET /api/v1/summary` to show the counts.
2. Show the asset and its scan result (open port, service, confidence).
3. Show the finding: `potential`, no CVE, with remediation advice.
4. Ingest the sample SSH log; show `stored` and `duplicates` on a second run.
5. Run the correlation engine; show the 2 incidents.
6. Open one incident: explanation, risk breakdown, evidence list.
7. Run the engine again: `created 0, updated 2` (deduplication).
8. Change an incident to `resolved`.