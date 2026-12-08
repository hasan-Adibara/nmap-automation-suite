# Nmap Automation Suite

Staged Nmap scanning with service-aware follow-up: the scan discipline I use on engagements to get complete, evidence-ready results without melting the network. The suite exists because the difference between a scan and an assessment artifact is staging, evidence capture, and restraint, and because "I ran nmap -A -T4 on the whole range" is a sentence that has ended change approvals.

## Staging model

Stage one is discovery: fast host discovery with multiple probe types (ICMP, TCP 443 and 80, ARP on the local segment), and the results record dead versus filtered distinctly, because that difference matters later: a filtered host is a question (what is filtering it) and a dead host is an answer. Stage two splits top-ports TCP and UDP into separate scans with separate timing profiles, because they have different pain profiles and different patience budgets. UDP gets the shortlist that matters: 53, 123, 161, 500, 5060 and their peers; full UDP is a time investment you schedule deliberately, not a default. Stage three is service-aware depth: version detection and script selection per discovered service, never blanket script invocation, which is how you crash a fragile device; printers, OT devices, and legacy appliances get excluded from depth scans unless explicitly authorized, and the exclusion list is in config rather than in the operator's memory. Stage four is evidence capture: structured output per host with timestamps, stored so the report can quote the exact command and result months later.

## Follow-up logic

After service detection, the suite emits a next-scan plan: what to test per service class. Scanning is a conversation with the network; each result changes the next question, and the plan makes that reasoning explicit and reviewable. A discovered SNMP service produces the SNMP-specific follow-ups from the SNMP deployment guide; a discovered web service produces the content-discovery handoff to the recon pipeline. The suite is deliberately a coordinator rather than a monolith: the specialist tools stay specialist, and the suite's value is the sequencing and the evidence discipline around them.

## Safety controls

Rate caps and timing templates are enforced by config, not by operator memory, because the fourteenth hour of a long day is when -T4 happens. Scope enforcement is integrated: targets are checked against authorized ranges before every stage, not once at startup, since scope corrections mid-engagement must propagate everywhere. The fragile-target flag list ships with the suite and grows per engagement: each assessment teaches which devices on which networks do not tolerate depth scanning, and recording that is how the next engagement inherits the lesson.

## Output

XML plus markdown per host. The markdown is report-ready evidence with the exact commands preserved, because a finding without its command lineage is a finding a reviewer cannot defend, and the reviewer who eventually asks is often the client's auditor. The XML is for the machine layer: diffing between engagements, feeding the follow-up logic, and cross-referencing with the recon database.

## Scope and authorization

Run only against ranges in your written scope, with the stage model tuned to the change windows the target's operations team agreed to. UDP and depth stages in particular belong inside agreed windows on production networks, and the suite's config records what ran when, which is the evidence trail that keeps scan-heavy engagements welcome back.