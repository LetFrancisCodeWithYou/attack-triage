"""Log-ingest mode: turn raw, noisy logs into a compact evidence narrative.

Supported inputs (mixed in one file is fine):

* Windows Security / Sysmon events as JSON lines (``{"EventID": 1, ...}``),
  e.g. as exported by Winlogbeat or ``Get-WinEvent | ConvertTo-Json``.
* Linux syslog/auth.log lines (sshd, sudo, useradd, cron).
* Anything else is passed through as a raw line.

Why not just paste the logs into the prompt? Real logs are long and
repetitive: 400 failed logins are one behaviour, not 400. Normalising and
aggregating first keeps the prompt small, makes retrieval work per behaviour
(one line per behaviour), and leaves evidence quotes that point at a
specific normalised line the analyst can trace back.
"""

from __future__ import annotations

import json
import re
from collections import Counter, OrderedDict, defaultdict
from dataclasses import dataclass

SYSMON = {
    1: "Process created",
    3: "Network connection",
    7: "Image loaded",
    8: "Remote thread created",
    10: "Process accessed",
    11: "File created",
    12: "Registry object created/deleted",
    13: "Registry value set",
    22: "DNS query",
}
SECURITY = {
    1102: "Security audit log was cleared",
    4624: "Successful logon",
    4625: "Failed logon",
    4648: "Logon with explicit credentials",
    4672: "Special privileges assigned to new logon",
    4688: "Process created",
    4698: "Scheduled task created",
    4720: "User account created",
    4728: "Member added to security-enabled global group",
    4732: "Member added to security-enabled local group",
    7045: "Service installed",
}
LOGON_TYPES = {"2": "interactive", "3": "network", "4": "batch", "5": "service", "7": "unlock",
               "10": "remote interactive (RDP)"}


@dataclass
class Event:
    source: str  # "sysmon", "security", "auth", "raw"
    text: str  # normalised one-line description
    key: tuple | None = None  # aggregation key for repetitive events


def _base(path: str | None) -> str:
    return re.split(r"[\\/]", path or "")[-1] or (path or "")


def _windows_event(ev: dict) -> Event:
    eid = int(ev.get("EventID", ev.get("event_id", 0)))
    channel = str(ev.get("Channel", ev.get("channel", ""))).lower()
    g = lambda *ks: next((str(ev[k]) for k in ks if ev.get(k) not in (None, "")), "")  # noqa: E731
    is_sysmon = "sysmon" in channel or (eid in SYSMON and eid not in SECURITY)

    if is_sysmon:
        what = SYSMON.get(eid, f"Sysmon event {eid}")
        if eid == 1:
            return Event("sysmon", f"{what}: {g('CommandLine') or g('Image')} "
                         f"(image {_base(g('Image'))}, parent {_base(g('ParentImage'))}, user {g('User')})")
        if eid == 3:
            return Event("sysmon", f"{what}: {_base(g('Image'))} -> {g('DestinationIp')}:{g('DestinationPort')}"
                         f" {g('DestinationHostname')}".rstrip(),
                         key=("net", _base(g("Image")), g("DestinationIp"), g("DestinationPort")))
        if eid == 10:
            return Event("sysmon", f"{what}: {_base(g('SourceImage'))} opened {_base(g('TargetImage'))} "
                         f"with access {g('GrantedAccess')}")
        if eid == 11:
            return Event("sysmon", f"{what}: {g('TargetFilename')} by {_base(g('Image'))}",
                         key=("file", _base(g("Image")), _ext(g("TargetFilename"))))
        if eid in (12, 13):
            return Event("sysmon", f"{what}: {g('TargetObject')} = {g('Details')} by {_base(g('Image'))}")
        if eid == 22:
            return Event("sysmon", f"{what}: {_base(g('Image'))} resolved {g('QueryName')}",
                         key=("dns", _base(g("Image")), g("QueryName")))
        return Event("sysmon", f"{what}: {json.dumps(ev, sort_keys=True)[:300]}")

    what = SECURITY.get(eid, f"Windows event {eid}")
    if eid in (4624, 4625):
        lt = LOGON_TYPES.get(g("LogonType"), g("LogonType"))
        return Event("security", f"{what}: account {g('TargetUserName')} from {g('IpAddress') or g('WorkstationName')}"
                     f" (logon type {lt})", key=("logon", eid, g("IpAddress"), g("TargetUserName")))
    if eid == 4688:
        return Event("security", f"{what}: {g('CommandLine') or g('NewProcessName')} "
                     f"(parent {_base(g('ParentProcessName'))}, user {g('SubjectUserName')})")
    if eid == 4698:
        return Event("security", f"{what}: {g('TaskName')} by {g('SubjectUserName')} {g('TaskContent')[:200]}")
    if eid == 4720:
        return Event("security", f"{what}: {g('TargetUserName')} by {g('SubjectUserName')}")
    if eid in (4728, 4732):
        return Event("security", f"{what}: {g('MemberName') or g('MemberSid')} added to {g('TargetUserName')}"
                     f" by {g('SubjectUserName')}")
    if eid == 7045:
        return Event("security", f"{what}: name {g('ServiceName')}, path {g('ImagePath')}, "
                     f"start type {g('StartType')}, account {g('AccountName')}")
    if eid == 1102:
        return Event("security", f"{what} by {g('SubjectUserName')}")
    return Event("security", f"{what}: {json.dumps(ev, sort_keys=True)[:300]}")


def _ext(path: str) -> str:
    return path.rsplit(".", 1)[-1].lower() if "." in _base(path) else ""


_SYSLOG = re.compile(r"^(?P<ts>\w{3}\s+\d+\s[\d:]+|\d{4}-\d\d-\d\dT[\d:.]+\S*)\s+(?P<host>\S+)\s+"
                     r"(?P<prog>[\w\-/\.]+)(?:\[\d+\])?:\s*(?P<msg>.*)$")
_SSH_FAIL = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)")
_SSH_OK = re.compile(r"Accepted (?P<method>\w+) for (?P<user>\S+) from (?P<ip>\S+)")


def _syslog(line: str) -> Event | None:
    m = _SYSLOG.match(line)
    if not m:
        return None
    prog, msg = m["prog"], m["msg"].strip()
    if prog == "sshd":
        if f := _SSH_FAIL.search(msg):
            return Event("auth", f"SSH failed password for {f['user']} from {f['ip']}",
                         key=("sshfail", f["ip"], f["user"]))
        if a := _SSH_OK.search(msg):
            return Event("auth", f"SSH accepted {a['method']} login for {a['user']} from {a['ip']}")
    return Event("auth", f"{prog} on {m['host']}: {msg}")


def parse_line(line: str) -> Event | None:
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    if line.startswith("{"):
        try:
            return _windows_event(json.loads(line))
        except (json.JSONDecodeError, ValueError, TypeError):
            pass
    return _syslog(line) or Event("raw", line[:400])


def _is_failed_logon(e: Event) -> bool:
    return bool(e.key) and (e.key[0] == "sshfail" or (e.key[0] == "logon" and e.key[1] == 4625))


def summarise_logs(raw: str, max_lines: int = 120) -> str:
    """Parse, de-duplicate and aggregate logs into a compact narrative."""
    events = [e for e in (parse_line(l) for l in raw.splitlines()) if e]
    if not events:
        return ""

    lines: list[str] = []
    # 1) brute force / spraying patterns: group failures by source IP
    fails: dict[str, Counter] = defaultdict(Counter)
    for e in events:
        if _is_failed_logon(e):
            ip = e.key[1] if e.key[0] == "sshfail" else e.key[2]
            user = e.key[2] if e.key[0] == "sshfail" else e.key[3]
            fails[ip][user] += 1
    for ip, users in fails.items():
        total, distinct = sum(users.values()), len(users)
        pattern = ("many accounts, few attempts each (password spraying pattern)"
                   if distinct >= 5 and total / distinct <= 3 else
                   f"repeated attempts against {', '.join(u for u, _ in users.most_common(3))}")
        lines.append(f"Aggregated: {total} failed logins from {ip} across {distinct} account(s); {pattern}.")

    # 2) everything else, exact duplicates collapsed with a count
    counts: OrderedDict[str, int] = OrderedDict()
    by_key: dict[tuple, list[str]] = defaultdict(list)
    for e in events:
        if _is_failed_logon(e):
            continue
        if e.key and e.key[0] == "file":  # mass file writes: one line per (process, extension)
            by_key[e.key].append(e.text)
            continue
        counts[e.text] = counts.get(e.text, 0) + 1
    for key, texts in by_key.items():
        if len(texts) >= 10:
            lines.append(f"Aggregated: {len(texts)} files with extension .{key[2]} created by {key[1]}, "
                         f"e.g. {texts[0].split(': ', 1)[-1]}")
        else:
            for t in texts:
                counts[t] = counts.get(t, 0) + 1
    for text, n in counts.items():
        lines.append(text if n == 1 else f"{text} (x{n})")

    if len(lines) > max_lines:
        lines = lines[:max_lines] + [f"... {len(lines) - max_lines} more lines omitted"]
    return "\n".join(lines)


# --- retrieval query rewriting for log lines -------------------------------
# Normalised log lines share boilerplate ("Process created ... image ... parent
# ... user") that matches hundreds of ATT&CK descriptions equally badly. For the
# *retrieval query only* we drop that boilerplate and append a short gloss for
# well-known admin tools / flags, translating log vocabulary into ATT&CK
# vocabulary. The LLM still sees the untouched normalised lines.
_BOILERPLATE = re.compile(
    r"\b(process created|network connection|file created|registry value set|dns query|image|parent|user|"
    r"account|logon type|nt authority|system|corp|c:\\windows\\system32\\|c:\\program files\\)\b",
    re.IGNORECASE,
)
HINTS = {
    r"powershell": "PowerShell command interpreter",
    r"\s-(enc|encodedcommand|e)\s": "encoded obfuscated command",
    r"-w(indowstyle)? hidden": "hidden window",
    r"\.(docm|xlsm|doc)\b|winword|excel\.exe": "user opened malicious document file macro",
    r"certutil": "certutil download decode",
    r"-urlcache|curl |wget |downloadstring|webclient": "download ingress tool transfer remote file",
    r"-decode\b|base64 -d": "decode deobfuscate files",
    r"schtasks|scheduled task": "scheduled task persistence",
    r"crontab|\bcron\b": "cron scheduled job persistence",
    r"currentversion\\run": "registry run keys startup persistence",
    r"net(1)? user .*/add|user account created|useradd": "create local account",
    r"localgroup administrators|added to .*admin": "add account to privileged group account manipulation",
    r"wevtutil cl|audit log was cleared": "clear windows event logs",
    r"lsass": "LSASS memory credential dumping",
    r"comsvcs\.dll|rundll32": "rundll32 signed binary proxy execution",
    r"vssadmin.*delete shadows|recoveryenabled no|wbadmin delete": "inhibit system recovery delete shadow copies",
    r"aggregated: \d+ files with extension": "mass file encryption data encrypted for impact ransomware",
    r"admin\$|c\$|ipc\$": "SMB windows admin shares lateral movement",
    r"psexe(c|svc)|service installed": "service execution remote service creation",
    r"ssh accepted": "SSH remote services login",
    r"failed logins": "brute force password guessing",
    r"nltest|domain_trusts": "domain trust discovery",
    r"whoami": "system owner user discovery",
    r"net group|domain admins": "domain groups permission discovery",
    r"net user /domain": "domain account discovery",
    r"ipconfig|ifconfig": "system network configuration discovery",
    r"\|\s*(ba)?sh\b|/bin/bash -c": "unix shell command interpreter",
}


def retrieval_query(line: str) -> str:
    gloss = " ".join(v for k, v in HINTS.items() if re.search(k, line, re.IGNORECASE))
    return f"{_BOILERPLATE.sub(' ', line)} {gloss}".strip()
