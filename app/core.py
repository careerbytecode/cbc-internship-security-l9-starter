"""The core of the sign-in guard: what normal looks like, learned from last week's auth log of your company (your Level 2
investigation, in plain Python). Defence only: it judges sign-ins to YOUR practice systems. No web code here."""
import ipaddress
import random
from collections import Counter, defaultdict

import incident_data as DD

from app.my_set import SET   # Day 1 writes app/my_set.py with your set number;      # your set number: the company the guard learns from
TITLE = "Sign-in guard"
FIELDS = {"user": {"type": "choice", "choices": DD.USERS}, "ip": {"type": "str", "max_len": 45},
          "hour": {"type": "int", "min": 0, "max": 23}, "failed_last_hour": {"type": "int", "min": 0, "max": 500}}
_M = {}            # what was learned, made once per run


def model():
    """Block list = every IP with 10+ failed tries in the week. Normal = the IPs and hours of each user's good sign-ins
    from IPs NOT on the block list (so the attacker's sign-in never becomes 'normal')."""
    if _M:
        return _M
    A, auth, web, _ = DD._logs(SET)
    fails = Counter(ip for t, res, u, ip in auth if res == "Failed")
    block = {ip for ip, n in fails.items() if n >= 10}
    ips, hours = defaultdict(set), defaultdict(set)
    for t, res, u, ip in auth:
        if res == "Accepted" and ip not in block:
            ips[u].add(ip); hours[u].add(t.hour)
    _M.update(block=block, ips=ips, hours=hours, lines=len(auth))
    return _M


def _ip_ok(text):
    try:
        ipaddress.ip_address(text); return True
    except ValueError:
        return False


def predict(x):
    """x = user, ip, hour, failed_last_hour. Returns label, score (risk 0-100) and every reason that added risk."""
    m = model(); pts, why = 0, []
    if x["ip"] in m["block"]:
        pts += 60; why.append("IP is on the block list (10+ failed tries last week)")
    if not _ip_ok(x["ip"]):
        pts += 30; why.append("not a valid IP address")
    elif x["ip"] not in m["ips"][x["user"]]:
        pts += 25; why.append(f"{x['user']} never signed in from this IP")
        if not x["ip"].startswith("10."):
            pts += 10; why.append("outside the office network")
    usual = m["hours"][x["user"]]
    if usual and min(abs(x["hour"] - h) for h in usual) > 1:
        pts += 20; why.append(f"unusual hour for {x['user']} ({x['hour']}:00)")
    if x["failed_last_hour"] >= 10:
        pts += 40; why.append(f"{x['failed_last_hour']} failed tries in the last hour")
    elif x["failed_last_hour"] >= 3:
        pts += 15; why.append(f"{x['failed_last_hour']} failed tries in the last hour")
    label = "block" if pts >= 60 else "check 2FA" if pts >= 30 else "allow"
    return {"label": label, "score": min(100, pts), "why": why or ["looks like this user's normal sign-in"]}


def sample(s, k):
    """A sign-in for set s: mostly normal staff sign-ins, some from the attackers of the practice week."""
    A = DD.shop(s); r = random.Random(6200 + 13 * s + k); i = r.randrange(len(DD.USERS)); u = DD.USERS[i]
    kind = k % 4
    if kind == 3:
        return {"user": A["victim"], "ip": A["brute_ip"], "hour": 3, "failed_last_hour": 40 + s % 7}
    if kind == 2:
        return {"user": u, "ip": f"100.{64 + r.randint(0, 20)}.{r.randint(0, 255)}.{r.randint(2, 250)}", "hour": r.randint(8, 11), "failed_last_hour": r.randint(0, 4)}
    return {"user": u, "ip": f"10.0.{1 + i % 3}.{20 + i}", "hour": 2 if u in ("deploy", "backup") else r.randint(8, 10), "failed_last_hour": r.randint(0, 1)}


_A = DD.shop(SET)
CASES = [   # 8 sign-ins a senior analyst checked: 4 normal staff sign-ins, 4 attacks of the practice week
    ({"user": "arun", "ip": "10.0.1.20", "hour": 9, "failed_last_hour": 0}, "allow"),
    ({"user": "priya", "ip": "10.0.2.21", "hour": 9, "failed_last_hour": 1}, "allow"),
    ({"user": "karthik", "ip": "10.0.3.22", "hour": 9, "failed_last_hour": 0}, "allow"),
    ({"user": "deploy", "ip": "10.0.2.30", "hour": 2, "failed_last_hour": 0}, "allow"),
    ({"user": _A["victim"], "ip": _A["brute_ip"], "hour": 3, "failed_last_hour": 40}, "block"),
    ({"user": "divya", "ip": _A["spray_ip"], "hour": 1, "failed_last_hour": 2}, "block"),
    ({"user": "arun", "ip": "203.0.113.250", "hour": 3, "failed_last_hour": 25}, "block"),
    ({"user": "meena", "ip": "198.51.100.200", "hour": 23, "failed_last_hour": 12}, "block"),
]
