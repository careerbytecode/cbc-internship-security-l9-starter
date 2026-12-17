"""Practice logs of the Security internship, Level 2 (CareerByteCode). Plain Python 3, nothing to install, offline.
Every set (1-20) is one practice company with one week of logs (1 to 7 March 2025): sign-ins to its servers (auth.log),
its web site (access.log) and a small table of where each IP address is (geo.csv). Somewhere in the week an attack
happened. You investigate it like a SOC analyst: find it, prove it, write the timeline and the report.
All IP addresses are from the documentation ranges (192.0.2.x, 198.51.100.x, 203.0.113.x) and private ranges: none is a
real attacker. Never run these checks on a system you do not own or have written permission to test."""
import datetime as _dt
import random
from urllib.parse import quote

COMPANIES = ["Anna Logistics", "Kaveri Foods", "Sri Ram Finance", "Lotus Health", "Nila Travels", "Green Valley Farms",
             "Vision Media", "Star Payments", "Ganga Textiles", "Pearl Insurance", "Orbit Telecom", "Sunrise Schools",
             "Bright Energy", "Royal Hotels", "Coral Pharma", "Summit Motors", "Lakeview Realty", "Maple Retail",
             "Horizon Airlines", "Unity Bank"]
CITIES = ["Chennai", "Madurai", "Bengaluru", "Coimbatore", "Pune", "Hyderabad", "Kochi", "Mumbai", "Delhi", "Jaipur",
          "Lucknow", "Kolkata", "Ahmedabad", "Mysuru", "Trichy", "Chandigarh", "Indore", "Goa", "Vizag", "Puducherry"]
USERS = ["arun", "priya", "karthik", "divya", "rahul", "meena", "suresh", "anita", "vijay", "lakshmi", "deploy", "backup"]
PAGES = ["/", "/about", "/products", "/contact", "/login", "/search?q=shoes", "/search?q=bags", "/cart", "/blog/1", "/blog/2"]
AGENTS = ["Mozilla/5.0 (Windows NT 10.0) Chrome/120", "Mozilla/5.0 (iPhone) Safari/17", "Mozilla/5.0 (Linux; Android 14) Chrome/120"]
START = _dt.datetime(2025, 3, 1)


def shop(s):
    """The practice company of set s (the name 'shop' keeps every internship's helper the same)."""
    s = max(1, min(20, int(s))); r = random.Random(3300 + s)
    return {"set": s, "biz": COMPANIES[s - 1], "city": CITIES[s - 1], "kind": "company under attack (practice logs)",
            "victim": r.choice(USERS[:10]), "brute_ip": f"203.0.113.{10 + s}", "spray_ip": f"198.51.100.{20 + s}",
            "web_ip": f"192.0.2.{30 + s}", "scan_ip": f"198.51.100.{120 + s}", "day": 2 + s % 4}


def _t(d, h, m, sec):
    return START + _dt.timedelta(days=d, hours=h, minutes=m, seconds=sec)


def _logs(s):
    A = shop(s); r = random.Random(4700 + 61 * s)
    staff = {u: f"10.0.{1 + i % 3}.{20 + i}" for i, u in enumerate(USERS)}
    auth, web = [], []
    for d in range(7):                                      # normal week: staff sign in, sometimes mistype once
        for u in USERS[:10]:
            if r.random() < 0.85:
                t = _t(d, r.randint(8, 10), r.randint(0, 59), r.randint(0, 59))
                if r.random() < 0.12:
                    auth.append((t, "Failed", u, staff[u]))
                    t += _dt.timedelta(seconds=r.randint(5, 40))
                auth.append((t, "Accepted", u, staff[u]))
        for u in ("deploy", "backup"):
            auth.append((_t(d, 2, 0, r.randint(0, 9)), "Accepted", u, staff[u]))
        for _ in range(r.randint(380, 460)):               # normal web visits
            t = _t(d, r.randint(0, 23), r.randint(0, 59), r.randint(0, 59))
            ip = f"10.{r.randint(1, 3)}.{r.randint(0, 9)}.{r.randint(2, 250)}" if r.random() < 0.2 else f"100.{64 + r.randint(0, 20)}.{r.randint(0, 255)}.{r.randint(2, 250)}"
            pg = r.choice(PAGES)
            web.append((t, ip, "GET", pg, 200 if r.random() > 0.03 else 404, r.randint(800, 9000), r.choice(AGENTS)))
    D = A["day"]
    # 1. password spraying: one IP, many users, 1-2 tries each (night of day D-1)
    t = _t(D - 1, 1, 10, 0)
    for u in USERS[:10]:
        for _ in range(2):
            t += _dt.timedelta(seconds=r.randint(20, 50)); auth.append((t, "Failed", u, A["spray_ip"]))
    # 2. brute force on ONE user, then success = account taken over (day D, 03:xx)
    t = _t(D, 3, 2, 0)
    for _ in range(40 + s % 7):
        t += _dt.timedelta(seconds=r.randint(2, 6)); auth.append((t, "Failed", A["victim"], A["brute_ip"]))
    t += _dt.timedelta(seconds=4); auth.append((t, "Accepted", A["victim"], A["brute_ip"]))
    takeover = t
    # 3. a scanner: many 404s fast (day D, 03:30)
    t = _t(D, 3, 30, 0)
    for p in ["/admin", "/.env", "/wp-login.php", "/phpmyadmin", "/backup.zip", "/.git/config", "/config.php", "/server-status",
              "/old", "/test", "/api/v1/users", "/debug"]:
        t += _dt.timedelta(seconds=1); web.append((t, A["scan_ip"], "GET", p, 404, 162, "sqlmap-like-scanner/1.0"))
    # 4. web attack from another IP: SQL injection and path traversal tries, one gets a 200 (day D, 04:xx)
    t = _t(D, 4, 15, 0)
    tries = ["/search?q=1' OR '1'='1", "/search?q=1 UNION SELECT user,pass FROM users--", "/products?id=5;DROP TABLE orders",
             "/download?file=../../etc/passwd", "/download?file=..%2f..%2fetc%2fshadow", "/search?q=<script>alert(1)</script>"]
    for i, p in enumerate(tries):
        t += _dt.timedelta(seconds=r.randint(10, 30))
        web.append((t, A["web_ip"], "GET", p, 200 if i == 1 else 403, 5120 if i == 1 else 210, "curl/8.5"))
    # 5. the taken-over account signs in from far away 40 minutes after its normal office sign-in (impossible travel)
    t = _t(D + 1, 9, 5, 0)
    auth.append((t, "Accepted", A["victim"], staff[A["victim"]]))
    auth.append((t + _dt.timedelta(minutes=40), "Accepted", A["victim"], A["brute_ip"]))
    auth.sort(); web.sort()
    return A, auth, web, takeover


def write(s, root="."):
    """Writes logs/auth.log, logs/access.log and logs/geo.csv of set s when they are missing. Returns the folder."""
    import os
    folder = os.path.join(root, "logs")
    if all(os.path.exists(os.path.join(folder, n)) for n in ("auth.log", "access.log", "geo.csv")):
        return folder
    os.makedirs(folder, exist_ok=True)
    A, auth, web, _ = _logs(s)
    with open(os.path.join(folder, "auth.log"), "w", encoding="utf-8", newline="\n") as f:
        for i, (t, res, u, ip) in enumerate(auth):
            f.write(f"{t:%b %d %H:%M:%S} srv01 sshd[{2000 + i}]: {res} password for {u} from {ip} port {40000 + i % 20000} ssh2\n")
    with open(os.path.join(folder, "access.log"), "w", encoding="utf-8", newline="\n") as f:
        for t, ip, m, p, code, size, ua in web:
            p = quote(p, safe="/?=&%;,.-_")   # a real web server log keeps the URL encoded: a space is %20, a quote is %27
            f.write(f'{ip} - - [{t:%d/%b/%Y:%H:%M:%S} +0530] "{m} {p} HTTP/1.1" {code} {size} "-" "{ua}"\n')
    geo = {A["brute_ip"]: "RO", A["spray_ip"]: "BR", A["web_ip"]: "US", A["scan_ip"]: "NL"}
    with open(os.path.join(folder, "geo.csv"), "w", encoding="utf-8", newline="\n") as f:
        f.write("ip_prefix,country\n10.,IN (office)\n100.,IN\n")
        for ip, c in geo.items():
            f.write(f"{ip},{c}\n")
    return folder
