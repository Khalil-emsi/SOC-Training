"""Background noise: the benign activity of a normal working day.

Each :class:`NoiseSource` emits events at a base rate (events per minute at peak) shaped
by a daily curve in the company's timezone: office activity peaks mid-morning and
mid-afternoon and almost stops at night and on weekends; internet-facing traffic follows a
milder curve; scanners and cron jobs don't care what time it is.

Some noise deliberately resembles attacks. The analyst has to tell them apart:

- internet SSH scanners hitting the exposed web server (but at a trickle, not 400/min);
- the CI runner logging in as ``deploy`` (but from the known runner IP, with a key);
- users mistyping their password (once, then succeeding);
- the large transfers that run at a fixed time every day (the backup at 02:00, for one);
- staff signing in to their email from home, sorting it with rules and connecting apps to it.
"""

from __future__ import annotations

import math
import random
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime, time, timedelta
from zoneinfo import ZoneInfo

from app.assets.addresses import random_public_ip
from app.assets.inventory import Host, Inventory, User
from app.logs.ecs import Doc
from app.logs.templates import EventContext, render

Curve = Callable[[datetime], float]
"""Activity multiplier (0-1) at a given local time."""

# Hourly office activity, 00:00-23:00 local time.
OFFICE_HOURLY = [
    0.03, 0.03, 0.03, 0.03, 0.03, 0.05, 0.08, 0.2,
    0.6, 1.0, 1.0, 0.95, 0.55, 0.75, 1.0, 1.0,
    0.9, 0.6, 0.3, 0.12, 0.08, 0.05, 0.04, 0.03,
]  # fmt: skip
WEEKEND_FACTOR = 0.08


def office_curve(local: datetime) -> float:
    factor = OFFICE_HOURLY[local.hour]
    return factor * WEEKEND_FACTOR if local.weekday() >= 5 else factor


def public_curve(local: datetime) -> float:
    """Website traffic: 0.35 at 04:00, 1.0 at 16:00."""
    return 0.675 - 0.325 * math.cos((local.hour + local.minute / 60 - 4) / 24 * 2 * math.pi)


def flat_curve(local: datetime) -> float:
    return 1.0


# ---------------------------------------------------------------------- reference data

COMMON_DOMAINS = [
    "outlook.office365.com", "login.microsoftonline.com", "teams.microsoft.com",
    "www.google.com", "github.com", "api.github.com", "slack.com", "www.linkedin.com",
    "update.googleapis.com", "ctldl.windowsupdate.com", "zoom.us", "www.wikipedia.org",
    "crm.saas-vendor.example", "intranet.halcyon.example", "www.halcyon.example",
]  # fmt: skip

WORKSTATION_PROCESSES = [
    r'"C:\Program Files\Google\Chrome\Application\chrome.exe"',
    r'"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE"',
    r'"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE" /dde',
    r'"C:\Users\Public\AppData\Local\Microsoft\Teams\current\Teams.exe"',
    r"C:\Windows\System32\notepad.exe",
    r"C:\Windows\System32\svchost.exe -k netsvcs -p",
    r"C:\Windows\System32\taskhostw.exe",
]

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) "
    "Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
]

WEB_PATHS = [
    ("/", 200), ("/offers/fibre", 200), ("/offers/mobile", 200), ("/support", 200),
    ("/support/faq", 200), ("/contact", 200), ("/static/css/main.css", 200),
    ("/static/js/app.js", 200), ("/favicon.ico", 200), ("/coverage-map", 200),
    ("/account/login", 200), ("/robots.txt", 200), ("/old-promo", 404), ("/", 304),
]  # fmt: skip

ADMIN_COMMANDS = [
    "sudo systemctl status nginx", "sudo journalctl -u nginx --since today", "df -h",
    "sudo apt list --upgradable", "top -b -n 1", "sudo tail -n 50 /var/log/syslog",
]  # fmt: skip

SERVER_CRON = [
    ("root", "/usr/lib/sysstat/debian-sa1 1 1"),
    ("root", "test -x /usr/sbin/anacron || run-parts --report /etc/cron.hourly"),
    ("svc_monitoring", "/opt/monitoring/bin/collect --push"),
]


def poisson(rng: random.Random, lam: float) -> int:
    """Poisson-distributed count (Knuth for small means, normal approximation above)."""
    if lam <= 0:
        return 0
    if lam > 50:
        return max(0, round(rng.gauss(lam, math.sqrt(lam))))
    limit, k, p = math.exp(-lam), 0, 1.0
    while True:
        p *= rng.random()
        if p <= limit:
            return k
        k += 1


EXTERNAL_EMAILS = [
    ("news@telecom-weekly.example", "This week in telecom", "https://telecom-weekly.example/latest"),
    ("noreply@crm.saas-vendor.example", "Your daily sales summary", "https://crm.saas-vendor.example/"),
    ("orders@office-supplies.example", "Your order is on its way", None),
    ("accounts@tower-rentals.example", "Monthly statement", None),
    ("events@network-forum.example", "Your ticket for the Network Forum", "https://network-forum.example/ticket"),
    ("j.weber@fibre-partner.example", "Re: planning for next week", None),
]  # fmt: skip
INTERNAL_SUBJECTS = [
    "Minutes of this morning", "Re: quick question", "Holiday planning", "Numbers for the meeting",
    "Re: customer visit on Thursday", "New version of the presentation", "Lunch?",
]  # fmt: skip
MAILBOX_RULES = [
    ("Newsletters", "move emails from news@telecom-weekly.example to the folder Reading"),
    ("Orders", "move emails from orders@office-supplies.example to the folder Orders"),
]
MAILBOX_APPS = ["Calendar Sync", "Meeting Notes"]


# ---------------------------------------------------------------------- sources

Emitter = Callable[["NoiseGenerator", datetime], list[Doc]]


@dataclass(frozen=True)
class NoiseSource:
    name: str
    per_minute: float
    curve: Curve
    emit: Emitter


@dataclass(frozen=True)
class DailyJob:
    """Something that happens at the same local time every day."""

    name: str
    at: time
    emit: Emitter


class NoiseGenerator:
    def __init__(self, inventory: Inventory, rng: random.Random | None = None) -> None:
        self.inventory = inventory
        self.rng = rng or random.Random()
        self.tz = ZoneInfo(inventory.company.timezone)
        self.people = [u for u in inventory.users if not u.service_account]
        self.workstations = [h for h in inventory.hosts if h.role == "workstation" and h.owner]
        self.linux_servers = [
            h for h in inventory.hosts if h.os.startswith("ubuntu") and h.role != "workstation"
        ]
        self.web_servers = [h for h in inventory.hosts if h.role == "public-website"]
        self.ssh_exposed = [h for h in self.linux_servers if h.internet_facing]
        self.admins = [u for u in inventory.users if u.privileged and not u.service_account]
        self.external = {e.name: e for e in inventory.known_external}
        self.ci_runner_ip = self.known_ip("ci-runner")
        # Everybody has the same internet connection at home every day.
        self.home_ips = {
            u.username: random_public_ip(random.Random(u.username)) for u in self.people
        }
        self.sources = default_sources()
        self.daily_jobs = default_daily_jobs()

    # ------------------------------------------------------------------ generation

    def generate(self, start: datetime, end: datetime) -> list[Doc]:
        """Noise for ``[start, end)``.

        Every sequence *starts* inside the window; multi-event sequences (a typo then the
        successful logon, the 40-minute backup transfer) may run past ``end``.
        """
        docs: list[Doc] = []
        for chunk_start, chunk_end in _chunks(start, end, timedelta(minutes=5)):
            minutes = (chunk_end - chunk_start).total_seconds() / 60
            local_mid = (chunk_start + (chunk_end - chunk_start) / 2).astimezone(self.tz)
            for source in self.sources:
                count = poisson(self.rng, source.per_minute * minutes * source.curve(local_mid))
                for _ in range(count):
                    docs += source.emit(self, self._random_time(chunk_start, chunk_end))
        for job in self.daily_jobs:
            for when in self._daily_occurrences(job.at, start, end):
                docs += job.emit(self, when)
        return docs

    def _random_time(self, start: datetime, end: datetime) -> datetime:
        return start + (end - start) * self.rng.random()

    def _daily_occurrences(self, at: time, start: datetime, end: datetime) -> Iterator[datetime]:
        day = start.astimezone(self.tz).date() - timedelta(days=1)
        last = end.astimezone(self.tz).date()
        while day <= last:
            when = datetime.combine(day, at, tzinfo=self.tz)
            if start <= when < end:
                yield when
            day += timedelta(days=1)

    # ------------------------------------------------------------------ helpers for emitters

    def event(self, template: str, at: datetime, **variables: str) -> Doc:
        return render(template, EventContext(at, self.inventory, self.rng, variables))

    def known_ip(self, name: str) -> str:
        return str(self.external[name].address)

    def message_id(self) -> str:
        return f"m-{self.rng.randint(10_000, 99_999)}-{self.rng.randrange(16**4):04x}"

    def whereabouts(self, user: User) -> str:
        """The address somebody appears from: mostly the office, sometimes home."""
        home = self.rng.random() < 0.25
        return self.home_ips[user.username] if home else self.known_ip("office-internet")

    def pick_user_with_workstation(self) -> tuple[User, Host]:
        ws = self.rng.choice(self.workstations)
        assert ws.owner is not None
        return self.inventory.user(ws.owner), ws


def _chunks(start: datetime, end: datetime, size: timedelta) -> Iterator[tuple[datetime, datetime]]:
    cursor = start
    while cursor < end:
        nxt = min(cursor + size, end)
        yield cursor, nxt
        cursor = nxt


# ---------------------------------------------------------------------- emitters


def workstation_logon(g: NoiseGenerator, at: datetime) -> list[Doc]:
    user, ws = g.pick_user_with_workstation()
    logon_type = g.rng.choice(["2", "7", "7", "11"])
    return [
        g.event("win_logon_success", at, host=ws.name, user=user.username, logon_type=logon_type)
    ]


def password_typo(g: NoiseGenerator, at: datetime) -> list[Doc]:
    """A failed logon followed by a success a few seconds later."""
    user, ws = g.pick_user_with_workstation()
    later = at + timedelta(seconds=g.rng.randint(4, 25))
    return [
        g.event("win_logon_failed", at, host=ws.name, user=user.username, logon_type="2"),
        g.event("win_logon_success", later, host=ws.name, user=user.username, logon_type="2"),
    ]


def file_share_access(g: NoiseGenerator, at: datetime) -> list[Doc]:
    user, ws = g.pick_user_with_workstation()
    return [
        g.event(
            "win_logon_success",
            at,
            host="srv-file-01",
            user=user.username,
            logon_type="3",
            src_ip=str(ws.ip),
        )
    ]


def workstation_process(g: NoiseGenerator, at: datetime) -> list[Doc]:
    user, ws = g.pick_user_with_workstation()
    if ws.os.startswith("windows"):
        command = g.rng.choice(WORKSTATION_PROCESSES)
        return [
            g.event(
                "win_process_created", at, host=ws.name, user=user.username, command_line=command
            )
        ]
    return [
        g.event(
            "process_start",
            at,
            host=ws.name,
            user=user.username,
            command_line=g.rng.choice(["git status", "code .", "python3 -m pytest"]),
        )
    ]


def dns_lookup(g: NoiseGenerator, at: datetime) -> list[Doc]:
    client = g.rng.choice(g.workstations + g.linux_servers)
    query = g.rng.choice(COMMON_DOMAINS)
    if g.rng.random() < 0.03:  # typos and dead links
        return [g.event("dns_query", at, host=client.name, query=f"wwww.{query}")]
    return [g.event("dns_query", at, host=client.name, query=query, answer=random_public_ip(g.rng))]


def outbound_web(g: NoiseGenerator, at: datetime) -> list[Doc]:
    _, ws = g.pick_user_with_workstation()
    return [
        g.event(
            "network_flow",
            at,
            src_host=ws.name,
            dst_ip=random_public_ip(g.rng),
            dst_port=g.rng.choice(["443", "443", "443", "80"]),
        )
    ]


def website_visit(g: NoiseGenerator, at: datetime) -> list[Doc]:
    server = g.rng.choice(g.web_servers)
    path, status = g.rng.choice(WEB_PATHS)
    return [
        g.event(
            "http_access",
            at,
            host=server.name,
            src_ip=random_public_ip(g.rng),
            url=path,
            status=str(status),
            user_agent=g.rng.choice(USER_AGENTS),
        )
    ]


def internet_ssh_scan(g: NoiseGenerator, at: datetime) -> list[Doc]:
    """Opportunistic scanners: a handful of attempts, then they move on."""
    src = random_public_ip(g.rng)
    host = g.rng.choice(g.ssh_exposed).name
    return [
        g.event(
            "ssh_auth_failed",
            at + timedelta(seconds=i * g.rng.uniform(1, 4)),
            host=host,
            src_ip=src,
        )
        for i in range(g.rng.randint(1, 6))
    ]


def admin_ssh(g: NoiseGenerator, at: datetime) -> list[Doc]:
    admin = g.rng.choice(g.admins)
    server = g.rng.choice(g.linux_servers)
    jump = str(g.inventory.host("srv-jump-01").ip)
    later = at + timedelta(seconds=g.rng.randint(5, 120))
    return [
        g.event(
            "ssh_auth_success",
            at,
            host=server.name,
            user=admin.username,
            src_ip=jump,
            method="publickey",
        ),
        g.event(
            "process_start",
            later,
            host=server.name,
            user=admin.username,
            command_line=g.rng.choice(ADMIN_COMMANDS),
        ),
    ]


def ci_deploy(g: NoiseGenerator, at: datetime) -> list[Doc]:
    """The CI pipeline deploying the website: legitimate 'deploy' logins."""
    docs = []
    for server in g.web_servers:
        docs += [
            g.event(
                "ssh_auth_success",
                at,
                host=server.name,
                user="deploy",
                src_ip=g.ci_runner_ip,
                method="publickey",
            ),
            g.event(
                "process_start",
                at + timedelta(seconds=3),
                host=server.name,
                user="deploy",
                command_line="git -C /srv/www pull --ff-only",
            ),
            g.event(
                "process_start",
                at + timedelta(seconds=9),
                host=server.name,
                user="deploy",
                command_line="sudo systemctl reload nginx",
            ),
        ]
        at += timedelta(seconds=g.rng.randint(20, 60))
    return docs


def server_cron(g: NoiseGenerator, at: datetime) -> list[Doc]:
    server = g.rng.choice(g.linux_servers)
    user, command = g.rng.choice(SERVER_CRON)
    return [g.event("cron_job_run", at, host=server.name, user=user, command_line=command)]


def supplier_ssh(g: NoiseGenerator, at: datetime) -> list[Doc]:
    """Partners and suppliers logging in to the machine that is open to them."""
    host, user, origin, command = g.rng.choice(
        [
            ("srv-sftp-01", "svc_transfer", "partner-hub", "/usr/lib/openssh/sftp-server"),
            ("srv-help-01", "ext_helpdesk", "helpdesk-supplier", "sudo systemctl status helpdesk"),
        ]
    )
    return [
        g.event(
            "ssh_auth_success",
            at,
            host=host,
            user=user,
            src_ip=g.known_ip(origin),
            method="publickey",
        ),
        g.event(
            "process_start",
            at + timedelta(seconds=g.rng.randint(1, 20)),
            host=host,
            user=user,
            command_line=command,
        ),
    ]


def external_email(g: NoiseGenerator, at: datetime) -> list[Doc]:
    sender, subject, url = g.rng.choice(EXTERNAL_EMAILS)
    recipients = g.rng.sample(g.people, g.rng.choice([1, 1, 1, 2, 4]))
    link = {"url": url} if url else {}
    return [
        g.event(
            "email_delivered",
            at,
            sender=sender,
            recipients=",".join(u.username for u in recipients),
            subject=subject,
            message_id=g.message_id(),
            **link,
        )
    ]


def internal_email(g: NoiseGenerator, at: datetime) -> list[Doc]:
    sender, *recipients = g.rng.sample(g.people, g.rng.choice([2, 2, 2, 3, 4]))
    return [
        g.event(
            "email_delivered",
            at,
            from_user=sender.username,
            recipients=",".join(u.username for u in recipients),
            subject=g.rng.choice(INTERNAL_SUBJECTS),
            message_id=g.message_id(),
        )
    ]


def cloud_signin(g: NoiseGenerator, at: datetime) -> list[Doc]:
    """Sometimes the password is wrong the first time."""
    user = g.rng.choice(g.people)
    common = {
        "user": user.username,
        "src_ip": g.whereabouts(user),
        "app": g.rng.choice(["Webmail", "Outlook", "Outlook"]),
    }
    later = at + timedelta(seconds=g.rng.randint(5, 30))
    failed = [g.event("cloud_signin", at, outcome="failure", **common)]
    return [*(failed if g.rng.random() < 0.08 else []), g.event("cloud_signin", later, **common)]


def mailbox_read(g: NoiseGenerator, at: datetime) -> list[Doc]:
    user = g.rng.choice(g.people)
    return [
        g.event("mailbox_read", at, user=user.username, src_ip=g.whereabouts(user), app="Outlook")
    ]


def mailbox_settings(g: NoiseGenerator, at: datetime) -> list[Doc]:
    """Harmless rules and apps, as an attacker's are judged against these."""
    user = g.rng.choice(g.people)
    common = {"user": user.username, "src_ip": g.whereabouts(user)}
    if g.rng.random() < 0.5:
        name, rule = g.rng.choice(MAILBOX_RULES)
        return [g.event("mailbox_rule_created", at, name=name, rule=rule, **common)]
    return [g.event("app_connected", at, app=g.rng.choice(MAILBOX_APPS), **common)]


def daily_transfer(host: str, user: str, command: str, destination: str) -> Emitter:
    """A job that sends a lot of data out of the company at the same time every day.

    This is what the false positives about such a job are compared with.
    """

    def emit(g: NoiseGenerator, at: datetime) -> list[Doc]:
        target = g.external[destination]
        docs = [
            g.event("cron_job_run", at, host=host, user=user, command_line=command),
            g.event(
                "dns_query",
                at + timedelta(seconds=1),
                host=host,
                query=target.domain,
                answer=str(target.address),
            ),
        ]
        for i in range(40):  # ~40 minutes of transfer, 0.5-0.9 GB per flow record
            docs.append(
                g.event(
                    "network_flow",
                    at + timedelta(minutes=i, seconds=g.rng.randint(0, 59)),
                    src_host=host,
                    dst_ip=str(target.address),
                    dst_port="443",
                    dst_domain=target.domain,
                    bytes=str(g.rng.randint(500_000_000, 900_000_000)),
                )
            )
        return docs

    return emit


def default_sources() -> list[NoiseSource]:
    return [
        NoiseSource("workstation_logon", 1.5, office_curve, workstation_logon),
        NoiseSource("password_typo", 0.15, office_curve, password_typo),
        NoiseSource("file_share_access", 2.0, office_curve, file_share_access),
        NoiseSource("workstation_process", 3.0, office_curve, workstation_process),
        NoiseSource("dns_lookup", 12.0, office_curve, dns_lookup),
        NoiseSource("outbound_web", 10.0, office_curve, outbound_web),
        NoiseSource("website_visit", 15.0, public_curve, website_visit),
        NoiseSource("internet_ssh_scan", 0.6, flat_curve, internet_ssh_scan),
        NoiseSource("admin_ssh", 0.25, office_curve, admin_ssh),
        NoiseSource("ci_deploy", 0.04, office_curve, ci_deploy),
        NoiseSource("supplier_ssh", 0.05, flat_curve, supplier_ssh),
        NoiseSource("server_cron", 0.8, flat_curve, server_cron),
        NoiseSource("external_email", 1.5, office_curve, external_email),
        NoiseSource("internal_email", 2.0, office_curve, internal_email),
        NoiseSource("cloud_signin", 0.8, office_curve, cloud_signin),
        NoiseSource("mailbox_read", 1.5, office_curve, mailbox_read),
        NoiseSource("mailbox_settings", 0.01, office_curve, mailbox_settings),
    ]


def default_daily_jobs() -> list[DailyJob]:
    return [
        DailyJob(
            "nightly_backup",
            time(2, 0),
            daily_transfer(
                "srv-backup-01",
                "svc_backup",
                "/opt/backup/bin/replicate --target vault.offsite-backup.example",
                "offsite-backup",
            ),
        ),
        DailyJob(
            "reporting_copy",
            time(3, 30),
            daily_transfer(
                "srv-db-01",
                "svc_reports",
                "/opt/reports/bin/export --to load.data-reports.example",
                "reporting",
            ),
        ),
        DailyJob(
            "customer_invoices",
            time(21, 0),
            daily_transfer(
                "srv-bill-01",
                "svc_billing",
                "/opt/billing/bin/send-invoices --to in.invoice-print.example",
                "invoice-printer",
            ),
        ),
    ]
