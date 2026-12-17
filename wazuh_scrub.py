#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
Triagle - replace the names in a Wazuh alert file before it leaves the server.

Run it on the Wazuh server, on a copy of the alert file. It needs Python 3 and nothing else:

    sudo cp /var/ossec/logs/alerts/alerts.json ~/alerts-day.json
    python3 wazuh_scrub.py ~/alerts-day.json
        -> alerts-day.scrubbed.json   the file to send
        -> alerts-day.names.csv       which stand-in is which real name. It stays with you.

What it replaces, the same way every time it meets the same value:

    machine names        FIN-LAPTOP-07         host-3f9a1c2e
    account names        CORP\\r.iyer           dom-51ab09cd\\user-7c21e0aa
    group names          finance-admins        group-9d04be11
    internal addresses   10.20.4.17            another address in 10.0.0.0/8
    email addresses      r.iyer@corp.example   user-7c21e0aa@dom-51ab09cd.example

It also finds those values inside command lines, paths and descriptions, and replaces them there.
In that text it knows a name by what stands around it as well: the server in \\\\SERVER\\share, the
account in CORP\\account, account@server, /user:account and "net user account", and the folder
under Users or home.
Raw log lines and Windows event messages are dropped, unless --keep-logs is given. The labels a
provider puts on its agents are dropped always: they often hold a customer's name.

What it leaves as it is, because the verdicts rest on it: rule ids, levels, groups and descriptions,
times, command lines (but for the names in them), file hashes, ports, and outside addresses.
--hide-outside-addresses replaces outside addresses too. An audit then cannot tell an attack that
came from outside from one that came from inside.

A report on the scrubbed file speaks of host-3f9a1c2e. Only the names file says which machine
that is, so keep it, and keep it to yourself.

What it does not replace: identifiers that are not names, such as Windows SIDs, cloud account
numbers, access key ids and network card (MAC) addresses, and the names of things other than
machines, accounts and groups, such as a share, a database, a code repository or a cloud project.
A name of yours can be part of one of those.

What this is not: a guarantee. It replaces what it recognises, by field and by pattern. A name in
a field it does not know, or written in the middle of a sentence with nothing to mark it, stays.
Read some of the result before you send it.
"""
import argparse
import csv
import gzip
import hashlib
import hmac
import ipaddress
import json
import os
import re
import sys

VERSION = "1.1"

# Names that say nothing about anyone: every system has them. They are left as they are, so that
# "root signed in" still reads as root.
GENERIC = {
    "", "-", "n/a", "none", "null", "unknown", "root", "admin", "administrator", "administrators", "system",
    "local system", "localsystem", "local service", "network service", "anonymous logon", "anonymous", "guest",
    "nobody", "daemon", "www-data", "wazuh", "ossec", "nt authority", "builtin", "workgroup", "localhost",
    "window manager", "font driver host", "defaultaccount", "default", "public", "users", "everyone",
    "trustedinstaller", "iusr", "sshd", "postgres", "mysql", "nginx", "apache", "ubuntu", "ec2-user", "debian",
    # words that rule descriptions and command lines are made of: an account called "backup" stays "backup",
    # so that a description that says "backup failed" is not rewritten
    "user", "login", "logon", "logoff", "failed", "failure", "success", "service", "services", "windows", "linux",
    "server", "client", "session", "account", "password", "process", "network", "security", "update", "backup",
    "test", "temp", "support", "office", "error", "audit", "access", "denied", "local", "remote", "domain",
    "group", "computer", "machine", "program", "files", "desktop", "documents", "downloads", "appdata",
    # accounts and groups every Linux system has
    "wheel", "sudo", "adm", "staff", "docker", "mail", "shadow", "tty", "disk", "utmp", "syslog", "messagebus",
    "bin", "sys", "news", "uucp", "proxy", "games", "man", "systemd-journal", "systemd-network", "systemd-resolve",
    # and the ones Windows gives every file's permissions
    "authenticated users", "creator owner", "all application packages", "all restricted application packages",
    "tsclient",
}
MIN_NAME = 3            # shorter names are left: "it" and "pc" are words too

# Fields that hold a machine's name, an account's name or a domain's, wherever they sit in an alert.
HOST_KEYS = {"hostname", "computer", "workstationname", "workstation", "sourcehostname", "destinationhostname",
             "targetservername", "dvchost", "shost", "dhost"}
USER_KEYS = {"user", "srcuser", "dstuser", "username", "subjectusername", "targetusername", "accountname",
             "targetoutboundusername", "samaccountname", "membername", "logon_user", "actor"}
# Who owns a file, as file integrity monitoring gives it. These are replaced where they stand and are
# not then searched for in other text: the owner of a program's files is most often an account named
# after the program (tcpdump, redis), and a group is most often a plain word (ssh, video). Replacing
# that word in every command line would change what the alert says.
OWNER_KEYS = {"uname_after", "uname_before"}
# A person's name as a directory shows it ("Anita Sen"). Replaced where it stands, for the same reason:
# the same field holds an application's name in other logs.
PERSON_NAME_KEYS = {"displayname"}
GROUP_KEYS = {"gname_after", "gname_before"}
# {"id": ..., "name": ...} under one of these is an account: file integrity monitoring says who changed
# a file this way (syscheck.audit.user, .login_user, .effective_user). Under "group" it is a group.
PERSON_DICTS = {"user", "login_user", "effective_user"}
# The same for the accounts and groups a Windows file's permissions name: [{"name": ..., "allowed": [...]}].
PERMISSION_LISTS = {"win_perm_after", "win_perm_before"}
DOMAIN_KEYS = {"subjectdomainname", "targetdomainname", "userdomain", "targetoutbounddomainname", "dnsdomain",
               "ntdomain", "org"}
# Free text a verdict does not rest on. Dropped unless --keep-logs.
LOG_KEYS = ("full_log", "previous_output", "previous_log")

# An organisation's own address space. Everything else is an outside address.
_INSIDE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
                                             "fc00::/7", "fe80::/10")]
_IPV4 = re.compile(r"(?<![0-9.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![0-9]|\.[0-9])")
_EMAIL = re.compile(r"\b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+)\b")
# (?<![\\/]): a run of slashes is tried once, from its start. Without it a long run costs its length squared.
_HOME = re.compile(r"((?:[A-Za-z]:)?(?<![\\/])[\\/]+(?:Users|home|Documents and Settings)[\\/]+)([^\\/\s\"']+)", re.I)
# An address written with colons, wherever it stands in a text. What it matches is then asked of
# ipaddress: a time of day and a network card's address have colons too, and are not addresses.
# It has to hold a digit: [Type]::Add( in PowerShell is letters and colons that would pass as one.
_IPV6 = re.compile(r"(?<![0-9A-Za-z:.])(?=[0-9A-Fa-f:]*[0-9])([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?![0-9A-Za-z:.])")

# Names that only a command line or a sentence holds, known by what stands around them.
_NAME = r"[A-Za-z0-9._$-]{3,64}"
_STAND_IN = re.compile(r"^(?:user|host|dom|group)-[0-9a-f]{8}(?:\.example)?\$?$")
# \\SERVER\share: the server is a machine. Wazuh's Windows agent writes every backslash twice, so there
# it is four backslashes, and two are only the start of \Device\Harddisk... or \Registry\Machine.
_UNC = {n: re.compile(r"(?<![\\A-Za-z0-9:._$-])(\\{%d})([A-Za-z0-9][A-Za-z0-9._-]{2,})(?=[\\/\s\"',;)]|$)" % n)
        for n in (2, 4)}
_BACKSLASHES = re.compile(r"\\+")
_NOT_SERVERS = {"device", "systemroot", "registry", "driver", "filesystem", "sessions", "basenamedobjects", "knowndlls",
                "windows", "programdata", "users", "pipe", "wsl", "wsl.localhost", "localhost", "tsclient",
                "temp", "tmp", "system32", "syswow64", "appdata", "inetpub", "perflogs"}
# CORP\account, and FIN-LAPTOP-07\account for an account of that machine. The left side has to turn out
# to be a domain or a machine this file names: System32\drivers has the same shape.
_ACCOUNT_OF = re.compile(r"(?<![\\\w.-])([A-Za-z0-9][A-Za-z0-9.-]{1,62})(\\+)(%s)" % _NAME)
_ACCOUNT_OF_STAND_IN = re.compile(
    r"(?<![\\\w.-])((?:host-[0-9a-f]{8}\.)?(?:dom|host)-[0-9a-f]{8}(?:\.example)?)(\\+)(%s)" % _NAME)
# account@10.4.4.9 as ssh and scp write it, and account@server where the server is a machine this file names.
_ACCOUNT_AT_ADDRESS = re.compile(r"(?<![A-Za-z0-9._%%+-])(%s)@(?=(?:\d{1,3}\.){3}\d{1,3}(?![0-9.]))" % _NAME)
_ACCOUNT_AT_NAME = re.compile(r"(?<![A-Za-z0-9._%%+-])(%s)@([A-Za-z0-9][A-Za-z0-9-]{2,62})(?![A-Za-z0-9.@-])" % _NAME)
_ACCOUNT_AT_STAND_IN = re.compile(r"(?<![A-Za-z0-9._%%+-])(%s)@(?=host-[0-9a-f]{8})" % _NAME)
# /user:account and /user:CORP\account: how an account is named on a Windows command line.
_ACCOUNT_ARGUMENT = re.compile(r"(?i)(/user:(?:[A-Za-z0-9.-]+\\+)?)(%s)" % _NAME)
# "net user account" too, but only in a field that holds a command line: in a rule's description the same
# two words are followed by any word at all ("net user executed"), and that word is not an account.
_NET_USER = re.compile(r"(?i)(\bnet1?(?:\.exe)?\"?\s+user\s+)(%s)" % _NAME)
COMMAND_KEYS = {"commandline", "parentcommandline", "command", "cmdline", "cmd", "process_cmdline"}
MAYBE_LIMIT = 200000    # pairs remembered while the file is first read, to be settled once every name is known


class Scrubber:
    """Stand-ins that are the same for the same value, and different for different ones."""

    def __init__(self, key, hide_outside=False, keep_logs=False):
        self.key = key
        self.hide_outside = hide_outside
        self.keep_logs = keep_logs
        self.names = {}                  # (kind, real value as first met) -> stand-in
        self._seen = {}                  # (kind, lower-cased value) -> stand-in
        self._words = {}                 # lower-cased name -> stand-in, for the search inside free text
        self._pattern = None
        self._under = None               # machine.corp.example, for each domain this file names
        self._compiled = False
        self._maybe = {}                 # lower-cased name -> accounts met beside it, kept until it is known what it is
        self._maybe_n = 0
        self._servers_met = set()        # the SERVER of each \\SERVER\share, kept until it is known what it is
        self.counts = {"host": 0, "user": 0, "group": 0, "domain": 0, "address": 0, "email": 0}

    # ---- stand-ins ---------------------------------------------------------------------
    def _digest(self, kind, value):
        return hmac.new(self.key, (kind + ":" + value.lower()).encode("utf-8", "replace"), hashlib.sha256).digest()

    def _stand_in(self, kind, value, shape):
        low = value.lower()
        if (kind, low) not in self._seen:
            self._seen[(kind, low)] = shape(self._digest(kind, value))
            self.names[(kind, value)] = self._seen[(kind, low)]
        return self._seen[(kind, low)]

    def host(self, value):
        value = str(value).strip()
        if value.lower() in GENERIC or len(value) < MIN_NAME or _is_address(value):
            return value
        short, dot, rest = value.partition(".")
        out = self._stand_in("host", short, lambda d: "host-" + d.hex()[:8])
        self._words[short.lower()] = out
        if dot and rest:
            out = out + "." + self.domain(rest)
        return out

    def domain(self, value):
        value = str(value).strip()
        if value.lower() in GENERIC or len(value) < MIN_NAME:
            return value
        if ("host", value.lower()) in self._seen:        # a local account's "domain" is the machine itself
            return self._seen[("host", value.lower())]
        if "." in value:                 # corp.example -> dom-51ab09cd.example: still reads as a domain
            out = self._stand_in("domain", value, lambda d: "dom-" + d.hex()[:8] + ".example")
        else:
            out = self._stand_in("domain", value, lambda d: "dom-" + d.hex()[:8])
        self._words[value.lower()] = out
        return out

    def user(self, value, word=True):
        """The stand-in for an account. With word=False the name is replaced here and is not then
        searched for in other text (see OWNER_KEYS)."""
        value = str(value).strip()
        if "\\" in value:                # CORP\r.iyer, or CORP\\r.iyer as Wazuh's Windows agent writes it
            dom, sep, name = re.match(r"^(.*?)(\\+)([^\\]*)$", value, re.S).groups()
            return self.domain(dom) + sep + self.user(name, word)
        if "@" in value:                 # r.iyer@corp.example
            name, _, dom = value.partition("@")
            return self.user(name, word) + "@" + self.domain(dom)
        if value.lower() in GENERIC or len(value) < MIN_NAME:
            return value
        if value.endswith("$"):          # a machine's own account is the machine
            return self.host(value[:-1]) + "$"
        out = self._stand_in("user", value, lambda d: "user-" + d.hex()[:8])
        if word:
            self._words[value.lower()] = out
        return out

    def group(self, value):
        """The stand-in for a group. A group's name is never searched for in other text: it is most
        often a plain word."""
        value = str(value).strip()
        if value.lower() in GENERIC or len(value) < MIN_NAME:
            return value
        return self._stand_in("group", value, lambda d: "group-" + d.hex()[:8])

    def _account(self, name):
        """An account's name found in a text, unless it is a stand-in already."""
        return name if _STAND_IN.match(name) else self.user(name)

    def _note(self, beside, account):
        r"""CORP\svc_backup or deploy@web-01, met before it is known whether CORP is a domain and web-01
        a machine. It is settled when the whole file has been read once (_compile)."""
        if self._maybe_n < MAYBE_LIMIT and not _STAND_IN.match(account):
            names = self._maybe.setdefault(beside.lower(), set())
            if account not in names:
                names.add(account)
                self._maybe_n += 1

    def address(self, value):
        try:
            ip = ipaddress.ip_address(str(value).strip())
        except ValueError:
            return value
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
            return value
        inside = any(ip.version == n.version and ip in n for n in _INSIDE)
        if not inside and not self.hide_outside:
            return value
        if ip.version == 6:
            return self._stand_in("address", str(ip), lambda d: "fd00::" + d.hex()[:4] + ":" + d.hex()[4:8])
        if inside:                       # stays an inside address
            return self._stand_in("address", str(ip), lambda d: "10.%d.%d.%d" % (d[0], d[1], 1 + d[2] % 254))
        # An outside address that is hidden goes into the range kept for carrier networks, which
        # belongs to nobody. It no longer reads as an outside address.
        return self._stand_in("address", str(ip), lambda d: "100.%d.%d.%d" % (64 + d[0] % 64, d[1], 1 + d[2] % 254))

    # ---- the names file ------------------------------------------------------------------
    def rows(self):
        """kind, real name, stand-in. A machine's name that was also met where a domain goes is listed
        once, as the machine."""
        return sorted((kind, real, stand) for (kind, real), stand in self.names.items()
                      if not (kind == "domain" and ("host", real.lower()) in self._seen))

    # ---- one alert -----------------------------------------------------------------------
    def learn(self, alert):
        """First pass: note every name that sits in a field known to hold one, so that the second
        pass can find the same name inside a command line or a path."""
        for key, value in _walk(alert):
            if self._field(key, value) is None and isinstance(value, str):
                for m in _EMAIL.finditer(value):          # names that only free text holds
                    if not _is_address(m.group(2)):
                        self.user(m.group(1))
                        self.domain(m.group(2))
                for m in _HOME.finditer(value):
                    self.user(m.group(2))
                self._servers(value, note=True)           # \\SERVER\share: settled in _compile
                if "@" in value:
                    for m in _ACCOUNT_AT_ADDRESS.finditer(value):
                        self.user(m.group(1))
                    for m in _ACCOUNT_AT_NAME.finditer(value):    # settled in _compile, once every name is known
                        self._note(m.group(2), m.group(1))
                if "/" in value:
                    for m in _ACCOUNT_ARGUMENT.finditer(value):
                        self.user(m.group(2))
                if key.lower() in COMMAND_KEYS:
                    for m in _NET_USER.finditer(value):
                        self.user(m.group(2))
                if "\\" in value:
                    for m in _ACCOUNT_OF.finditer(value):         # settled in _compile as well
                        self._note(m.group(1), m.group(3))

    def _field(self, key, value):
        """The stand-in for a value in a field that holds a name, or None if the field holds none."""
        if not isinstance(value, str) or not value.strip():
            return None
        k = key.lower()
        if k in HOST_KEYS:
            return self.host(value)
        if k in USER_KEYS:
            return self.user(value)
        if k in DOMAIN_KEYS:
            return self.domain(value)
        if k in OWNER_KEYS or k in PERSON_NAME_KEYS:
            return self.user(value, word=False)
        if k in GROUP_KEYS:
            return self.group(value)
        return None

    def _servers(self, value, note=False):
        r"""The text with the server in every \\SERVER\share replaced. A server is a machine, unless it
        is a domain this file names: \\corp.example\SYSVOL is how every machine reaches its domain's
        shared folders. With note=True nothing is replaced: the servers are remembered for _compile,
        which runs when every field of the file has been read and the domains are known."""
        if "\\\\" not in value:
            return value
        # Wazuh's Windows agent writes every backslash twice. There \\Device\\Harddisk... is no server:
        # a server has four. Text is taken to be written that way when no backslash stands alone and
        # there is more than one place with backslashes, or one with four.
        runs = _BACKSLASHES.findall(value)
        doubled = all(len(r) % 2 == 0 for r in runs) and (len(runs) > 1 or len(runs[0]) >= 4)

        def server(m):
            name = m.group(2)
            if name.lower() in _NOT_SERVERS or _is_address(name) or _STAND_IN.match(name):
                return m.group(0)
            if note:
                if len(self._servers_met) < MAYBE_LIMIT:
                    self._servers_met.add(name)
                return m.group(0)
            return m.group(1) + self._server(name)
        return _UNC[4 if doubled else 2].sub(server, value)

    def _server(self, name):
        low = name.lower()
        if ("domain", low) in self._seen and ("host", low) not in self._seen:
            return self._seen[("domain", low)]
        return self.host(name)

    def _compile(self):
        for name in sorted(self._servers_met):            # \\FS02\share: a machine, unless it is a domain here
            self._server(name)
        for beside, accounts in sorted(self._maybe.items()):      # CORP\svc_backup: an account, if CORP is a domain here
            if (("domain", beside) in self._seen or ("host", beside) in self._seen
                    or ("host", beside.partition(".")[0]) in self._seen):
                for name in sorted(accounts):
                    self.user(name)
        self._maybe, self._maybe_n, self._servers_met = {}, 0, set()
        words = sorted((w for w in self._words if len(w) >= MIN_NAME and w not in GENERIC), key=len, reverse=True)
        self._pattern = re.compile(
            r"(?<![A-Za-z0-9_])(" + "|".join(re.escape(w) for w in words) + r")(?![A-Za-z0-9_])", re.I) if words else None
        # payroll-db.corp.example, where corp.example is a domain this file names: what stands before the
        # domain is a machine, as in the name a program looked up or the address of an inside web page.
        domains = sorted((real for (kind, real) in self.names if kind == "domain" and "." in real), key=len, reverse=True)
        self._under = re.compile(
            r"(?<![A-Za-z0-9_.@-])([A-Za-z0-9][A-Za-z0-9-]{1,62}(?:\.[A-Za-z0-9-]{1,63})*?\.(?:"
            + "|".join(re.escape(d) for d in domains) + r"))(?![A-Za-z0-9-]|\.[A-Za-z0-9])", re.I) if domains else None
        self._compiled = True

    def _text(self, value, key=""):
        """Names, addresses and email addresses found inside any other text."""
        def email(m):
            if _is_address(m.group(2)):               # root@10.1.2.3: the address is dealt with below
                return m.group(0)
            self.counts["email"] += 1
            return self.user(m.group(1)) + "@" + self.domain(m.group(2))

        def addr(m):
            new = self.address(m.group(1))
            if new != m.group(1):
                self.counts["address"] += 1
            return new

        def home(m):
            return m.group(1) + self.user(m.group(2))

        def under(m):
            if ("domain", m.group(1).lower()) in self._seen:      # the domain itself, not a machine in it
                return m.group(0)
            return self.host(m.group(1))

        value = _EMAIL.sub(email, value)
        value = _HOME.sub(home, value)
        value = self._servers(value)
        value = _IPV4.sub(addr, value)
        if ":" in value:
            value = _IPV6.sub(addr, value)
        if self._under is not None and "." in value:
            value = self._under.sub(under, value)
        if self._pattern is not None:
            value = self._pattern.sub(lambda m: self._words.get(m.group(1).lower(), m.group(1)), value)
        # what the first reading did not settle, known now by the stand-in beside it
        if "\\" in value:
            value = _ACCOUNT_OF_STAND_IN.sub(lambda m: m.group(1) + m.group(2) + self._account(m.group(3)), value)
        if "@" in value:
            value = _ACCOUNT_AT_STAND_IN.sub(lambda m: self._account(m.group(1)) + "@", value)
            value = _ACCOUNT_AT_ADDRESS.sub(lambda m: self._account(m.group(1)) + "@", value)
        if "/" in value:
            value = _ACCOUNT_ARGUMENT.sub(lambda m: m.group(1) + self._account(m.group(2)), value)
        if key.lower() in COMMAND_KEYS:
            value = _NET_USER.sub(lambda m: m.group(1) + self._account(m.group(2)), value)
        return value

    def scrub(self, alert):
        """Second pass: one alert with its names replaced."""
        if not self._compiled:
            self._compile()
        if not self.keep_logs:
            for k in LOG_KEYS:
                alert.pop(k, None)
            try:
                alert["data"]["win"]["system"].pop("message", None)
            except (KeyError, TypeError, AttributeError):
                pass
        return self._node("", alert)

    def _node(self, key, node):
        if isinstance(node, dict):
            out = {k: self._node(k, v) for k, v in node.items()}
            if key == "agent" and isinstance(out.get("name"), str):      # agent.name is the machine
                self.counts["host"] += 1
                out["name"] = self.host(node["name"])
            if key in ("manager", "cluster") and isinstance(out.get("name"), str):
                out["name"] = self.host(node["name"])
            if key == "cluster" and isinstance(out.get("node"), str):    # the manager's own node in a cluster
                out["node"] = self.host(node["node"])
            if key == "agent":
                out.pop("labels", None)          # free words a provider puts on its agents: often the customer's name
            if key in PERSON_DICTS and isinstance(out.get("name"), str):
                self.counts["user"] += 1
                out["name"] = self.user(node["name"])
            if key == "group" and isinstance(out.get("name"), str):
                self.counts["group"] += 1
                out["name"] = self.group(node["name"])
            if key in PERMISSION_LISTS and isinstance(out.get("name"), str):
                out["name"] = self.user(node["name"], word=False)
            return out
        if isinstance(node, list):
            return [self._node(key, v) for v in node]
        if not isinstance(node, str):
            return node
        named = self._field(key, node)
        if named is not None:
            k = key.lower()
            self.counts["user" if k in USER_KEYS or k in OWNER_KEYS or k in PERSON_NAME_KEYS else "domain" if k in DOMAIN_KEYS
                        else "group" if k in GROUP_KEYS else "host"] += 1
            return named
        if _is_address(node.strip()):
            new = self.address(node)
            if new != node:
                self.counts["address"] += 1
            return new
        return self._text(node, key)


def _is_address(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _walk(node, key=""):
    """Every (field name, value) in an alert, however deep."""
    if isinstance(node, dict):
        if key in ("agent", "manager", "cluster") and isinstance(node.get("name"), str):
            yield "hostname", node["name"]
        if key == "cluster" and isinstance(node.get("node"), str):
            yield "hostname", node["node"]
        if key in PERSON_DICTS and isinstance(node.get("name"), str):
            yield "user", node["name"]
        if key == "group" and isinstance(node.get("name"), str):
            yield "gname_after", node["name"]
        if key in PERMISSION_LISTS and isinstance(node.get("name"), str):
            yield "uname_after", node["name"]
        for k, v in node.items():
            for pair in _walk(v, k):
                yield pair
    elif isinstance(node, list):
        for v in node:
            for pair in _walk(v, key):
                yield pair
    else:
        yield key, node


def _open(path, mode="rt"):
    if path.endswith(".gz"):
        return gzip.open(path, mode, encoding="utf-8", errors="replace")
    return open(path, mode, encoding="utf-8", errors="replace")


def alerts_in(path):
    """Each alert in a file of one JSON object per line. A line that is not one is counted, not kept."""
    with _open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                alert = json.loads(line)
            except ValueError:
                yield None
                continue
            yield alert if isinstance(alert, dict) else None


def _key(path):
    """The secret that decides the stand-ins. With --key-file the same name gets the same stand-in
    in every file scrubbed with that key, so two days can be read together."""
    if not path:
        return os.urandom(32)
    if os.path.exists(path):
        with open(path, "rb") as f:
            key = f.read().strip()
        if len(key) < 16:
            raise SystemExit("The key file %s is too short to use. Remove it and a new one is made." % path)
        return key
    key = os.urandom(32).hex().encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key)
    return key


def run(source, out, names, key, hide_outside=False, keep_logs=False):
    """Scrub one file. Returns what was done, in figures."""
    s = Scrubber(key, hide_outside=hide_outside, keep_logs=keep_logs)
    read = bad = 0
    for alert in alerts_in(source):                       # first pass: learn the names
        if alert is None:
            bad += 1
            continue
        read += 1
        s.learn(alert)
    written = 0
    with open(out, "w", encoding="utf-8") as f:           # second pass: replace them everywhere
        for alert in alerts_in(source):
            if alert is None:
                continue
            f.write(json.dumps(s.scrub(alert), separators=(",", ":"), ensure_ascii=False) + "\n")
            written += 1
    fd = os.open(names, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["kind", "real", "stand_in"])
        w.writerows(s.rows())
    kinds = {}
    for kind, _, _ in s.rows():
        kinds[kind] = kinds.get(kind, 0) + 1
    return {"read": read, "written": written, "not_json": bad, "names": kinds, "replaced": dict(s.counts)}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Replace the names in a Wazuh alert file before it leaves the server.")
    ap.add_argument("alerts", help="a copy of alerts.json, or a rotated ossec-alerts-DD.json.gz")
    ap.add_argument("--out", help="where to write the scrubbed file (default: beside the input, .scrubbed.json)")
    ap.add_argument("--names", help="where to write which stand-in is which name (default: beside the input, .names.csv)")
    ap.add_argument("--key-file", help="keep the secret here, so the same name gets the same stand-in in every file")
    ap.add_argument("--hide-outside-addresses", action="store_true",
                    help="replace outside addresses too. An audit then cannot tell outside from inside")
    ap.add_argument("--keep-logs", action="store_true", help="keep raw log lines and Windows messages, names replaced")
    args = ap.parse_args(argv)

    if not os.path.isfile(args.alerts):
        raise SystemExit("There is no file %s." % args.alerts)
    stem = re.sub(r"\.json(\.gz)?$", "", args.alerts)
    out = args.out or stem + ".scrubbed.json"
    names = args.names or stem + ".names.csv"
    if os.path.abspath(out) == os.path.abspath(args.alerts):
        raise SystemExit("The scrubbed file would replace the input. Give --out another name.")
    done = run(args.alerts, out, names, _key(args.key_file),
               hide_outside=args.hide_outside_addresses, keep_logs=args.keep_logs)

    print("Read %d alerts from %s%s." % (done["read"], args.alerts,
                                         (", and passed over %d lines that are not alerts" % done["not_json"]) if done["not_json"] else ""))
    found = ", ".join("%d %s" % (n, kind + ("es" if kind == "address" else "s")) for kind, n in sorted(done["names"].items()))
    print("Replaced: %s." % (found or "nothing. No name was recognised"))
    print("To send:       %s" % out)
    print("Keep private:  %s  (which stand-in is which name)" % names)
    print("Read some of %s before you send it: this replaces what it recognises, and no more." % os.path.basename(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
