"""wazuh_scrub.py: the names leave, and what a detection rests on stays.

Every alert here is made up. Run with:  pip install pytest && pytest
"""
import csv
import gzip
import importlib.util
import json
import os

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location("wazuh_scrub", os.path.join(ROOT, "wazuh_scrub.py"))
scrub = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(scrub)
KEY = b"k" * 32


def write_lines(path, alerts):
    with open(path, "w") as f:
        for a in alerts:
            f.write(json.dumps(a) + "\n")
    return str(path)


def lines(path):
    with open(path) as f:
        return [json.loads(x) for x in f if x.strip()]


def wz(description="Windows Logon Success", level=3, rule_id="60106", agent="FIN-LAPTOP-07", eventdata=None, data=None,
       wid="1.1", **extra):
    raw = {"timestamp": "2026-12-07T10:00:00.000+0000", "id": wid,
           "rule": {"id": rule_id, "level": level, "description": description, "groups": ["windows"]},
           "agent": {"id": "014", "name": agent, "ip": "10.20.4.17"}, "manager": {"name": "wazuh-server"}}
    if eventdata is not None:
        raw["data"] = {"win": {"system": {"eventID": "1", "computer": agent + ".corp.example"}, "eventdata": eventdata}}
    if data:
        raw.setdefault("data", {}).update(data)
    raw.update(extra)
    return raw


def test_the_same_name_gets_the_same_stand_in_everywhere(tmp_path):
    ps = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    alerts = [
        wz(eventdata={"user": "CORP\\r.iyer", "commandLine": f'"{ps}" -File C:\\Users\\r.iyer\\run.ps1 -Server FIN-LAPTOP-07',
                      "targetUserName": "r.iyer", "subjectDomainName": "CORP", "ipAddress": "10.20.4.17"}, wid="1.1",
           full_log="r.iyer signed in on FIN-LAPTOP-07"),
        wz("sshd: authentication failed.", 5, "5716", agent="web-1", wid="1.2",
           data={"srcuser": "r.iyer", "srcip": "203.0.113.77", "dstuser": "root"},
           location="FIN-LAPTOP-07->/var/log/auth.log"),
        wz("Mail from r.iyer@corp.example was blocked", 7, "3301", agent="mail-1", wid="1.3"),
    ]
    out = str(tmp_path / "o.json")
    scrub.run(write_lines(tmp_path / "a.json", alerts), out, str(tmp_path / "n.csv"), KEY)
    a, b, c = lines(out)
    ev = a["data"]["win"]["eventdata"]
    domain, _, user = ev["user"].partition("\\")
    assert user.startswith("user-") and domain.startswith("dom-") and ev["subjectDomainName"] == domain
    assert ev["targetUserName"] == user and b["data"]["srcuser"] == user, "one account, one stand-in, in every field"
    host = a["agent"]["name"]
    assert host.startswith("host-") and a["data"]["win"]["system"]["computer"].startswith(host + ".dom-")
    # the name inside a command line, a path, a log's location and a rule's description
    assert f"C:\\Users\\{user}\\run.ps1" in ev["commandLine"] and f"-Server {host}" in ev["commandLine"]
    assert "powershell.exe" in ev["commandLine"], "the command itself is left as it was"
    assert b["location"] == f"{host}->/var/log/auth.log"
    assert c["rule"]["description"].startswith(f"Mail from {user}@dom-") and c["rule"]["description"].endswith(".example was blocked")
    # an inside address is replaced by another inside address, the same one each time
    assert ev["ipAddress"] == a["agent"]["ip"] != "10.20.4.17" and ev["ipAddress"].startswith("10.")
    # an outside address, an account every system has, and what the verdict rests on are left alone
    assert b["data"]["srcip"] == "203.0.113.77" and b["data"]["dstuser"] == "root"
    assert [x["rule"]["id"] for x in (a, b, c)] == ["60106", "5716", "3301"] and a["timestamp"] == alerts[0]["timestamp"]
    assert "full_log" not in a, "raw log lines are dropped unless asked for"
    text = open(out).read().lower()
    for real in ("r.iyer", "fin-laptop-07", "corp.example", "10.20.4.17", "web-1", "mail-1"):
        assert real not in text


def test_words_are_not_mistaken_for_names(tmp_path):
    """An account called "backup" or "test" stays as it is: replacing the word everywhere would
    rewrite the rule's own description, which is what the verdict rests on."""
    alerts = [wz("Backup failed for user test on the server", 5, "100", agent="server", wid="2.1",
                 data={"srcuser": "backup", "dstuser": "test"})]
    out = str(tmp_path / "o.json")
    scrub.run(write_lines(tmp_path / "a.json", alerts), out, str(tmp_path / "n.csv"), KEY)
    a = lines(out)[0]
    assert a["rule"]["description"] == "Backup failed for user test on the server"
    assert a["data"] == {"srcuser": "backup", "dstuser": "test"} and a["agent"]["name"] == "server"


def test_outside_addresses_can_be_hidden_and_logs_kept(tmp_path):
    alerts = [wz("sshd: authentication failed.", 5, "5716", agent="web-1", wid="3.1", data={"srcip": "203.0.113.77"},
                 full_log="Failed password for root from 203.0.113.77 port 51522 ssh2")]
    src = write_lines(tmp_path / "a.json", alerts)
    out = str(tmp_path / "o.json")
    scrub.run(src, out, str(tmp_path / "n.csv"), KEY, hide_outside=True, keep_logs=True)
    a = lines(out)[0]
    assert a["data"]["srcip"].startswith("100.") and a["data"]["srcip"] in a["full_log"]
    assert "203.0.113.77" not in open(out).read()


def test_a_key_file_makes_two_days_agree(tmp_path):
    key_file = str(tmp_path / "scrub.key")
    src = write_lines(tmp_path / "a.json", [wz(wid="4.1")])
    for day in ("one", "two"):
        assert scrub.main([src, "--out", str(tmp_path / f"{day}.json"), "--names", str(tmp_path / f"{day}.csv"),
                           "--key-file", key_file]) == 0
    assert lines(tmp_path / "one.json") == lines(tmp_path / "two.json")
    assert oct(os.stat(key_file).st_mode & 0o777) == "0o600"
    # without one, each run has a key of its own: a stand-in cannot be traced from one file to the next
    for day in ("three", "four"):
        scrub.main([src, "--out", str(tmp_path / f"{day}.json"), "--names", str(tmp_path / f"{day}.csv")])
    assert lines(tmp_path / "three.json")[0]["agent"]["name"] != lines(tmp_path / "four.json")[0]["agent"]["name"]


def twice(node):
    """An alert as Wazuh's Windows agent writes it: every backslash twice."""
    if isinstance(node, dict):
        return {k: twice(v) for k, v in node.items()}
    if isinstance(node, list):
        return [twice(v) for v in node]
    return node.replace("\\", "\\\\") if isinstance(node, str) else node


@pytest.mark.parametrize("as_the_agent_writes", [False, True])
def test_a_name_that_only_a_command_line_holds_is_replaced(tmp_path, as_the_agent_writes):
    r"""A file server, a service account and a colleague's account that no field of their own names:
    they stand in a command line, a web address and a name that was looked up. Each is known by what
    stands around it: \\SERVER\share, /user:CORP\account, "net user account", account@address, and a
    machine under a domain this file names."""
    w = twice if as_the_agent_writes else (lambda x: x)
    command = (r'powershell -c "net use \\FS02\payroll /user:CORP\svc_payroll; copy C:\Users\r.iyer\q3.xlsx '
               r'\\fs02.corp.example\drop; net user k.menon /domain"')
    image = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    alerts = [w(a) for a in (
        wz(eventdata={"user": r"CORP\r.iyer", "subjectDomainName": "CORP", "commandLine": command, "image": image}, wid="5.1"),
        wz("Successful sudo to ROOT executed.", 3, "5402", agent="web-1", wid="5.2",
           data={"srcuser": "deploy_acme", "dstuser": "root", "command": "/usr/bin/scp /etc/shadow backupsvc@10.20.9.5:/tmp/"}),
        wz("Sysmon - DNS query", 5, "61650", wid="5.3",
           eventdata={"queryName": "payroll-db.internal.corp.example", "user": r"CORP\r.iyer"}),
        wz("Firewall drop event.", 10, "4151", agent="fw-1", wid="5.4",
           data={"url": "http://intranet.corp.example/hr/k.menon",
                 "extra_data": "peer fd12:3456:789a::77 at 05:11:33 mac 3c:22:fb:aa:10:9e",
                 "msg": r"session opened for CORP\svc_backup by deployer@web-1"}),
    )]
    out, names = str(tmp_path / "o.json"), str(tmp_path / "n.csv")
    scrub.run(write_lines(tmp_path / "a.json", alerts), out, names, KEY)
    a, b, c, d = lines(out)
    text = open(out).read().lower()
    for real in ("fs02", "svc_payroll", "k.menon", "backupsvc", "payroll-db", "intranet", "fd12:3456:789a::77", "r.iyer",
                 "deploy_acme", "corp.example", "corp\\", "svc_backup", "deployer", "web-1"):
        assert real not in text, f"{real} is still in the scrubbed file"
    with open(names) as f:
        stand = {real: s for kind, real, s in csv.reader(f)}
    ev = a["data"]["win"]["eventdata"]
    assert ev["commandLine"] == w(
        rf'powershell -c "net use \\{stand["FS02"]}\payroll /user:{stand["CORP"]}\{stand["svc_payroll"]}; '
        rf'copy C:\Users\{stand["r.iyer"]}\q3.xlsx \\{stand["FS02"]}.{stand["corp.example"]}\drop; '
        rf'net user {stand["k.menon"]} /domain"'), "the names are replaced and the command is otherwise as it was"
    assert ev["image"] == w(image) and ev["user"] == w(rf'{stand["CORP"]}\{stand["r.iyer"]}')
    assert stand["FS02"].startswith("host-") and stand["svc_payroll"].startswith("user-")
    address = b["data"]["command"].split("@")[1].split(":")[0]
    assert b["data"]["command"] == f'/usr/bin/scp /etc/shadow {stand["backupsvc"]}@{address}:/tmp/' and address.startswith("10.")
    assert address != "10.20.9.5" and b["data"]["dstuser"] == "root"
    # a machine under a domain this file names: the machine and the part of the domain before it
    assert c["data"]["win"]["eventdata"]["queryName"] == f'{stand["payroll-db"]}.{stand["internal.corp.example"]}'
    assert d["data"]["url"] == f'http://{stand["intranet"]}.{stand["corp.example"]}/hr/{stand["k.menon"]}'
    # an inside address written with colons, in the middle of a text. A time and a network card's address are not one
    assert d["data"]["extra_data"] == f'peer {stand["fd12:3456:789a::77"]} at 05:11:33 mac 3c:22:fb:aa:10:9e'
    assert stand["fd12:3456:789a::77"].startswith("fd00::")
    # in a sentence: an account of a domain this file names, and an account on a machine it names
    assert d["data"]["msg"] == w(rf'session opened for {stand["CORP"]}\{stand["svc_backup"]} by {stand["deployer"]}@{stand["web-1"]}')


def test_the_agent_writes_each_backslash_twice_and_an_account_still_has_one_stand_in(tmp_path):
    r"""CORP\\r.iyer, as the Windows agent writes it, is the account r.iyer of the domain CORP: the
    same two stand-ins as everywhere else, with the two backslashes kept."""
    alerts = [twice(wz(eventdata={"user": r"CORP\r.iyer", "subjectDomainName": "CORP", "targetUserName": "r.iyer",
                                  "parentUser": r"FIN-LAPTOP-07\localadmin"}, wid="6.1"))]
    assert alerts[0]["data"]["win"]["eventdata"]["user"] == "CORP\\\\r.iyer"
    out, names = str(tmp_path / "o.json"), str(tmp_path / "n.csv")
    scrub.run(write_lines(tmp_path / "a.json", alerts), out, names, KEY)
    a = lines(out)[0]
    ev = a["data"]["win"]["eventdata"]
    assert ev["user"] == ev["subjectDomainName"] + "\\\\" + ev["targetUserName"]
    assert ev["subjectDomainName"].startswith("dom-") and ev["targetUserName"].startswith("user-")
    machine, sep, account = ev["parentUser"].partition("\\\\")
    assert machine == a["agent"]["name"] and sep and account.startswith("user-"), "an account of the machine itself"
    with open(names) as f:
        reals = [real for kind, real, s in csv.reader(f)]
    assert "CORP" in reals and not any("\\" in r for r in reals), "the names file holds names, without the backslash"


@pytest.mark.parametrize("as_the_agent_writes", [False, True])
def test_a_domains_own_share_keeps_the_domains_stand_in(tmp_path, as_the_agent_writes):
    r"""\\corp.example\SYSVOL is how every machine reaches its domain's shared folders. The name in it
    is the domain, not a machine called corp: it gets the stand-in the domain has everywhere else,
    though the alert that shows what corp.example is comes later in the file."""
    w = twice if as_the_agent_writes else (lambda x: x)
    alerts = [w(a) for a in (
        wz("Sysmon - File created", 3, "92200", agent="dc-1", wid="12.1",
           data={"path": r"\\corp.example\SYSVOL\corp.example\Policies\gpt.ini", "script": r"\\CORP\NETLOGON\logon.bat",
                 "by": r"FIN-LAPTOP-07.corp.example\localadmin"}),
        wz(eventdata={"user": r"CORP\r.iyer", "subjectDomainName": "CORP"}, wid="12.2"),
    )]
    out, names = str(tmp_path / "o.json"), str(tmp_path / "n.csv")
    scrub.run(write_lines(tmp_path / "a.json", alerts), out, names, KEY)
    a, b = lines(out)
    with open(names) as f:
        rows = list(csv.reader(f))[1:]
    stand = {real: s for kind, real, s in rows}
    assert a["data"]["path"] == w(rf'\\{stand["corp.example"]}\SYSVOL\{stand["corp.example"]}\Policies\gpt.ini')
    assert a["data"]["script"] == w(rf'\\{stand["CORP"]}\NETLOGON\logon.bat')
    assert a["data"]["by"] == w(rf'{stand["FIN-LAPTOP-07"]}.{stand["corp.example"]}\{stand["localadmin"]}')
    assert stand["corp.example"].startswith("dom-") and stand["CORP"] == b["data"]["win"]["eventdata"]["subjectDomainName"]
    hosts = sorted(real for kind, real, s in rows if kind == "host")
    assert hosts == ["FIN-LAPTOP-07", "dc-1", "wazuh-server"], "there is no machine called corp"
    assert "localadmin" not in open(out).read()


def test_who_owns_a_file_is_replaced_where_it_stands_and_nowhere_else(tmp_path):
    """File integrity monitoring names a file's owner and group, and who changed it. The owner of a
    program's files is an account named after the program, and a group is a plain word: they are
    replaced in their own fields, and the same words in a command line are left as they were."""
    alerts = [
        wz("Integrity checksum changed.", 7, "550", agent="db-2", wid="7.1",
           syscheck={"path": "/home/dba_ravi/.ssh/authorized_keys", "event": "modified", "uname_after": "dba_ravi",
                     "gname_after": "acme_dbas", "uname_before": "tcpdump", "gname_before": "ssh",
                     "audit": {"user": {"id": "1004", "name": "dba_ravi"}, "login_user": {"id": "1007", "name": "contractor_li"},
                               "effective_user": {"id": "0", "name": "root"}, "group": {"id": "2001", "name": "acme_dbas"},
                               "process": {"name": "/usr/bin/vim", "cwd": "/home/dba_ravi"}},
                     "win_perm_after": [{"name": "Administrators", "allowed": ["FILE_ALL_ACCESS"]},
                                        {"name": "CORP\\j.doe", "allowed": ["FILE_READ_DATA"]}]}),
        wz("Successful sudo to ROOT executed.", 3, "5402", agent="db-2", wid="7.2",
           data={"srcuser": "contractor_li", "command": "/usr/sbin/tcpdump -i eth0 port 22 and not host acme_dbas; ssh -V"}),
    ]
    out = str(tmp_path / "o.json")
    done = scrub.run(write_lines(tmp_path / "a.json", alerts), out, str(tmp_path / "n.csv"), KEY)
    a, b = lines(out)
    sc = a["syscheck"]
    ravi, li = sc["uname_after"], sc["audit"]["login_user"]["name"]
    assert ravi.startswith("user-") and li.startswith("user-") and ravi != li
    assert sc["audit"]["user"]["name"] == ravi and sc["path"] == f"/home/{ravi}/.ssh/authorized_keys"
    assert sc["audit"]["process"] == {"name": "/usr/bin/vim", "cwd": f"/home/{ravi}"}
    assert sc["audit"]["effective_user"] == {"id": "0", "name": "root"}, "root is root everywhere"
    assert sc["gname_after"] == sc["audit"]["group"]["name"] and sc["gname_after"].startswith("group-")
    assert sc["uname_before"].startswith("user-") and sc["gname_before"].startswith("group-")
    assert [p["name"] for p in sc["win_perm_after"]][0] == "Administrators"
    domain, _, account = sc["win_perm_after"][1]["name"].partition("\\")
    assert domain.startswith("dom-") and account.startswith("user-")
    # the person who signed in is replaced in the command's own alert too; the program and the plain words are not
    assert b["data"]["srcuser"] == li
    assert b["data"]["command"] == "/usr/sbin/tcpdump -i eth0 port 22 and not host acme_dbas; ssh -V"
    assert done["names"]["group"] == 2 and done["replaced"]["group"] == 3
    text = open(out).read()
    for real in ("dba_ravi", "contractor_li", "j.doe"):
        assert real not in text


def test_an_agents_labels_and_the_node_of_a_cluster_do_not_leave(tmp_path):
    """A provider labels its agents with the customer's name and site. Nothing in a verdict rests on a
    label, so labels are dropped. The manager's node in a cluster is a machine like any other."""
    alert = wz("sshd: authentication failed.", 5, "5716", agent="vpn-gw", wid="8.1", data={"srcip": "203.0.113.77"})
    alert["agent"]["labels"] = {"customer": "Acme Bank Ltd", "site": {"city": "Kolkata-HQ"}}
    alert["manager"] = {"name": "soc-mgr01"}
    alert["cluster"] = {"name": "acme-soc", "node": "soc-mgr01"}
    out = str(tmp_path / "o.json")
    scrub.run(write_lines(tmp_path / "a.json", [alert]), out, str(tmp_path / "n.csv"), KEY)
    a = lines(out)[0]
    assert a["agent"] == {"id": "014", "name": a["agent"]["name"], "ip": a["agent"]["ip"]} and "labels" not in a["agent"]
    assert a["cluster"]["node"] == a["manager"]["name"] and a["manager"]["name"].startswith("host-")
    assert a["cluster"]["name"].startswith("host-") and a["cluster"]["name"] != a["cluster"]["node"]
    text = open(out).read().lower()
    for real in ("acme", "kolkata", "soc-mgr01", "vpn-gw"):
        assert real not in text


@pytest.mark.parametrize("as_the_agent_writes", [False, True])
def test_what_only_looks_like_a_name_is_left_as_it_was(tmp_path, as_the_agent_writes):
    r"""A path, a pipe, a registry key, a method call, a time, a network card's address, an outside
    address and the accounts every Windows has: none is a name of the customer's, and each is what a
    verdict can rest on. A rule that says "net user" is not naming the word after it."""
    w = twice if as_the_agent_writes else (lambda x: x)
    kept = {
        "image": r"\Device\HarddiskVolume2\Windows\System32\svchost.exe",
        "targetFilename": r"C:\ProgramData\Microsoft\Windows Defender\Scans\mpcache.bin",
        "pipeName": r"\\.\pipe\lsass",
        "targetObject": r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Updater",
        "commandLine": (r'powershell -c "[System.Convert]::FromBase64String($x); [Math]::Add(1, 2); net user /domain; '
                        r'findstr /r \\d+ C:\Temp\a.txt; ping 2001:4860:4860::8888; ping ::1; dir \\?\C:\Windows"'),
        "parentUser": r"NT AUTHORITY\SYSTEM",
        "currentDirectory": r"System32\drivers\etc",
        "workingDirectory": r"\Scripts\daily",
        "utcTime": "2026-12-07 05:11:33.123",
        "destinationMac": "3c:22:fb:aa:10:9e",
    }
    alert = w(wz("Net user command executed by a process", 5, "92031", wid="9.1",
                 eventdata=dict(kept, user=r"CORP\r.iyer", subjectDomainName="CORP")))
    out = str(tmp_path / "o.json")
    scrub.run(write_lines(tmp_path / "a.json", [alert]), out, str(tmp_path / "n.csv"), KEY)
    a = lines(out)[0]
    ev = a["data"]["win"]["eventdata"]
    assert {k: ev[k] for k in kept} == w(kept)
    assert a["rule"]["description"] == "Net user command executed by a process"
    assert ev["user"].startswith("dom-") and "r.iyer" not in open(out).read()


def test_accounts_in_cloud_sign_in_logs(tmp_path):
    """A GitHub login and organisation, a person's name as a directory shows it, and the account inside
    an AWS identifier. The account number and the key id are not names, and stay: the script's own
    notes say so."""
    alert = wz("AWS CloudTrail: ConsoleLogin", 3, "80202", agent="mgr", wid="10.1", data={
        "aws": {"userIdentity": {"userName": "ci-deployer", "arn": "arn:aws:iam::123456789012:user/ci-deployer",
                                 "accountId": "123456789012", "accessKeyId": "AKIAIOSFODNN7EXAMPLE"}},
        "github": {"actor": "asen-acme", "org": "acmebank-eng", "repo": "acmebank-eng/core-ledger", "action": "repo.download_zip"},
        "okta": {"actor": {"displayName": "Anita Sen", "alternateId": "a.sen@acmebank.example"}},
        "ms-graph": {"appDisplayName": "Office 365 Exchange Online"}})
    out = str(tmp_path / "o.json")
    scrub.run(write_lines(tmp_path / "a.json", [alert]), out, str(tmp_path / "n.csv"), KEY)
    d = lines(out)[0]["data"]
    user = d["aws"]["userIdentity"]["userName"]
    assert user.startswith("user-") and d["aws"]["userIdentity"]["arn"] == f"arn:aws:iam::123456789012:user/{user}"
    assert d["aws"]["userIdentity"]["accessKeyId"] == "AKIAIOSFODNN7EXAMPLE"
    org = d["github"]["org"]
    assert d["github"] == {"actor": d["github"]["actor"], "org": org, "repo": f"{org}/core-ledger", "action": "repo.download_zip"}
    assert d["github"]["actor"].startswith("user-") and org.startswith("dom-")
    assert d["okta"]["actor"]["displayName"].startswith("user-") and d["okta"]["actor"]["alternateId"].startswith("user-")
    assert d["ms-graph"] == {"appDisplayName": "Office 365 Exchange Online"}
    text = open(out).read().lower()
    for real in ("ci-deployer", "asen-acme", "acmebank", "anita", "a.sen"):
        assert real not in text


def test_a_long_run_of_slashes_does_not_stall_it(tmp_path):
    """A web scanner's request can be thousands of slashes. Looking for /home/name in it used to cost
    the length of the run squared: twenty thousand backslashes took eight seconds, and a file has
    many alerts. Each run is now tried once."""
    import time
    alerts = [wz("Web server 400 error code.", 5, "31101", agent="web-1", wid=f"11.{i}", data={"url": run * 100000 + "home/r.iyer"})
              for i, run in enumerate(("/", "\\", "/\\", ":", "a.", "x@"))]
    started = time.time()
    out = str(tmp_path / "o.json")
    scrub.run(write_lines(tmp_path / "a.json", alerts), out, str(tmp_path / "n.csv"), KEY)
    assert time.time() - started < 20, "this takes a fraction of a second when no pattern is quadratic"
    a = lines(out)[0]
    assert a["data"]["url"].startswith("/" * 100000 + "home/user-") and "r.iyer" not in a["data"]["url"]


def test_it_reads_a_rotated_file_and_passes_over_what_is_not_an_alert(tmp_path, capsys):
    src = str(tmp_path / "ossec-alerts-08.json.gz")
    with gzip.open(src, "wt") as f:
        f.write(json.dumps(wz(wid="5.1")) + "\nnot json at all\n\n[1, 2]\n" + json.dumps(wz(wid="5.2")) + "\n")
    assert scrub.main([src]) == 0
    assert len(lines(tmp_path / "ossec-alerts-08.scrubbed.json")) == 2
    said = capsys.readouterr().out
    assert "Read 2 alerts" in said and "passed over 2 lines" in said and "Keep private" in said
    with pytest.raises(SystemExit):
        scrub.main([str(tmp_path / "nothing-here.json")])
    with pytest.raises(SystemExit):
        scrub.main([src, "--out", src])
