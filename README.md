# wazuh-scrub

Replace the names in a Wazuh alert file before it leaves your server.

It is one Python file with no dependencies. You run it on a copy of `alerts.json`. Machine names, account
names, group names, internal addresses and email addresses are replaced with stand-ins, the same way every
time, so the file still reads as one story. Rule ids, levels, times, command lines and file hashes stay as
they are, so a detection that fired on the original fires on the copy.

## Why

Sooner or later you want someone else to look at your alerts: a second opinion, a tuning review, a bug
report to a vendor, a public dataset. The alerts carry your machine names, your people's accounts and the
shape of your network. This takes those out and keeps what the analysis needs.

## Use it

On the Wazuh server, with Python 3.8 or later (tested on 3.8 to 3.13):

```
sudo cp /var/ossec/logs/alerts/alerts.json ~/alerts-day.json
python3 wazuh_scrub.py ~/alerts-day.json
```

It writes two files beside the input:

| File | What it is |
| --- | --- |
| `alerts-day.scrubbed.json` | The file to send. |
| `alerts-day.names.csv` | Which stand-in is which real name. It stays with you. |

It also reads a rotated file such as `ossec-alerts-08.json.gz`.

## What it replaces

| Kind | Before | After |
| --- | --- | --- |
| Machine names | `FIN-LAPTOP-07` | `host-4cd41da7` |
| Account names | `CORP\r.iyer` | `dom-4363753a\user-f13bcab3` |
| Group names | `finance-admins` | `group-9d04be11` |
| Internal addresses | `10.20.4.17` | another address in `10.0.0.0/8` |
| Email addresses | `r.iyer@corp.example` | `user-f13bcab3@dom-feeef83c.example` |

It finds the same values inside command lines, paths and descriptions and replaces them there too. In that
text it also knows a name by what stands around it: the server in `\\SERVER\share`, the account in
`CORP\account`, `account@server`, `/user:account` and `net user account`, and the folder under `Users` or
`home`.

Raw log lines and Windows event messages are dropped unless you pass `--keep-logs`. The labels a provider
puts on its agents are always dropped, because they often hold a customer's name.

A made-up file and its result are in [`examples/`](examples/).

## What it leaves alone

Rule ids, levels, groups and descriptions, times, command lines (but for the names in them), file hashes,
ports and outside addresses. Accounts every system has, such as `root` and `SYSTEM`, stay as they are, so
"root signed in" still reads as root.

## What it does not replace

Identifiers that are not names: Windows SIDs, cloud account numbers, access key ids and network card (MAC)
addresses. And the names of things other than machines, accounts and groups: a share, a database, a code
repository, a cloud project. A name of yours can be part of one of those.

## This is not a guarantee

It replaces what it recognises, by field and by pattern. A name in a field it does not know, or written in
the middle of a sentence with nothing to mark it, stays. **Read some of the result before you send it.**

## Options

| Option | What it does |
| --- | --- |
| `--out FILE` | Where to write the scrubbed file. |
| `--names FILE` | Where to write the names file. |
| `--key-file FILE` | Keep the secret in this file, so the same name gets the same stand-in in every file you scrub. Without it, each run has a key of its own and a stand-in cannot be traced from one file to the next. |
| `--hide-outside-addresses` | Replace outside addresses too. A reader then cannot tell an attack from outside from one from inside. |
| `--keep-logs` | Keep raw log lines and Windows messages, with the names in them replaced. |

## Tests

```
pip install pytest
pytest
```

The tests use made-up alerts only. They check that each kind of name is replaced everywhere it appears, that
one name always gets one stand-in, and that paths, registry keys, pipes, times and outside addresses are
left as they were.

## Found a name it missed?

Open an issue with a **made-up** alert that shows the pattern. Never paste a real one. See
[SECURITY.md](SECURITY.md).

## Where it comes from

It was written for [Triagle](https://triagle.tech), which reads Wazuh alerts, closes the routine ones with a
written reason and brings the rest to a person. The scrubber is how a team can send Triagle a day of alerts
for a noise audit without sending its names.

## Licence

Apache-2.0. See [LICENSE](LICENSE).
