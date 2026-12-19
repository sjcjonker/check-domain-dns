# check-domain-dns

A Nagios plugin that compares DNS records with a reviewed JSON baseline for each domain. Run it with the local resolver, use a specific resolver or compare both answers. Optional checks cover mail DNS, the DNSSEC authenticated-data flag and SOA serials.

> [!IMPORTANT]
> **Upgrading from 1.x?** Version 2 requires schema 4. An old baseline returns UNKNOWN. Follow [Upgrade from 1.x](#upgrade-from-1x) before replacing the running plugin.

## Install on Debian

Use Linux with Python 3.9 or later and dnspython 2.x. Adjust paths and the service account for your installation. Run these commands from the source directory.

```sh
sudo apt-get install python3-dnspython
sudo install -o root -g root -m 0755 check_domain_dns.py /usr/lib/nagios/plugins/check_domain_dns.py
sudo install -d -o root -g nagios -m 0750 /var/lib/nagios4/check-domain-dns
```

## Create and check a baseline

Replace the example domain and resolver. Preview the records and verify them against an independent source before saving.

```sh
plugin=/usr/lib/nagios/plugins/check_domain_dns.py
sudo "$plugin" example.org --baseline --double-check 1.1.1.1 --preview
```

After review, create the baseline and give Nagios read access.

```sh
sudo "$plugin" example.org --baseline --double-check 1.1.1.1 &&
sudo chown root:nagios /var/lib/nagios4/check-domain-dns/example.org.json &&
sudo chmod 0640 /var/lib/nagios4/check-domain-dns/example.org.json &&
sudo -u nagios "$plugin" example.org --double-check 1.1.1.1
```

The check compares NS, MX and CAA at the apex, plus A and AAAA at the apex and www. Record order and duplicates do not affect comparisons. An empty answer is distinct from a query failure. Normal checks never write baselines.

| Option | Behaviour |
| --- | --- |
| `--single-check IP` | Query only the specified resolver. The default is the system resolver. |
| `--double-check IP` | Require the local and specified resolver to agree. CDNs, caching and geographic answers can cause legitimate differences. |
| `--exclude www,caa` | Omit groups on creation or update. Available groups are apex, www, ns, mx and caa. Mail monitoring requires MX. |
| `--state-dir DIR` | Choose where to read or write the per-domain JSON files. |
| `--baseline` | Create a baseline. Refuse an existing file. |
| `--update` | Replace an existing baseline after querying DNS again. Retain exclusions unless explicitly changed. |
| `--preview` | Show a proposed creation or update without writing. |

**Review every update.** A write fetches fresh answers, so check the saved result too. A replacement is atomic and creates a new file. Restore the group and permissions after each update. Keep the directory writable only by trusted administrators.

## Upgrade from 1.x

The public 1.x format stores the same core record sets. You can preserve them without any DNS queries. Back up the current plugin and state directory together. Run this one-time example on a trusted host with the default Debian paths. It writes only to a **new** sibling directory, refuses symlinks and stops on unexpected input. If it stops, do not activate the partial directory.

```sh
sudo python3 -I - <<'PY'
import json, os, shutil
from pathlib import Path

src = Path("/var/lib/nagios4/check-domain-dns")
dst = src.with_name("check-domain-dns-v2")
files = sorted(src.glob("*.json"))
if src.is_symlink() or not files:
    raise SystemExit("Check the source directory")
dst.mkdir(mode=0o700)
for old in files:
    if old.is_symlink() or not old.is_file():
        raise SystemExit(f"Unexpected file {old}")
    data = json.loads(old.read_text())
    if data.get("schema") != 1 or data.get("domain") != old.stem:
        raise SystemExit(f"Check schema and domain in {old}")
    data.update(schema=4, mail=False, selectors=[], dnssec=False)
    new = dst / old.name
    with new.open("x") as stream:
        json.dump(data, stream, indent=2, sort_keys=True)
        os.fchmod(stream.fileno(), 0o640)
    shutil.chown(new, "root", "nagios")
shutil.chown(dst, "root", "nagios")
dst.chmod(0o750)
print(f"Staged {len(files)} baselines in {dst}")
PY
```

Run the candidate from a directory accessible to Nagios. Check each domain with its existing resolver options before switching.

```sh
sudo -u nagios ./check_domain_dns.py example.org --state-dir /var/lib/nagios4/check-domain-dns-v2 --double-check 1.1.1.1
```

Activate the new plugin and state directory together in a maintenance window. Set `--state-dir` to the new directory in each command or move the staged directory into the default location after preserving the original. For rollback, restore the previous plugin **and** its state directory. Enable mail checks separately after the upgrade.

## Mail and DKIM

`--mail` requires SPF and DMARC and tracks MTA-STS discovery, TLS-RPT and related CNAMEs, including absent records. The HTTPS policy file is outside the scope of this check. DKIM selectors are optional.

```sh
sudo "$plugin" example.org --update --mail --dkim one,two --double-check 1.1.1.1 --preview
```

Review the new records. Repeat without `--preview` to save and restore the file permissions. Use the following command to monitor the result.

```sh
sudo -u nagios "$plugin" example.org --mail --dkim one,two --double-check 1.1.1.1
```

Supply selector names without the domain or `_domainkey`. Each resolver must see at least one active key among the selected names. This tests publication of nonempty base64 key data. It does not verify signatures. Empty keys are inactive. The plugin pins CNAME targets and permits key rotation behind them. Direct TXT records are fingerprinted, so rotation requires review.

Without mail options the saved settings apply. An explicit `--mail` check with different selectors returns UNKNOWN. **An update with `--mail` and no `--dkim` clears the selector list.**

## Standalone DNS checks

```sh
./check_domain_dns.py example.org --dnssec --single-check 1.1.1.1
./check_domain_dns.py example.org --soa-consistency
```

- DNSSEC checks the AD flag on the SOA answer from an explicitly trusted validating resolver. This does not locally validate signatures or authenticate every record in the baseline. With `--baseline` or `--update`, use `--mail --dnssec` and an explicit resolver to persist this requirement. Otherwise `--dnssec` runs the standalone probe.
- SOA consistency queries the advertised authoritative nameservers directly. Different serials give WARNING. Missing authoritative answers give CRITICAL.

## Nagios operation

Set the Nagios command timeout above the 25-second overall plugin deadline. The per-query timeout defaults to 4 seconds. With `max_check_attempts 1`, both WARNING and CRITICAL become hard states immediately.

| Exit | Typical result |
| --- | --- |
| 0 OK | Baseline matches or standalone check succeeds |
| 1 WARNING | Baseline query failure or SOA serial disagreement |
| 2 CRITICAL | Record change, resolver disagreement, failed policy or missing authoritative answer |
| 3 UNKNOWN | Missing or incompatible baseline, or overall deadline exceeded |

## Tests

```sh
python3 -B -m unittest discover -s tests -v
```

## License

Licensed under the GNU General Public License v3.0 or later (`GPL-3.0-or-later`). See [LICENSE](LICENSE).

## Upstream references

- [dnspython documentation](https://dnspython.readthedocs.io/en/latest/)
