#!/usr/bin/env python3
# Compare DNS records with a deliberately created local baseline.
# Author: Stijn Jonker (sjcjonker) | https://github.com/sjcjonker
# Usage: ./check_domain_dns.py example.com
# Requires dnspython; --baseline initializes and --update replaces state. Help: --help.
# Nagios exit codes: 0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN.
"""Nagios DNS record integrity checker (requires python3-dnspython)."""
import argparse
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import signal
import tempfile
import time
from datetime import datetime, timezone

try:
    import dns.exception
    import dns.flags
    import dns.message
    import dns.query
    import dns.rcode
    import dns.resolver
except ImportError:
    print("UNKNOWN - missing dnspython; install python3-dnspython")
    sys.exit(3)

OK, WARNING, CRITICAL, UNKNOWN = range(4)
EXCLUDES = {"apex", "ns", "mx", "caa", "www"}


def domain_name(value):
    name = value.strip().rstrip(".").lower()
    try:
        name = name.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if len(name) > 253 or not re.fullmatch(rf"(?:{label}\.)+{label}", name):
        raise argparse.ArgumentTypeError("invalid domain")
    return name


def parse_selectors(value):
    names = [name.strip().lower() for name in value.split(",")]
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if any(not re.fullmatch(rf"{label}(?:\.{label})*", name) for name in names):
        raise argparse.ArgumentTypeError("expected comma-separated DKIM selectors")
    return sorted(set(names))


def make_plan(domain, excludes, mail=False, selectors=()):
    plan = {}
    for typ in ("NS", "MX", "CAA"):
        if typ.lower() not in excludes:
            plan[f"{domain}.|{typ}"] = (domain + ".", typ)
    for scope, name in (("apex", domain), ("www", "www." + domain)):
        if scope not in excludes:
            for typ in ("A", "AAAA"):
                plan[f"{name}.|{typ}"] = (name + ".", typ)
    if mail:
        for prefix, types in (
            ("", ("SPF",)), ("_dmarc.", ("DMARC", "CNAME")),
            ("_mta-sts.", ("MTA-STS", "CNAME")), ("_smtp._tls.", ("TLS-RPT", "CNAME")),
            ("mta-sts.", ("CNAME",)),
        ):
            name = prefix + domain + "."
            for typ in types:
                plan[f"{name}|{typ}"] = (name, typ)
        for selector in selectors:
            name = f"{selector}._domainkey.{domain}."
            plan[f"{name}|CNAME"] = (name, "CNAME")
            plan[f"{name}|DKIM"] = (name, "DKIM")
    return plan


def canonical(record, typ):
    if typ == "NS":
        return record.target.to_text().lower()
    if typ == "MX":
        return f"{record.preference} {record.exchange.to_text().lower()}"
    if typ in ("A", "AAAA"):
        return str(ipaddress.ip_address(record.address))
    if typ == "CAA":
        return f"{record.flags} {record.tag.decode('ascii').lower()} {record.value.hex()}"
    if typ == "CNAME":
        return record.target.to_text().lower()
    raise ValueError(typ)


def canonical_txt(records, typ):
    values = []
    for rr in records:
        value = b"".join(rr.strings).decode("ascii", errors="replace").strip()
        if typ == "SPF" and re.match(r"^v=spf1(?:\s|$)", value, re.I):
            values.append(" ".join(value.split()))
        elif typ == "DKIM":
            # A revoked key has an empty p=. Ignore unrelated TXT records.
            fields = [field.strip().partition("=") for field in value.split(";") if field.strip()]
            tags = {k.strip(): v.strip() for k, sep, v in fields if sep}
            if "p" not in tags and tags.get("v") != "DKIM1":
                continue
            if len(tags) != len(fields) or tags.get("v", "DKIM1") != "DKIM1":
                return ["invalid"]
            key = "".join(tags.get("p", "").split())
            if not key:
                values.append("inactive")
                continue
            try:
                base64.b64decode(key, validate=True)
            except ValueError:
                return ["invalid"]
            values.append(hashlib.sha256(value.encode()).hexdigest())
        elif typ in ("DMARC", "MTA-STS", "TLS-RPT"):
            version = {"DMARC": "DMARC1", "MTA-STS": "STSv1", "TLS-RPT": "TLSRPTv1"}[typ]
            fields = [tuple(part.strip() for part in tag.split("=", 1))
                      for tag in value.rstrip(";").split(";")]
            if not fields or len(fields[0]) != 2 or tuple(part.lower() for part in fields[0]) != ("v", version.lower()):
                continue
            tags = dict(field for field in fields if len(field) == 2 and all(field))
            if len(tags) != len(fields) or tags.get("v") != version:
                values.append("invalid " + version)
            elif typ == "MTA-STS":
                # The policy ID changes on publication and is not integrity state.
                values.append(version if re.fullmatch(r"[A-Za-z0-9._~-]{1,32}", tags.get("id", ""))
                              else "invalid " + version)
            elif typ == "DMARC" and tags.get("p") not in {"none", "quarantine", "reject"}:
                values.append("invalid " + version)
            elif typ == "TLS-RPT" and not all(re.match(r"^(?:mailto:|https://)\S+$", uri.strip())
                                               for uri in tags.get("rua", "").split(",")):
                values.append("invalid " + version)
            else:
                values.append("; ".join(f"{key}={tags[key]}" for key in ["v", *sorted(tags.keys() - {"v"})]))
    if typ == "DKIM" and len(values) > 1:
        return ["invalid"]
    if typ in {"SPF", "DMARC", "MTA-STS", "TLS-RPT"} and len(values) > 1:
        return [f"multiple {typ} records"]
    return sorted(set(values))


def mail_errors(domain, selectors, records):
    def values(owner, typ):
        return records.get(f"{owner}{domain}.|{typ}", [])

    errors = []
    for owner, typ, prefix, required in (
        ("", "SPF", "v=spf1", True),
        ("_dmarc.", "DMARC", "v=DMARC1", True),
        ("_mta-sts.", "MTA-STS", "STSv1", False),
        ("_smtp._tls.", "TLS-RPT", "v=TLSRPTv1", False),
    ):
        records_for_type = values(owner, typ)
        if (required or records_for_type) and (
            len(records_for_type) != 1 or not records_for_type[0].startswith(prefix)
        ):
            errors.append(f"{typ}: expected one valid policy")
    active = False
    for selector in selectors:
        owner = f"{selector}._domainkey."
        keys = values(owner, "DKIM")
        if keys == ["invalid"]:
            errors.append(f"{selector}: invalid DKIM record")
        elif keys and keys != ["inactive"]:
            active = True
        # Compare delegated aliases, not provider-managed key material.
        if values(owner, "CNAME"):
            records[f"{owner}{domain}.|DKIM"] = []
    if selectors and not active:
        errors.append("DKIM: no active selector key")
    return errors


def resolver_for(server, timeout):
    resolver = dns.resolver.Resolver(configure=server is None)
    if server:
        resolver.nameservers = [str(server)]
    resolver.timeout = min(timeout, 3)
    resolver.lifetime = timeout
    resolver.use_search_by_default = False
    return resolver


def query_plan(plan, resolver):
    records, errors = {}, {}
    for key, (name, typ) in plan.items():
        extra = typ in {"SPF", "DMARC", "MTA-STS", "TLS-RPT", "DKIM", "CNAME"}
        query_type = typ if not extra or typ == "CNAME" else "TXT"
        try:
            answer = resolver.resolve(name, query_type, search=False, raise_on_no_answer=False)
            if answer.rrset is None:
                records[key] = []
            elif query_type == "TXT":
                records[key] = canonical_txt(answer, typ)
            else:
                records[key] = sorted({canonical(record, typ) for record in answer})
        except dns.resolver.NXDOMAIN as exc:
            if extra and typ != "SPF":
                records[key] = []
            else:
                errors[key] = f"NXDOMAIN: {exc}"
        except (dns.exception.DNSException, OSError) as exc:
            errors[key] = f"{type(exc).__name__}: {exc}"
    return records, errors


def dnssec_result(domain, resolver, *, transient=CRITICAL):
    # The trusted resolver validates the SOA. Its AD flag covers this answer only.
    resolver.use_edns(edns=0, ednsflags=dns.flags.DO, payload=1232)
    try:
        answer = resolver.resolve(domain + ".", "SOA", search=False)
    except dns.resolver.NoNameservers:
        return CRITICAL, "validating resolver failed to resolve SOA (check DNSSEC and authoritative DNS)"
    except (dns.exception.DNSException, OSError) as exc:
        return transient, f"DNSSEC SOA query failed: {exc}"
    if not answer.response.flags & dns.flags.AD:
        return CRITICAL, "validating resolver did not authenticate the SOA"
    return OK, "SOA authenticated by the validating resolver"


def differences(expected, actual):
    changes = []
    for key in sorted(expected.keys() & actual.keys()):
        old, new = set(expected[key]), set(actual[key])
        if old != new:
            parts = []
            if new - old:
                parts.append("added " + ",".join(sorted(new - old)))
            if old - new:
                parts.append("removed " + ",".join(sorted(old - new)))
            changes.append(f"{key}: " + "; ".join(parts))
    return changes


def state_path(directory, domain):
    return Path(directory) / (domain + ".json")


def save_state(path, document, overwrite):
    path.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    if path.is_symlink():
        raise ValueError("baseline path must not be a symlink")
    if path.exists() and not overwrite:
        raise FileExistsError(f"{path} already exists; use --update")
    fd, temporary = tempfile.mkstemp(prefix=".dns-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            os.fchmod(handle.fileno(), 0o640)
            json.dump(document, handle, sort_keys=True, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def load_state(path, domain):
    if path.is_symlink():
        raise ValueError("baseline path must not be a symlink")
    with path.open(encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError("invalid baseline document")
    if data.get("schema") != 4 or data.get("domain") != domain:
        raise ValueError("expected schema 4 for this domain, check the baseline before upgrading")
    excludes, mail, selectors = data["exclude"], data["mail"], data["selectors"]
    if not isinstance(excludes, list) or set(excludes) - EXCLUDES:
        raise ValueError("invalid exclusions")
    if type(mail) is not bool or type(data["dnssec"]) is not bool:
        raise ValueError("invalid mail or DNSSEC flag")
    if not isinstance(selectors, list) or not all(isinstance(s, str) for s in selectors):
        raise ValueError("invalid selectors")
    if (mail and "mx" in excludes) or (not mail and (selectors or data["dnssec"])):
        raise ValueError("inconsistent mail settings")
    plan = make_plan(domain, excludes, mail, selectors)
    records = data["records"]
    # differences() compares common owners only, so reject incomplete baselines here.
    if not isinstance(records, dict) or records.keys() != plan.keys() or any(
        not isinstance(value, list) or any(not isinstance(item, str) for item in value)
        for value in records.values()
    ):
        raise ValueError("invalid baseline records")
    return data, plan


def report(status, summary, details=()):
    label = ("OK", "WARNING", "CRITICAL", "UNKNOWN")[status]
    print(f"{label} - {summary}")
    for detail in details:
        print(str(detail).replace("\n", " ")[:1200])
    return status


def authoritative_soa(domain, resolver, timeout):
    deadline = time.monotonic() + 15
    names = {rr.target.to_text() for rr in resolver.resolve(domain + ".", "NS", search=False)}
    question = dns.message.make_query(domain + ".", "SOA", flags=0)
    serials, unreachable = {}, []
    for name in sorted(names):
        for typ in ("A", "AAAA"):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                addresses = resolver.resolve(name, typ, search=False, lifetime=min(timeout, remaining))
            except (dns.exception.DNSException, OSError):
                continue
            for record in addresses:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                try:
                    answer, _ = dns.query.udp_with_fallback(question, record.address,
                                                            timeout=min(2, timeout, remaining))
                    if answer.flags & dns.flags.AA and answer.rcode() == dns.rcode.NOERROR:
                        rrset = answer.get_rrset(answer.answer, question.question[0].name, "IN", "SOA")
                        if rrset is not None and len(rrset) == 1:
                            serials[name] = rrset[0].serial
                            break
                except (dns.exception.DNSException, OSError):
                    continue
            if name in serials:
                break
        if name not in serials:
            unreachable.append(name)
    if not names or unreachable:
        return report(CRITICAL, f"{domain}: missing authoritative SOA from {', '.join(unreachable) or 'all nameservers'}")
    if len(set(serials.values())) > 1:
        detail = ", ".join(f"{host}={serial}" for host, serial in serials.items())
        return report(WARNING, f"{domain}: SOA serials disagree: {detail}")
    return report(OK, f"{domain}: {len(serials)} authoritative nameservers agree on SOA serial {next(iter(serials.values()))}")


def run_monitor(args):
    try:
        resolver = resolver_for(args.single_check, args.timeout)
        if args.dnssec:
            status, detail = dnssec_result(args.domain, resolver)
            return report(status, f"{args.domain}: {detail}")
        return authoritative_soa(args.domain, resolver, args.timeout)
    except (dns.exception.DNSException, OSError, ValueError, KeyError, TypeError) as exc:
        return report(CRITICAL, f"{args.domain}: {type(exc).__name__}: {exc}")


class OverallDeadline(Exception):
    pass


def deadline_expired(*_):
    raise OverallDeadline()


def main(argv=None):
    previous = signal.signal(signal.SIGALRM, deadline_expired)
    try:
        # One budget covers both resolvers. Each lookup also has its own lifetime.
        signal.setitimer(signal.ITIMER_REAL, 25)
        return run_check(argv)
    except OverallDeadline:
        return report(UNKNOWN, "overall 25s check deadline exceeded")
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def run_check(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("domain", type=domain_name)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--baseline", "--initial", action="store_true")
    modes.add_argument("--update", action="store_true")
    modes.add_argument("--soa-consistency", action="store_true")
    parser.add_argument("--exclude", action="append", default=[], help="comma-separated: apex,ns,mx,caa,www")
    servers = parser.add_mutually_exclusive_group()
    servers.add_argument("--single-check", metavar="IP", type=ipaddress.ip_address)
    servers.add_argument("--double-check", metavar="IP", type=ipaddress.ip_address)
    parser.add_argument("--state-dir", default="/var/lib/nagios4/check-domain-dns")
    parser.add_argument("--timeout", type=float, default=4)
    parser.add_argument("--mail", action="store_true", help="track mail policies and MX")
    parser.add_argument("--dkim", type=parse_selectors, metavar="SELECTORS",
                        help="comma-separated DKIM selectors for --mail")
    parser.add_argument("--dnssec", action=argparse.BooleanOptionalAction, default=None,
                        help="check for an authenticated SOA, or require it when creating or updating a mail baseline")
    parser.add_argument("--preview", action="store_true", help="show baseline creation or update without writing")
    args = parser.parse_args(argv)
    writes_baseline = args.baseline or args.update
    standalone_dnssec = args.dnssec is True and not writes_baseline
    if args.preview and not writes_baseline:
        parser.error("--preview requires --baseline or --update")
    if args.dnssec is False and not writes_baseline:
        parser.error("--no-dnssec requires --baseline or --update")
    if standalone_dnssec and args.soa_consistency:
        parser.error("--dnssec cannot be combined with another standalone check")
    if args.mail and (standalone_dnssec or args.soa_consistency):
        parser.error("--mail requires a baseline operation")
    if args.dkim and not args.mail:
        parser.error("--dkim requires --mail")
    if not 0 < args.timeout <= 30:
        parser.error("--timeout must be greater than 0 and no more than 30")
    excludes = {item.strip().lower() for entry in args.exclude for item in entry.split(",")}
    if excludes - EXCLUDES:
        parser.error("invalid --exclude: " + ",".join(sorted(excludes - EXCLUDES)))
    if excludes and not writes_baseline:
        parser.error("--exclude only valid for --baseline or --update")
    if standalone_dnssec and not args.single_check:
        parser.error("--dnssec requires an explicit validating resolver via --single-check")
    if standalone_dnssec or args.soa_consistency:
        if args.double_check:
            parser.error("resolver option is incompatible with the selected check")
        return run_monitor(args)
    path = state_path(args.state_dir, args.domain)
    resolver_mode = (
        f"single-check {args.single_check}" if args.single_check
        else f"double-check local + {args.double_check}" if args.double_check
        else "local resolver"
    )

    def report_mode(status, summary, details=()):
        return report(status, f"{summary} [resolver: {resolver_mode}]", details)

    try:
        stored = {}
        if not args.baseline:
            stored, plan = load_state(path, args.domain)
        mail = stored.get("mail", False)
        selectors = stored.get("selectors", [])
        require_dnssec = stored.get("dnssec", False)
        if writes_baseline:
            if not excludes:
                excludes = set(stored.get("exclude", []))
            if args.mail:
                mail = True
                selectors = args.dkim or []
            if args.dnssec is not None:
                require_dnssec = args.dnssec
            if mail and "mx" in excludes:
                return report_mode(UNKNOWN, "mail checks require MX")
            plan = make_plan(args.domain, excludes, mail, selectors)
        elif args.mail and (not mail or (args.dkim or []) != selectors):
            return report_mode(UNKNOWN, "mail settings differ from baseline, review --update --preview")
        if not plan:
            return report_mode(UNKNOWN, "no record groups selected")
        if require_dnssec and (not mail or not (args.single_check or args.double_check)):
            return report_mode(UNKNOWN, "DNSSEC requires --mail and an explicit validating resolver")
        # Check both views before comparing them. The explicit resolver runs last
        # so the DNSSEC probe never relies on the system resolver in double mode.
        servers = [args.single_check]
        if args.double_check:
            servers.append(args.double_check)
        records = None
        for server in servers:
            resolver = resolver_for(server, args.timeout)
            current, errors = query_plan(plan, resolver)
            if errors:
                details = [f"{k}: {v}" for k, v in sorted(errors.items())]
                return report_mode(WARNING, f"{args.domain}: DNS query failures on {server or 'local'}", details)
            if mail:
                findings = mail_errors(args.domain, selectors, current)
                if findings:
                    return report_mode(CRITICAL, f"{args.domain} ({server or 'local'}): " + "; ".join(findings))
            if records is not None:
                diff = differences(records, current)
                if diff:
                    return report_mode(CRITICAL, f"{args.domain}: local DNS differs from {server}", diff)
            records = current
        if require_dnssec:
            status, detail = dnssec_result(args.domain, resolver, transient=WARNING)
            if status != OK:
                return report_mode(status, f"{args.domain}: {detail}")
        if writes_baseline:
            document = {
                "schema": 4, "domain": args.domain, "exclude": sorted(excludes),
                "mail": mail, "selectors": selectors, "dnssec": require_dnssec,
                "updated_utc": datetime.now(timezone.utc).isoformat(), "records": records
            }
            if args.preview:
                if args.baseline and path.exists():
                    return report_mode(UNKNOWN, f"{path} already exists; use --update")
                prior = stored.get("records", {})
                details = differences(prior, records)
                details += [f"{key}: newly tracked {', '.join(records[key]) or '(absent)'}"
                            for key in sorted(records.keys() - prior.keys())]
                details += [f"{key}: no longer tracked" for key in sorted(prior.keys() - records.keys())]
                settings = f", mail, DKIM {selectors}, DNSSEC {'required' if require_dnssec else 'optional'}" if mail else ""
                return report_mode(OK, f"{args.domain}: baseline preview ({len(records)} record sets{settings})",
                                   details)
            save_state(path, document, overwrite=args.update)
            return report_mode(OK, f"{args.domain}: baseline {'updated' if args.update else 'created'} ({len(records)} record sets)")
        diff = differences(stored["records"], records)
        if diff:
            return report_mode(CRITICAL, f"{args.domain}: {len(diff)} DNS record sets changed", diff)
        return report_mode(OK, f"{args.domain}: {len(records)} DNS record sets match baseline")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return report_mode(UNKNOWN, f"{args.domain}: {type(exc).__name__}: {exc}")


if __name__ == "__main__":
    sys.exit(main())
