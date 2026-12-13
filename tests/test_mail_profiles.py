import contextlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import dns.flags
import dns.rrset
import dns.resolver

import check_domain_dns as plugin


class MailChecks(unittest.TestCase):
    domain = "example.com"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name) / "example.com.json"
        self.excludes = set()
        self.options = ("--mail", "--dkim", "one,two")
        self.apex = "example.com.|"
        self.records = {key: [] for key in plugin.make_plan(self.domain, self.excludes, True, ["one", "two"])}
        self.records[self.apex + "MX"] = ["10 mx.example.net."]
        self.records[self.apex + "SPF"] = ["v=spf1 -all"]
        self.records["_dmarc." + self.apex + "DMARC"] = ["v=DMARC1; p=reject; rua=mailto:a@example.com"]
        self.records["_mta-sts." + self.apex + "MTA-STS"] = ["STSv1"]
        self.records["_smtp._tls." + self.apex + "TLS-RPT"] = ["v=TLSRPTv1; rua=mailto:a@example.com"]
        for s in ("one", "two"):
            self.records[f"{s}._domainkey.example.com.|CNAME"] = [f"{s}.example.net."]
        self.key = "one._domainkey.example.com.|DKIM"
        self.records[self.key] = ["active-digest"]

    def run_cli(self, *args):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = plugin.main([self.domain, "--state-dir", self.tmp.name, *args])
        return status, output.getvalue()

    def test_existing_baseline_migrates_only_on_explicit_update(self):
        original = {key: self.records[key] for key in plugin.make_plan(self.domain, self.excludes)}
        plugin.save_state(self.state, {
            "schema": 4, "mail": False, "selectors": [], "dnssec": False, "domain": self.domain, "exclude": [], "records": original,
        }, overwrite=False)
        initial = self.state.read_bytes()

        def answer(plan, *_args):
            return {key: self.records[key] for key in plan}, {}

        with patch.object(plugin, "query_plan", side_effect=answer), patch.object(plugin, "resolver_for"):
            self.assertEqual(self.run_cli()[0], plugin.OK)
            self.assertEqual(self.run_cli(*self.options)[0], plugin.UNKNOWN)
            status, details = self.run_cli("--update", *self.options, "--preview")
            self.assertEqual(status, plugin.OK)
            self.assertIn("newly tracked", details)
            self.assertEqual(self.state.read_bytes(), initial)
            self.assertEqual(self.run_cli("--update", *self.options)[0], plugin.OK)
            self.assertEqual(self.run_cli(*self.options)[0], plugin.OK)
            self.records["_dmarc." + self.apex + "DMARC"] = ["v=DMARC1; p=reject; rua=mailto:b@example.com"]
            self.assertEqual(self.run_cli()[0], plugin.CRITICAL)
            self.assertEqual(plugin.load_state(self.state, self.domain)[0]["selectors"], ["one", "two"])

    def test_old_schemas_are_never_overwritten(self):
        for version in (1, 2, 3):
            plugin.save_state(self.state, {"schema": version, "domain": self.domain}, True)
            before = self.state.read_bytes()
            self.assertEqual(self.run_cli("--update", *self.options)[0], plugin.UNKNOWN)
            self.assertEqual(self.state.read_bytes(), before)

    def test_missing_record_is_not_a_match(self):
        with patch.object(plugin, "query_plan", side_effect=lambda *_: (self.records.copy(), {})), patch.object(plugin, "resolver_for"):
            self.assertEqual(self.run_cli("--baseline", *self.options)[0], plugin.OK)
            data, _ = plugin.load_state(self.state, self.domain)
            del data["records"][self.key]
            plugin.save_state(self.state, data, True)
            self.assertEqual(self.run_cli()[0], plugin.UNKNOWN)

    def test_rotation_and_second_resolver(self):
        def answer(*_):
            return self.records.copy(), {}

        with patch.object(plugin, "query_plan", side_effect=answer) as query, patch.object(plugin, "resolver_for"):
            self.assertEqual(self.run_cli("--baseline", *self.options)[0], plugin.OK)
            self.records[self.key] = ["inactive"]
            self.records["two._domainkey.example.com.|DKIM"] = ["new-key"]
            self.assertEqual(self.run_cli(*self.options)[0], plugin.OK)
            query.side_effect = [answer(), ({**self.records, "two._domainkey.example.com.|DKIM": []}, {})]
            self.assertEqual(self.run_cli(*self.options, "--double-check", "1.1.1.1")[0], plugin.CRITICAL)

    def test_direct_key_is_pinned(self):
        self.records["one._domainkey.example.com.|CNAME"] = []
        with patch.object(plugin, "query_plan", side_effect=lambda *_: (self.records.copy(), {})), patch.object(plugin, "resolver_for"):
            self.assertEqual(self.run_cli("--baseline", *self.options)[0], plugin.OK)
            self.records[self.key] = ["changed"]
            self.assertEqual(self.run_cli()[0], plugin.CRITICAL)

    def test_dkim_txt(self):
        def read(txt):
            rr = dns.rrset.from_text("one._domainkey.example.com.", 30, "IN", "TXT", txt)
            return plugin.canonical_txt(rr, "DKIM")
        self.assertEqual(read('"v=DKIM1; p="'), ["inactive"])
        self.assertEqual(read('"v=DKIM1; p=!"'), ["invalid"])
        self.assertEqual(len(read('"v=DKIM1; p=" "YWJj"')[0]), 64)
        self.assertEqual(read('"unrelated"'), [])

    def test_split_txt_and_rolling_policy_id(self):
        def txt(typ, *records):
            return plugin.canonical_txt(dns.rrset.from_text("example.com.", 30, "IN", "TXT", *records), typ)

        self.assertEqual(txt("SPF", '"v=spf1 " "-all"', '"unrelated"'), ["v=spf1 -all"])
        self.assertEqual(txt("DMARC", '"v=DMARC1; rua=mailto:s@example.com; p=reject"'),
                         ["v=DMARC1; p=reject; rua=mailto:s@example.com"])
        self.assertEqual(txt("MTA-STS", '"v=STSv1; id=20261205-01"'), txt("MTA-STS", '"v=STSv1; id=newid"'))
        self.assertEqual(txt("TLS-RPT", '"v=TLSRPTv1; rua=bad"'), ["invalid TLSRPTv1"])
        self.assertEqual(txt("DMARC", '"v=DMARC1; p=reject"', '"v=DMARC1; p=none"'), ["multiple DMARC records"])

    def test_optional_owner_absence_is_distinct_from_dns_failure(self):
        plan = {"example.com.|MX": ("example.com.", "MX"),
                "_mta-sts.example.com.|MTA-STS": ("_mta-sts.example.com.", "MTA-STS")}
        with patch.object(dns.resolver.Resolver, "resolve", side_effect=dns.resolver.NXDOMAIN):
            records, errors = plugin.query_plan(plan, dns.resolver.Resolver(configure=False))
        self.assertEqual(records, {"_mta-sts.example.com.|MTA-STS": []})
        self.assertEqual(set(errors), {"example.com.|MX"})

    def test_mail_without_selectors(self):
        self.assertEqual(plugin.mail_errors(self.domain, [], {
            "_dmarc." + self.apex + "DMARC": ["v=DMARC1; p=none"],
            self.apex + "SPF": ["v=spf1 -all"],
        }), [])

    def test_dnssec_is_checked_by_explicit_resolver_and_persisted(self):
        with patch.object(plugin, "query_plan", side_effect=lambda *_: (self.records.copy(), {})), patch.object(
            plugin, "resolver_for"
        ) as resolver_for:
            resolver = resolver_for.return_value
            resolver.lifetime = 4
            resolver.resolve.return_value.response.flags = dns.flags.AD
            args = ("--single-check", "1.1.1.1")
            self.assertEqual(self.run_cli("--baseline", *self.options, "--dnssec", *args)[0], plugin.OK)
            self.assertEqual(resolver.use_edns.call_args.kwargs["ednsflags"], dns.flags.DO)
            self.assertEqual(
                self.run_cli("--update", "--dnssec", "--double-check", "1.1.1.1", "--preview")[0],
                plugin.OK,
            )
            resolver.resolve.return_value.response.flags = 0
            self.assertEqual(self.run_cli(*args)[0], plugin.CRITICAL)
