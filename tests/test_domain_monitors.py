import contextlib
import io
import unittest
from unittest.mock import patch

import dns.flags
import dns.message
import dns.rrset

import check_domain_dns as plugin


class DomainMonitors(unittest.TestCase):
    domain = "example.com"

    def run_check(self, *args):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = plugin.main([self.domain, *args])
        return status, output.getvalue()

    @patch.object(plugin, "resolver_for")
    def test_dnssec_requires_authenticated_data(self, resolver_for):
        resolver = resolver_for.return_value
        answer = resolver.resolve.return_value
        args = ("--dnssec", "--single-check", "1.1.1.1")
        for flags, result in ((dns.flags.AD, plugin.OK), (0, plugin.CRITICAL)):
            answer.response.flags = flags
            self.assertEqual(self.run_check(*args)[0], result)
        self.assertEqual(resolver.use_edns.call_args.kwargs["ednsflags"], dns.flags.DO)

    @patch.object(plugin.dns.query, "udp_with_fallback")
    @patch.object(plugin, "resolver_for")
    def test_soa_serials(self, resolver_for, query):
        def resolve(name, typ, **_kwargs):
            if typ == "NS":
                return dns.rrset.from_text(name, 60, "IN", typ, "ns1.example.com.", "ns2.example.com.")
            address = "192.0.2.1" if name.startswith("ns1") else "192.0.2.2"
            return dns.rrset.from_text(name, 60, "IN", typ, address)

        resolver_for.return_value.resolve.side_effect = resolve

        def reply(question, address, **_kwargs):
            self.assertFalse(question.flags & dns.flags.RD)
            response = dns.message.make_response(question)
            response.flags |= dns.flags.AA
            serial = 1 if address == "192.0.2.1" else 2
            response.answer.append(dns.rrset.from_text("example.com.", 60, "IN", "SOA",
                                                       f"ns1.example.com. hostmaster.example.com. {serial} 2 3 4 5"))
            return dns.message.from_wire(response.to_wire()), False

        query.side_effect = reply
        self.assertEqual(self.run_check("--soa-consistency")[0], plugin.WARNING)
