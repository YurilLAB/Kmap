#!/usr/bin/env python3

# Unit tests for Ndiff.

import contextlib
import gc
import io
import ipaddress
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import weakref

# Prevent loading PyXML
import xml
xml.__path__ = [x for x in xml.__path__ if "_xmlplus" not in x]

import xml.dom.minidom
import xml.etree.ElementTree as ET
import xml.sax

import ndiff

from ndiff import (Address, Host, HostDiff, IPv4Address, IPv6Address, Port,
                   PortDiff, Scan, ScanDiff, ScanDiffText, ScanDiffXML,
                   Service, Table)


class scan_test(unittest.TestCase):
    """Test the Scan class."""
    def test_load_replaces_only_after_success(self):
        scan = Scan()
        scan.load_from_file("test-scans/simple.xml")
        original = scan.hosts
        args = scan.args
        with self.assertRaises(xml.sax.SAXParseException):
            scan.load(io.BytesIO(b'<kmaprun args="partial"><host>'))
        self.assertIs(scan.hosts, original)
        self.assertEqual(scan.args, args)
        self.assertEqual(len(scan.hosts), 1)
        scan.load(io.BytesIO(b"<kmaprun/>"))
        self.assertIsNone(scan.args)
        self.assertIsNone(scan.start_date)
        self.assertEqual(scan.hosts, [])

    @unittest.skipUnless(sys.implementation.name == "cpython", "checks reference counting")
    def test_reader_does_not_retain_parsed_hosts(self):
        # A cycle through a bound SAX method used to keep the input graph
        # alive after dropping the last reference to the scan.
        if gc.isenabled():
            gc.disable()
            self.addCleanup(gc.enable)
        for unused in range(3):
            scan = Scan()
            scan.load_from_file("test-scans/simple.xml")
            host = weakref.ref(scan.hosts[0])
            del scan
            self.assertIsNone(host())

    def test_stream_ownership(self):
        for source in (io.BytesIO(b"<kmaprun/>"), io.StringIO("<kmaprun/>")):
            Scan().load(source)
            self.assertFalse(source.closed)
        bad = io.BytesIO(b"<kmaprun>")
        with self.assertRaises(xml.sax.SAXParseException):
            Scan().load(bad)
        self.assertFalse(bad.closed)

    def test_empty(self):
        scan = Scan()
        scan.load_from_file("test-scans/empty.xml")
        self.assertEqual(len(scan.hosts), 0)
        self.assertNotEqual(scan.start_date, None)
        self.assertNotEqual(scan.end_date, None)

    def test_single(self):
        scan = Scan()
        scan.load_from_file("test-scans/single.xml")
        self.assertEqual(len(scan.hosts), 1)

    def test_simple(self):
        """Test that the correct number of known ports is returned when there
        are no extraports."""
        scan = Scan()
        scan.load_from_file("test-scans/simple.xml")
        host = scan.hosts[0]
        self.assertEqual(len(host.ports), 2)

    def test_extraports(self):
        scan = Scan()
        scan.load_from_file("test-scans/single.xml")
        host = scan.hosts[0]
        self.assertEqual(len(host.ports), 5)
        self.assertEqual(list(host.extraports.items()), [("filtered", 95)])

    def test_extraports_multi(self):
        """Test that the correct number of known ports is returned when there
        are extraports in more than one state."""
        scan = Scan()
        scan.load_from_file("test-scans/complex.xml")
        host = scan.hosts[0]
        self.assertEqual(len(host.ports), 6)
        self.assertEqual(set(host.extraports.items()),
                set([("filtered", 95), ("open|filtered", 99)]))

    def test_kmaprun(self):
        """Test that kmaprun information is recorded."""
        scan = Scan()
        scan.load_from_file("test-scans/empty.xml")
        self.assertEqual(scan.scanner, "kmap")
        self.assertEqual(scan.version, "4.90RC2")
        self.assertEqual(scan.args, "kmap -oX empty.xml -p 1-100")

    def test_addresses(self):
        """Test that addresses are recorded."""
        scan = Scan()
        scan.load_from_file("test-scans/simple.xml")
        host = scan.hosts[0]
        self.assertEqual(host.addresses, [IPv4Address("64.13.134.52")])

    def test_hostname(self):
        """Test that hostnames are recorded."""
        scan = Scan()
        scan.load_from_file("test-scans/simple.xml")
        host = scan.hosts[0]
        self.assertEqual(host.hostnames, ["scanme.nmap.org"])

    def test_os(self):
        """Test that OS information is recorded."""
        scan = Scan()
        scan.load_from_file("test-scans/complex.xml")
        host = scan.hosts[0]
        self.assertTrue(len(host.os) > 0)

    def test_script(self):
        """Test that script results are recorded."""
        scan = Scan()
        scan.load_from_file("test-scans/complex.xml")
        host = scan.hosts[0]
        self.assertTrue(len(host.script_results) > 0)
        self.assertTrue(len(host.ports[(22, "tcp")].script_results) > 0)

# This test is commented out because Kmap XML doesn't store any information
# about down hosts, not even the fact that they are down. Recovering the list
# of scanned hosts to infer which ones are down would involve parsing the
# targets out of the /kmaprun/@args attribute (which is non-trivial) and
# possibly looking up their addresses.
#    def test_down_state(self):
#        """Test that hosts that are not marked "up" are in the "down"
#        state."""
#        scan = Scan()
#        scan.load_from_file("test-scans/down.xml")
#        self.assertTrue(len(scan.hosts) == 1)
#        host = scan.hosts[0]
#        self.assertTrue(host.state == "down")


class host_test(unittest.TestCase):
    """Test the Host class."""
    def test_empty(self):
        h = Host()
        self.assertEqual(len(h.addresses), 0)
        self.assertEqual(len(h.hostnames), 0)
        self.assertEqual(len(h.ports), 0)
        self.assertEqual(len(h.extraports), 0)
        self.assertEqual(len(h.os), 0)

    def test_format_name(self):
        h = Host()
        self.assertTrue(isinstance(h.format_name(), str))
        h.add_address(IPv4Address("127.0.0.1"))
        self.assertTrue("127.0.0.1" in h.format_name())
        h.add_address(IPv6Address("::1"))
        self.assertTrue("127.0.0.1" in h.format_name())
        self.assertTrue("::1" in h.format_name())
        h.add_hostname("localhost")
        self.assertTrue("127.0.0.1" in h.format_name())
        self.assertTrue("::1" in h.format_name())
        self.assertTrue("localhost" in h.format_name())

    def test_empty_get_port(self):
        h = Host()
        for num in 10, 100, 1000, 10000:
            for proto in ("tcp", "udp", "ip"):
                port = h.ports.get((num, proto))
                self.assertEqual(port, None)

    def test_add_port(self):
        h = Host()
        spec = (10, "tcp")
        port = h.ports.get(spec)
        self.assertEqual(port, None)
        h.add_port(Port(spec, "open"))
        self.assertEqual(len(h.ports), 1)
        port = h.ports[spec]
        self.assertEqual(port.state, "open")
        h.add_port(Port(spec, "closed"))
        self.assertEqual(len(h.ports), 1)
        port = h.ports[spec]
        self.assertEqual(port.state, "closed")

        spec = (22, "tcp")
        port = h.ports.get(spec)
        self.assertEqual(port, None)
        port = Port(spec)
        port.state = "open"
        port.service.name = "ssh"
        h.add_port(port)
        self.assertEqual(len(h.ports), 2)
        port = h.ports[spec]
        self.assertEqual(port.state, "open")
        self.assertEqual(port.service.name, "ssh")

    def test_extraports(self):
        h = Host()
        self.assertFalse(h.is_extraports("open"))
        self.assertFalse(h.is_extraports("closed"))
        self.assertFalse(h.is_extraports("filtered"))
        h.extraports["closed"] = 10
        self.assertFalse(h.is_extraports("open"))
        self.assertTrue(h.is_extraports("closed"))
        self.assertFalse(h.is_extraports("filtered"))
        h.extraports["filtered"] = 10
        self.assertFalse(h.is_extraports("open"))
        self.assertTrue(h.is_extraports("closed"))
        self.assertTrue(h.is_extraports("filtered"))
        del h.extraports["closed"]
        del h.extraports["filtered"]
        self.assertFalse(h.is_extraports("open"))
        self.assertFalse(h.is_extraports("closed"))
        self.assertFalse(h.is_extraports("filtered"))

    def test_parse(self):
        s = Scan()
        s.load_from_file("test-scans/single.xml")
        h = s.hosts[0]
        self.assertEqual(len(h.ports), 5)
        self.assertEqual(len(h.extraports), 1)
        self.assertEqual(list(h.extraports.keys())[0], "filtered")
        self.assertEqual(list(h.extraports.values())[0], 95)
        self.assertEqual(h.state, "up")


class address_test(unittest.TestCase):
    """Test the Address class."""
    def test_ipv4_new(self):
        a = Address.new("ipv4", "127.0.0.1")
        self.assertEqual(a.type, "ipv4")

    def test_ipv6_new(self):
        a = Address.new("ipv6", "::1")
        self.assertEqual(a.type, "ipv6")

    def test_mac_new(self):
        a = Address.new("mac", "00:00:00:00:00:00")
        self.assertEqual(a.type, "mac")

    def test_unknown_new(self):
        self.assertRaises(ValueError, Address.new, "aaa", "")

    def test_compare(self):
        """Test that addresses with the same contents compare equal."""
        a = IPv4Address("127.0.0.1")
        self.assertEqual(a, a)
        b = IPv4Address("127.0.0.1")
        self.assertEqual(a, b)
        c = Address.new("ipv4", "127.0.0.1")
        self.assertEqual(a, c)
        self.assertEqual(b, c)

        d = IPv4Address("1.1.1.1")
        self.assertNotEqual(a, d)

        e = IPv6Address("::1")
        self.assertEqual(e, e)
        self.assertNotEqual(a, e)


class port_test(unittest.TestCase):
    """Test the Port class."""
    def test_spec_string(self):
        p = Port((10, "tcp"))
        self.assertEqual(p.spec_string(), "10/tcp")
        p = Port((100, "ip"))
        self.assertEqual(p.spec_string(), "100/ip")

    def test_state_string(self):
        p = Port((10, "tcp"))
        self.assertEqual(p.state_string(), "unknown")


class service_test(unittest.TestCase):
    """Test the Service class."""
    def test_compare(self):
        """Test that services with the same contents compare equal."""
        a = Service()
        a.name = "ftp"
        a.product = "FooBar FTP"
        a.version = "1.1.1"
        a.tunnel = "ssl"
        self.assertEqual(a, a)
        b = Service()
        b.name = "ftp"
        b.product = "FooBar FTP"
        b.version = "1.1.1"
        b.tunnel = "ssl"
        self.assertEqual(a, b)
        b.name = "http"
        self.assertNotEqual(a, b)
        c = Service()
        self.assertNotEqual(a, c)

    def test_tunnel(self):
        serv = Service()
        serv.name = "http"
        serv.tunnel = "ssl"
        self.assertEqual(serv.name_string(), "ssl/http")

    def test_version_string(self):
        serv = Service()
        serv.product = "FooBar"
        self.assertTrue(len(serv.version_string()) > 0)
        serv = Service()
        serv.version = "1.2.3"
        self.assertTrue(len(serv.version_string()) > 0)
        serv = Service()
        serv.extrainfo = "misconfigured"
        self.assertTrue(len(serv.version_string()) > 0)
        serv = Service()
        serv.product = "FooBar"
        serv.version = "1.2.3"
        # Must match Kmap output.
        self.assertEqual(serv.version_string(),
                "%s %s" % (serv.product, serv.version))
        serv.extrainfo = "misconfigured"
        self.assertEqual(serv.version_string(),
                "%s %s (%s)" % (serv.product, serv.version, serv.extrainfo))


class ScanDiffSub(ScanDiff):
    """A subclass of ScanDiff that counts diffs for testing."""
    def __init__(self, scan_a, scan_b, f=sys.stdout):
        ScanDiff.__init__(self, scan_a, scan_b, f)
        self.pre_script_result_diffs = []
        self.post_script_result_diffs = []
        self.host_diffs = []

    def output_beginning(self):
        pass

    def output_pre_scripts(self, pre_script_result_diffs):
        self.pre_script_result_diffs = pre_script_result_diffs

    def output_post_scripts(self, post_script_result_diffs):
        self.post_script_result_diffs = post_script_result_diffs

    def output_host_diff(self, h_diff):
        self.host_diffs.append(h_diff)

    def output_ending(self):
        pass


class scan_diff_test(unittest.TestCase):
    """Test the ScanDiff class."""
    def setUp(self):
        self.blackhole = open(os.devnull, "w")

    def tearDown(self):
        self.blackhole.close()

    def test_self(self):
        scan = Scan()
        scan.load_from_file("test-scans/complex.xml")
        diff = ScanDiffText(scan, scan, self.blackhole)
        cost = diff.output()
        self.assertEqual(cost, 0)
        diff = ScanDiffXML(scan, scan, self.blackhole)
        cost = diff.output()
        self.assertEqual(cost, 0)

    def test_unknown_up(self):
        a = Scan()
        a.load_from_file("test-scans/empty.xml")
        b = Scan()
        b.load_from_file("test-scans/simple.xml")
        diff = ScanDiffSub(a, b, self.blackhole)
        diff.output()
        self.assertEqual(len(diff.pre_script_result_diffs), 0)
        self.assertEqual(len(diff.post_script_result_diffs), 0)
        self.assertEqual(len(diff.host_diffs), 1)
        h_diff = diff.host_diffs[0]
        self.assertEqual(h_diff.host_a.state, None)
        self.assertEqual(h_diff.host_b.state, "up")

    def test_up_unknown(self):
        a = Scan()
        a.load_from_file("test-scans/simple.xml")
        b = Scan()
        b.load_from_file("test-scans/empty.xml")
        diff = ScanDiffSub(a, b, self.blackhole)
        diff.output()
        self.assertEqual(len(diff.pre_script_result_diffs), 0)
        self.assertEqual(len(diff.post_script_result_diffs), 0)
        self.assertEqual(len(diff.host_diffs), 1)
        h_diff = diff.host_diffs[0]
        self.assertEqual(h_diff.host_a.state, "up")
        self.assertEqual(h_diff.host_b.state, None)

    def test_diff_is_effective(self):
        """Test that a scan diff is effective. This means that if the
        recommended changes are applied to the first scan the scans become the
        same."""
        PAIRS = (
            ("empty", "empty"),
            ("simple", "complex"),
            ("complex", "simple"),
            ("single", "os"),
            ("os", "single"),
            ("random-1", "simple"),
            ("simple", "random-1"),
        )
        for pair in PAIRS:
            a = Scan()
            a.load_from_file("test-scans/%s.xml" % pair[0])
            b = Scan()
            b.load_from_file("test-scans/%s.xml" % pair[1])
            with self.subTest(pair=pair):
                diff = ScanDiffSub(a, b)
                # Construction alone performs no comparison.
                self.assertEqual(diff.output() > 0, pair[0] != pair[1])
                scan_apply_diff(a, diff)
                check = ScanDiffSub(a, b)
                self.assertEqual(check.output(), 0)
                self.assertEqual(check.host_diffs, [])


class host_diff_test(unittest.TestCase):
    """Test the HostDiff class."""
    def test_empty(self):
        a = Host()
        b = Host()
        diff = HostDiff(a, b)
        self.assertFalse(diff.id_changed)
        self.assertFalse(diff.state_changed)
        self.assertFalse(diff.os_changed)
        self.assertFalse(diff.extraports_changed)
        self.assertEqual(diff.cost, 0)

    def test_self(self):
        h = Host()
        h.add_port(Port((10, "tcp"), "open"))
        h.add_port(Port((22, "tcp"), "closed"))
        diff = HostDiff(h, h)
        self.assertFalse(diff.id_changed)
        self.assertFalse(diff.state_changed)
        self.assertFalse(diff.os_changed)
        self.assertFalse(diff.extraports_changed)
        self.assertEqual(diff.cost, 0)

    def test_state_change(self):
        a = Host()
        b = Host()
        a.state = "up"
        b.state = "down"
        diff = HostDiff(a, b)
        self.assertTrue(diff.state_changed)
        self.assertTrue(diff.cost > 0)

    def test_state_change_unknown(self):
        a = Host()
        b = Host()
        a.state = "up"
        diff = HostDiff(a, b)
        self.assertTrue(diff.state_changed)
        self.assertTrue(diff.cost > 0)
        diff = HostDiff(b, a)
        self.assertTrue(diff.state_changed)
        self.assertTrue(diff.cost > 0)

    def test_address_change(self):
        a = Host()
        b = Host()
        b.add_address(Address.new("ipv4", "127.0.0.1"))
        diff = HostDiff(a, b)
        self.assertTrue(diff.id_changed)
        self.assertTrue(diff.cost > 0)
        diff = HostDiff(b, a)
        self.assertTrue(diff.id_changed)
        self.assertTrue(diff.cost > 0)
        a.add_address(Address.new("ipv4", "1.1.1.1"))
        diff = HostDiff(a, b)
        self.assertTrue(diff.id_changed)
        self.assertTrue(diff.cost > 0)
        diff = HostDiff(b, a)
        self.assertTrue(diff.id_changed)
        self.assertTrue(diff.cost > 0)

    def test_hostname_change(self):
        a = Host()
        b = Host()
        b.add_hostname("host-1")
        diff = HostDiff(a, b)
        self.assertTrue(diff.id_changed)
        self.assertTrue(diff.cost > 0)
        diff = HostDiff(b, a)
        self.assertTrue(diff.id_changed)
        self.assertTrue(diff.cost > 0)
        a.add_address("host-2")
        diff = HostDiff(a, b)
        self.assertTrue(diff.id_changed)
        self.assertTrue(diff.cost > 0)
        diff = HostDiff(b, a)
        self.assertTrue(diff.id_changed)
        self.assertTrue(diff.cost > 0)

    def test_port_state_change(self):
        a = Host()
        b = Host()
        spec = (10, "tcp")
        a.add_port(Port(spec, "open"))
        b.add_port(Port(spec, "closed"))
        diff = HostDiff(a, b)
        self.assertTrue(len(diff.ports) > 0)
        self.assertEqual(set(diff.ports), set(diff.port_diffs.keys()))
        self.assertTrue(diff.cost > 0)

    def test_port_state_change_unknown(self):
        a = Host()
        b = Host()
        b.add_port(Port((10, "tcp"), "open"))
        diff = HostDiff(a, b)
        self.assertTrue(len(diff.ports) > 0)
        self.assertEqual(set(diff.ports), set(diff.port_diffs.keys()))
        self.assertTrue(diff.cost > 0)
        diff = HostDiff(b, a)
        self.assertTrue(len(diff.ports) > 0)
        self.assertEqual(set(diff.ports), set(diff.port_diffs.keys()))
        self.assertTrue(diff.cost > 0)

    def test_port_state_change_multi(self):
        a = Host()
        b = Host()
        a.add_port(Port((10, "tcp"), "open"))
        a.add_port(Port((20, "tcp"), "closed"))
        a.add_port(Port((30, "tcp"), "open"))
        b.add_port(Port((10, "tcp"), "open"))
        b.add_port(Port((20, "tcp"), "open"))
        b.add_port(Port((30, "tcp"), "open"))
        diff = HostDiff(a, b)
        self.assertTrue(diff.cost > 0)

    def test_os_change(self):
        a = Host()
        b = Host()
        a.os.append("os-1")
        diff = HostDiff(a, b)
        self.assertTrue(diff.os_changed)
        self.assertTrue(len(diff.os_diffs) > 0)
        self.assertTrue(diff.cost > 0)
        diff = HostDiff(b, a)
        self.assertTrue(diff.os_changed)
        self.assertTrue(len(diff.os_diffs) > 0)
        self.assertTrue(diff.cost > 0)
        b.os.append("os-2")
        diff = HostDiff(a, b)
        self.assertTrue(diff.os_changed)
        self.assertTrue(len(diff.os_diffs) > 0)
        self.assertTrue(diff.cost > 0)
        diff = HostDiff(b, a)
        self.assertTrue(diff.os_changed)
        self.assertTrue(len(diff.os_diffs) > 0)
        self.assertTrue(diff.cost > 0)

    def test_extraports_change(self):
        a = Host()
        b = Host()
        a.extraports = {"open": 100}
        diff = HostDiff(a, b)
        self.assertTrue(diff.extraports_changed)
        self.assertTrue(diff.cost > 0)
        diff = HostDiff(b, a)
        self.assertTrue(diff.extraports_changed)
        self.assertTrue(diff.cost > 0)
        b.extraports = {"closed": 100}
        diff = HostDiff(a, b)
        self.assertTrue(diff.extraports_changed)
        self.assertTrue(diff.cost > 0)
        diff = HostDiff(b, a)
        self.assertTrue(diff.extraports_changed)
        self.assertTrue(diff.cost > 0)

    def test_diff_is_effective(self):
        """Test that a host diff is effective.
        This means that if the recommended changes are applied to the first
        host the hosts become the same."""
        a = Host()
        b = Host()

        a.state = "up"
        b.state = "down"

        a.add_port(Port((10, "tcp"), "open"))
        a.add_port(Port((20, "tcp"), "closed"))
        a.add_port(Port((40, "udp"), "open|filtered"))
        b.add_port(Port((10, "tcp"), "open"))
        b.add_port(Port((30, "tcp"), "open"))
        a.add_port(Port((40, "udp"), "open"))

        a.add_hostname("a")
        a.add_hostname("localhost")
        b.add_hostname("b")
        b.add_hostname("localhost")
        b.add_hostname("b.example.com")

        b.add_address(Address.new("ipv4", "1.2.3.4"))

        a.os = ["os-1", "os-2"]
        b.os = ["os-2", "os-3"]

        a.extraports = {"filtered": 99}

        diff = HostDiff(a, b)
        host_apply_diff(a, diff)
        diff = HostDiff(a, b)

        self.assertFalse(diff.id_changed)
        self.assertFalse(diff.state_changed)
        self.assertFalse(diff.os_changed)
        self.assertFalse(diff.extraports_changed)
        self.assertEqual(diff.cost, 0)


class port_diff_test(unittest.TestCase):
    """Test the PortDiff class."""
    def test_equal(self):
        spec = (10, "tcp")
        a = Port(spec)
        b = Port(spec)
        diff = PortDiff(a, b)
        self.assertEqual(diff.cost, 0)

    def test_self(self):
        p = Port((10, "tcp"))
        diff = PortDiff(p, p)
        self.assertEqual(diff.cost, 0)

    def test_state_change(self):
        spec = (10, "tcp")
        a = Port(spec)
        a.state = "open"
        b = Port(spec)
        b.state = "closed"
        diff = PortDiff(a, b)
        self.assertTrue(diff.cost > 0)
        self.assertEqual(PortDiff(a, diff.port_a).cost, 0)
        self.assertEqual(PortDiff(b, diff.port_b).cost, 0)

    def test_id_change(self):
        a = Port((10, "tcp"))
        a.state = "open"
        b = Port((20, "tcp"))
        b.state = "open"
        diff = PortDiff(a, b)
        self.assertTrue(diff.cost > 0)
        self.assertEqual(PortDiff(a, diff.port_a).cost, 0)
        self.assertEqual(PortDiff(b, diff.port_b).cost, 0)


class table_test(unittest.TestCase):
    """Test the table class."""
    def test_empty(self):
        t = Table("")
        self.assertEqual(str(t), "")
        t = Table("***")
        self.assertEqual(str(t), "")
        t = Table("* * *")
        self.assertEqual(str(t), "")

    def test_none(self):
        """Test that None is treated like an empty string when it is not at the
        end of a row."""
        t = Table("* * *")
        t.append((None, "a", "b"))
        self.assertEqual(str(t), " a b")
        t = Table("* * *")
        t.append(("a", None, "b"))
        self.assertEqual(str(t), "a  b")
        t = Table("* * *")
        t.append((None, None, "a"))
        self.assertEqual(str(t), "  a")

    def test_prefix(self):
        t = Table("<<<")
        t.append(("a", "b", "c"))
        self.assertEqual(str(t), "<<<abc")

    def test_padding(self):
        t = Table("<<<*>>>*!!!")
        t.append(())
        self.assertEqual(str(t), "<<<")
        t = Table("<<<*>>>*!!!")
        t.append(("a"))
        self.assertEqual(str(t), "<<<a>>>")
        t = Table("<<<*>>>*!!!")
        t.append(("a", "b", "c", "d"))
        self.assertEqual(str(t), "<<<a>>>b!!!cd")

    def test_append_raw(self):
        """Test the append_raw method that inserts an unformatted row."""
        t = Table("<* * *>")
        t.append(("1", "2", "3"))
        t.append_raw("   row   ")
        self.assertEqual(str(t), "<1 2 3>\n   row   ")
        t.append(("4", "5", "6"))
        self.assertEqual(str(t), "<1 2 3>\n   row   \n<4 5 6>")

    def test_strip(self):
        """Test that trailing whitespace is stripped."""
        t = Table("* * * ")
        t.append(("a", "b", None))
        self.assertEqual(str(t), "a b")
        t = Table("* * *")
        t.append(("a", None, None))
        self.assertEqual(str(t), "a")
        t = Table("* * *")
        t.append(("a", "b", ""))
        self.assertEqual(str(t), "a b")
        t = Table("* * *")
        t.append(("a", "", ""))
        self.assertEqual(str(t), "a")

    def test_newline(self):
        """Test that there is no trailing newline in a table."""
        t = Table("*")
        self.assertFalse(str(t).endswith("\n"))
        t.append(("a"))
        self.assertFalse(str(t).endswith("\n"))
        t.append(("b"))
        self.assertFalse(str(t).endswith("\n"))


class scan_diff_xml_test(unittest.TestCase):
    def setUp(self):
        a = Scan()
        a.load_from_file("test-scans/empty.xml")
        b = Scan()
        b.load_from_file("test-scans/simple.xml")
        f = io.StringIO()
        self.scan_diff = ScanDiffXML(a, b, f)
        self.scan_diff.output()
        self.xml = f.getvalue()
        f.close()

    def test_streams_before_visiting_last_port(self):
        # Detect a whole-host DOM or string buffer without relying on RSS,
        # allocator details, CPU speed, or an arbitrary timing threshold.
        scan = Scan()
        host = Host()
        host.add_hostname("printer")
        host.state = "up"
        for number in range(1, 1001):
            host.add_port(Port((number, "tcp"), "closed"))
        scan.hosts.append(host)
        for base, verbose, cost in ((Scan(), False, True), (scan, True, False)):
            out = io.StringIO()
            with self.subTest(verbose=verbose), patch.object(ndiff, "verbose", verbose):
                original = Port.write_xml
                visited = []

                def checked(port, writer):
                    if port.spec[0] == 1000:
                        visited.append(port.spec)
                        self.assertIn('<port portid="1"', out.getvalue())
                    return original(port, writer)

                with patch.object(Port, "write_xml", checked):
                    self.assertEqual(ScanDiffXML(base, scan, out).output() > 0, cost)
                self.assertEqual(visited, [(1000, "tcp")])
                doc = xml.dom.minidom.parseString(out.getvalue())
                self.assertEqual(len(doc.getElementsByTagName("port")), 1000)
                doc.unlink()

    def test_fragment_api(self):
        a, b = Scan(), Scan()
        a.load_from_file("test-scans/simple.xml")
        b.load_from_file("test-scans/complex.xml")
        def tree(elem):
            return (elem.tagName, sorted(elem.attributes.items()),
                    [tree(child) for child in elem.childNodes if child.nodeType == child.ELEMENT_NODE])

        doc = xml.dom.minidom.Document()
        for model in (b.hosts[0], HostDiff(a.hosts[0], b.hosts[0])):
            frag = model.to_dom_fragment(doc)
            text = io.StringIO()
            model.write_xml(ndiff.XMLWriter(text))
            with xml.dom.minidom.parseString(text.getvalue()) as streamed:
                self.assertEqual(tree(frag.firstChild), tree(streamed.documentElement))
            self.assertIs(frag.firstChild.ownerDocument, doc)
            frag.unlink()
        doc.unlink()

    def test_report_schema(self):
        try:
            from lxml import etree
        except ImportError:
            self.skipTest("DTD checks require lxml (installed in compatibility CI)")

        def sample(state, label):
            addresses = "".join(f'<address addr="{addr}"/>' for addr in
                                ("192.0.2.1", "192.0.2." + label + "1", "192.0.2." + label + "2"))
            names = "".join(f'<hostname name="{name}"/>' for name in
                            ("printer", "room" + label + "1", "room" + label + "2"))
            results = "".join(f'<script id="{i}" output="{label}"/>' for i in ("one", "two"))
            scan = Scan()
            scan.load(io.StringIO(
                f'<kmaprun><prescript>{results}</prescript><host><status state="{state}"/>'
                f'{addresses}<hostnames>{names}</hostnames><ports><port protocol="sctp" portid="2">'
                f'<state state="unknown"/></port></ports><hostscript>{results}</hostscript></host>'
                f'<postscript>{results}</postscript></kmaprun>'))
            return scan

        reports = {"first": sample("up", "2"), "second": sample("skipped", "3")}
        for path in sorted(Path("test-scans").glob("*.xml")):
            report = Scan()
            report.load_from_file(path)
            reports[path.name] = report
        schema = etree.DTD("docs/ndiff.dtd")
        for left, a in reports.items():
            for right, b in reports.items():
                changed = ScanDiff(a, b).has_changes()
                for verbose in (False, True):
                    with self.subTest(left=left, right=right, verbose=verbose), \
                            patch.object(ndiff, "verbose", verbose):
                        out = io.StringIO()
                        self.assertEqual(ScanDiffXML(a, b, out).output() > 0, changed)
                        doc = etree.fromstring(out.getvalue().encode("utf-8"))
                        self.assertTrue(schema.validate(doc), str(schema.error_log))

    def test_well_formed(self):
        try:
            document = xml.dom.minidom.parseString(self.xml)
        except Exception as e:
            self.fail("Parsing XML diff output caused the exception: %s"
                    % str(e))


def scan_apply_diff(scan, diff):
    """Apply a scan diff to the given scan."""
    for h_diff in diff.host_diffs:
        host = h_diff.host_a
        if h_diff.host_b.state is None:
            scan.hosts.remove(host)
        else:
            if h_diff.host_a.state is None:
                scan.hosts.append(host)
            host_apply_diff(host, h_diff)


def host_apply_diff(host, diff):
    """Apply a host diff to the given host."""
    if diff.state_changed:
        host.state = diff.host_b.state

    if diff.id_changed:
        host.addresses = diff.host_b.addresses[:]
        host.hostnames = diff.host_b.hostnames[:]

    if diff.os_changed:
        host.os = diff.host_b.os[:]

    if diff.extraports_changed:
        host.extraports = diff.host_b.extraports.copy()

    for port in diff.ports:
        port_b = diff.port_diffs[port].port_b
        if port_b.state is None:
            del host.ports[port.spec]
        else:
            host.ports[port.spec] = diff.port_diffs[port].port_b

    for sr_diff in diff.script_result_diffs:
        sr_a = sr_diff.sr_a
        sr_b = sr_diff.sr_b
        if sr_a is None:
            host.script_results.append(sr_b)
        elif sr_b is None:
            host.script_results.remove(sr_a)
        else:
            host.script_results[host.script_results.index(sr_a)] = sr_b
    host.script_results.sort()


class file_io_test(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.first = Path(directory.name) / "first input.xml"
        self.second = Path(directory.name) / "second input.xml"
        self.first.write_bytes(b'<kmaprun args="before"/>')

    def compare(self, *options, encoding="utf-8", stdout=subprocess.PIPE, optimize=None):
        return subprocess.run([sys.executable, "scripts/ndiff", *options,
                               self.first, self.second], stdout=stdout,
                              stderr=subprocess.PIPE, timeout=10,
                              env=dict(os.environ, PYTHONPATH=".", PYTHONIOENCODING=encoding,
                                       PYTHONOPTIMIZE=optimize or str(sys.flags.optimize)))

    def test_declared_input_encoding(self):
        for encoding in ("utf-8", "utf-16", "iso-8859-1"):
            with self.subTest(encoding=encoding):
                source = f'<?xml version="1.0" encoding="{encoding}"?><kmaprun args="café"/>'
                self.second.write_bytes(source.encode(encoding))
                scan = Scan()
                scan.load_from_file(self.second)
                self.assertEqual(scan.args, "café")

    def test_xml_output_is_utf8(self):
        self.second.write_bytes('<kmaprun args="café"/>'.encode("utf-8"))
        for encoding in ("ascii", "latin-1", "utf-8"):
            with self.subTest(encoding=encoding):
                result = self.compare("--xml", encoding=encoding)
                self.assertEqual(result.returncode, 0, result.stderr)
                document = xml.dom.minidom.parseString(result.stdout)
                runs = document.getElementsByTagName("kmaprun")
                self.assertEqual([run.getAttribute("args") for run in runs], ["before", "café"])

    def test_text_output_keeps_encoding(self):
        self.second.write_bytes('<kmaprun args="café"/>'.encode("utf-8"))
        result = self.compare("--text", encoding="latin-1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("café".encode("latin-1"), result.stdout)

    def test_memory_error_status(self):
        # Simulate failure after startup without relying on platform-specific
        # memory limits or the Python allocator in use on a runner.
        diagnostics = io.StringIO()
        with patch.object(ndiff, "main", side_effect=MemoryError), \
                patch.object(sys, "excepthook"), contextlib.redirect_stderr(diagnostics), \
                self.assertRaises(SystemExit) as error:
            ndiff.run_main()
        self.assertEqual(error.exception.code, 2)
        self.assertIn("memory", diagnostics.getvalue())
        self.assertNotIn("Traceback", diagnostics.getvalue())

    def test_invalid_time_identifies_element(self):
        for source, name in ((b'<kmaprun start="bad"/>', b"start"),
                             (b'<kmaprun><runstats><finished time="99999999999999999999"/>'
                              b'</runstats></kmaprun>', b"time")):
            with self.subTest(source=source):
                self.second.write_bytes(source)
                result = self.compare("--quiet")
                self.assertEqual(result.returncode, 2)
                self.assertFalse(result.stdout)
                self.assertIn(b"second input.xml:1:", result.stderr)
                self.assertIn(name, result.stderr)
                self.assertIn(b"timestamp", result.stderr)
                self.assertNotIn(b"Traceback", result.stderr)

    def test_input_errors(self):
        for source in (b"<unrelated/>", b"<kmaprun>", b'<kmaprun start="not a date"/>',
                       b'<?xml version="1.0" encoding="unknown-encoding"?><kmaprun/>'):
            with self.subTest(source=source):
                self.second.write_bytes(source)
                result = self.compare("--xml")
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b"")
                self.assertIn(b"second input.xml", result.stderr)
                self.assertNotIn(b"Traceback", result.stderr)

    @unittest.skipUnless(Path("/dev/full").exists(), "requires /dev/full")
    def test_write_errors(self):
        self.second.write_bytes(b'<kmaprun args="after"/>')
        for option in ("--text", "--xml"):
            with self.subTest(option=option), open("/dev/full", "wb") as full:
                result = self.compare(option, stdout=full)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn(b"write", result.stderr)
                self.assertNotIn(b"Traceback", result.stderr)
                self.assertNotIn(b"Exception ignored", result.stderr)

    def test_verbose_self_comparison(self):
        # This bundled file contains results at both host and port level.
        self.first = self.second = Path("test-scans/complex.xml")
        for option in ("--text", "--xml"):
            with self.subTest(option=option):
                result = self.compare("-v", option)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(result.stdout)
                if option == "--xml":
                    document = xml.dom.minidom.parseString(result.stdout)
                    self.assertFalse(document.getElementsByTagName("portdiff"))
                    self.assertTrue(document.getElementsByTagName("script"))

    def test_custom_text_stream(self):
        scans = [Scan(), Scan()]
        for scan, note in zip(scans, ("paper", "card")):
            scan.load(io.StringIO(
                '<kmaprun><host><status state="up"/>'
                '<hostnames><hostname name="printer"/></hostnames>'
                f'<hostscript><script id="note" output="{note}"/></hostscript>'
                '</host></kmaprun>'))
        sink = io.StringIO()
        ScanDiffText(*scans, f=sink).output()
        self.assertIn("paper", sink.getvalue())
        self.assertIn("card", sink.getvalue())

    def test_multiple_results(self):
        def document(notes):
            return ('<kmaprun><host><status state="up"/>'
                    '<hostnames><hostname name="printer"/></hostnames>'
                    '<ports><port protocol="tcp" portid="2"><state state="closed"/>'
                    f'{notes}</port></ports><hostscript>{notes}</hostscript>'
                    '</host></kmaprun>').encode()

        a = '<script id="note-a" output="ink"/>'
        b = '<script id="note-b" output="paper"/>'
        self.first.write_bytes(document(b + a))
        for notes, status in ((a + b, 0), (a + b.replace("paper", "card"), 1)):
            self.second.write_bytes(document(notes))
            for option in ("--text", "--xml"):
                with self.subTest(option=option, status=status):
                    result = self.compare(option)
                    self.assertEqual(result.returncode, status, result.stderr)
                    if status:
                        self.assertIn(b"card", result.stdout)
                        self.assertIn(b"paper", result.stdout)
                        self.assertNotIn(b"ink", result.stdout)

    def test_document_results(self):
        for tag in ("prescript", "postscript"):
            template = f'<kmaprun><{tag}><script id="note" output="ink"/></{tag}></kmaprun>'
            self.first.write_bytes(template.encode())
            self.second.write_bytes(template.replace("ink", "paper").encode())
            for option in ("--text", "--xml"):
                with self.subTest(tag=tag, option=option):
                    result = self.compare(option)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn(b"ink", result.stdout)
                    self.assertIn(b"paper", result.stdout)
                    if option == "--xml":
                        xml_diff = xml.dom.minidom.parseString(result.stdout)
                        self.assertEqual(len(xml_diff.getElementsByTagName(tag)), 1)

    def test_explicit_port_alongside_summary(self):
        def report(name):
            summary = '<extraports state="closed" count="5"/>'
            port = ('<port portid="2" protocol="tcp"><state state="closed"/>'
                    f'<service name="{name}"/></port>') if name else ''
            return self.host_document(f'<ports>{summary}{port}</ports>')

        for before, after in [('ink', 'paper'), ('ink', ''), ('', 'paper')]:
            self.first.write_bytes(report(before))
            self.second.write_bytes(report(after))
            for option in ('--text', '--xml', '--quiet'):
                with self.subTest(before=before, after=after, option=option):
                    result = self.compare(option)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    if option == '--quiet':
                        self.assertFalse(result.stdout)
                    else:
                        for name in filter(None, (before, after)):
                            self.assertIn(name.encode(), result.stdout)

        self.first.write_bytes(self.second.read_bytes())
        result = self.compare('--verbose', '--xml')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b'paper', result.stdout)
        self.first.write_bytes(b'<kmaprun/>')
        result = self.compare('--xml')
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(b'paper', result.stdout)

    def test_repeated_summary_state_totals(self):
        def write(path, counts):
            summary = ''.join(f'<extraports state="closed" count="{n}"/>' for n in counts)
            path.write_bytes(self.host_document(f'<ports>{summary}</ports>'))

        write(self.first, [2, 3])
        write(self.second, [3])
        result = self.compare('--text')
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(b'5 closed ports', result.stdout)
        write(self.second, [5])
        result = self.compare('--quiet')
        self.assertEqual(result.returncode, 0, result.stderr)
        write(self.first, [5, -3])
        result = self.compare('--quiet')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b'assuming 0', result.stderr)

    def test_summary_order(self):
        a = '<extraports state="closed" count="30"/>'
        b = '<extraports state="filtered" count="11"/>'
        for f, summary in ((self.first, a + b), (self.second, b + a)):
            f.write_bytes(self.host_document('<ports>' + summary + '</ports>'))
        for option in ("--text", "--xml"):
            result = self.compare(option)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn(b"hostdiff", result.stdout)
            self.assertNotIn(b"Not shown", result.stdout)

    @staticmethod
    def host_document(data="", status='<status state="up"/>'):
        return ('<kmaprun><host>' + status +
                '<hostnames><hostname name="printer"/></hostnames>' +
                data + '</host></kmaprun>').encode()

    def test_tunnel_only_change(self):
        doc = self.host_document('<ports><port portid="2" protocol="tcp">'
                                 '<state state="closed"/><service name="notes"/>'
                                 '</port></ports>')
        self.first.write_bytes(doc)
        self.second.write_bytes(doc.replace(b'name="notes"', b'name="notes" tunnel="ssl"'))
        for option in ("--text", "--xml"):
            result = self.compare(option)
            self.assertEqual(result.returncode, 1, result.stderr)
            if option == "--text":
                self.assertIn(b"ssl/notes", result.stdout)
                self.assertIn(b"-2/tcp", result.stdout)
            else:
                xml_diff = xml.dom.minidom.parseString(result.stdout)
                services = xml_diff.getElementsByTagName("service")
                self.assertEqual([s.getAttribute("tunnel") for s in services], ["", "ssl"])

    def test_service_field_boundaries(self):
        def report(fields):
            return self.host_document('<ports><port portid="2" protocol="tcp">'
                                      f'<state state="closed"/><service {fields}/></port></ports>')

        for first, second, field in (
            ('product="Printer V2"', 'product="Printer" version="V2"', "product"),
            ('name="ssl/notes"', 'name="notes" tunnel="ssl"', "tunnel"),
            ('name="notes" version=""', 'name="notes"', "version"),
        ):
            with self.subTest(field=field):
                self.first.write_bytes(report(first))
                self.second.write_bytes(report(second))
                result = self.compare()
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(b"2/tcp", result.stdout)
                self.assertIn(f"-|_ {field}:".encode(), result.stdout)
                self.assertIn(f"+|_ {field}:".encode(), result.stdout)

    def test_single_line_fields(self):
        self.first.write_bytes(b"<kmaprun/>")
        self.second.write_bytes(self.host_document(
            '<ports><port portid="2" protocol="tcp"><state state="closed"/>'
            '<service name="a&#10;+row"/></port></ports>'
            '<os><osmatch name="tablet&#13;-row"/></os>'
            '<hostscript><script id="note&#10;+row" output="first&#10;second"/></hostscript>'
        ).replace(b"printer", b"printer&#10;+row").replace(
            b"<kmaprun>", b'<kmaprun args="test&#10;-row">'))
        result = self.compare()
        self.assertEqual(result.returncode, 1, result.stderr)
        for escaped in (br"printer\n+row", br"a\n+row", br"note\n+row",
                        br"tablet\r-row", br"test\n-row"):
            self.assertIn(escaped, result.stdout)
        self.assertNotIn(b"\n+row", result.stdout)
        self.assertNotIn(b"\n-row", result.stdout)
        self.assertIn(b"+|_ second", result.stdout)

    def test_finish_time_alone_does_not_duplicate_headers(self):
        data = b'<kmaprun><runstats><finished time="42"/></runstats></kmaprun>'
        self.first.write_bytes(data)
        self.second.write_bytes(data.replace(b"42", b"43"))
        for args, count in (((), 0), (("-v",), 1)):
            result = self.compare("--xml", *args)
            self.assertEqual(result.returncode, 0, result.stderr)
            doc = xml.dom.minidom.parseString(result.stdout)
            self.assertEqual(len(doc.getElementsByTagName("kmaprun")), count)

    def test_xml_attribute_round_trip(self):
        encoded = 'a&#xA;b&#xD;c&#x9;d&amp;&lt;&gt;&quot;&apos;é'
        expected = "a\nb\rc\td&<>\"'é"
        self.second.write_bytes(self.host_document(
            f'<ports><port portid="2" protocol="tcp"><state state="closed"/>'
            f'<service name="notes" product="{encoded}"/></port></ports>'
            f'<hostscript><script id="note" output="{encoded}"/></hostscript>'
        ).replace(b"<kmaprun>", f'<kmaprun args="{encoded}">'.encode()))
        result = self.compare("--xml", encoding="ascii")
        self.assertEqual(result.returncode, 1, result.stderr)
        doc = xml.dom.minidom.parseString(result.stdout)
        for tag, attr in (("kmaprun", "args"), ("service", "product"), ("script", "output")):
            self.assertEqual(doc.getElementsByTagName(tag)[-1].getAttribute(attr), expected)

    def test_empty_and_line_break_only_changes(self):
        def note(value):
            return f'<kmaprun><prescript><script id="note" output="{value}"/></prescript></kmaprun>'.encode()
        self.first.write_bytes(b'<kmaprun/>')
        self.second.write_bytes(note(""))
        result = self.compare("--text")
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"+|_ note:", result.stdout)
        self.first.write_bytes(note("a&#10;b"))
        self.second.write_bytes(note("a&#13;b"))
        result = self.compare("--text")
        self.assertEqual(result.returncode, 1)
        self.assertIn(br"a\nb", result.stdout)
        self.assertIn(br"a\rb", result.stdout)

        for encoded, escaped in (("&#10;", br"\n"), ("&#9;", br"\t"), (" ", b"' '")):
            self.first.write_bytes(note(""))
            self.second.write_bytes(note(encoded))
            result = self.compare()
            self.assertEqual(result.returncode, 1)
            self.assertIn(escaped, result.stdout)

    def test_structure_errors_are_diagnostics(self):
        for data in (b'<status state="up"/>', b'<kmaprun/>', b'<host><host/></host>',
                     b'<hostscript><script id="note" output="text"/></hostscript>',
                     b'<ports><port portid="2" protocol="tcp"/></ports>'):
            self.second.write_bytes(b"<kmaprun>\n" + data + b"</kmaprun>")
            for optimized in ("0", "1"):
                with self.subTest(data=data, optimized=optimized):
                    result = self.compare("--xml", optimize=optimized)
                    self.assertEqual(result.returncode, 2)
                    self.assertFalse(result.stdout)
                    self.assertNotIn(b"Traceback", result.stderr)
                    self.assertIn(b"second input.xml", result.stderr)
                    self.assertIn(b":2:", result.stderr)

    def test_anonymous_host_has_useful_diagnostic(self):
        self.second.write_bytes(self.host_document().replace(
            b"</kmaprun>", b'<host><status state="up"/></host></kmaprun>'))
        result = self.compare("--xml")
        self.assertEqual(result.returncode, 2)
        self.assertFalse(result.stdout)
        self.assertNotIn(b"Traceback", result.stderr)
        self.assertIn(b"second input.xml", result.stderr)
        self.assertIn(b"address", result.stderr)
        self.assertIn(b"hostname", result.stderr)

    def test_unknown_states(self):
        self.first.write_bytes(b"<kmaprun/>")
        self.second.write_bytes(self.host_document(
            '<ports><extraports count="5"/><extraports count="5" state="closed"/></ports>',
            status=""))
        for option in ("--text", "--xml"):
            result = self.compare(option)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn(b"printer", result.stdout)
            self.assertIn(b"unknown", result.stdout)
            self.assertIn(b"unknown", result.stderr)
            self.assertNotIn(b"None", result.stdout)

    def test_hint_skips_all_descendants(self):
        clean = self.host_document()
        self.first.write_bytes(clean)
        hint = b'<hosthint><host><status state="down"/></host></hosthint>'
        self.second.write_bytes(clean.replace(b'<host>', hint + b'<host>'))
        result = self.compare("--text")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(result.stdout)

    def test_unknown_port_markers(self):
        empty = self.host_document()
        present = self.host_document(
            '<ports><port portid="2" protocol="tcp"><state state="unknown"/></port></ports>')
        for before, after, marker in ((empty, present, b"+"), (present, empty, b"-")):
            self.first.write_bytes(before)
            self.second.write_bytes(after)
            for args in ((), ("--verbose",)):
                with self.subTest(marker=marker, args=args):
                    result = self.compare(*args)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn(marker + b"2/tcp unknown", result.stdout)

    def test_missing_port_state_keeps_service(self):
        for state in ("", '<state/>', '<state state=""/>'):
            self.second.write_bytes(self.host_document(
                f'<ports><port portid="2" protocol="tcp">{state}'
                '<service name="notes"/></port></ports>'))
            result = self.compare("--xml")
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn(b"unknown", result.stderr)
            doc = xml.dom.minidom.parseString(result.stdout)
            self.assertEqual(doc.getElementsByTagName("state")[0].getAttribute("state"), "unknown")
            self.assertEqual(doc.getElementsByTagName("service")[0].getAttribute("name"), "notes")

    def test_quiet(self):
        self.first.write_bytes(self.host_document())
        for source, status in ((self.host_document(), 0),
                               (self.host_document(status='<status state="down"/>'), 1),
                               (self.host_document() + b"trailing", 2)):
            with self.subTest(status=status):
                self.second.write_bytes(source)
                result = self.compare("--quiet")
                self.assertEqual(result.returncode, status, result.stderr)
                self.assertFalse(result.stdout)
                self.assertEqual(bool(result.stderr), status == 2)
        for conflicting in ("--xml", "--text", "--verbose"):
            result = self.compare("-q", conflicting)
            self.assertEqual(result.returncode, 2)
            self.assertIn(b"quiet", result.stderr)
            self.assertFalse(result.stdout)

    def test_quiet_validates_both_inputs(self):
        self.first.write_bytes(b'<kmaprun><prescript><script id="x" output="a"/></prescript></kmaprun>')
        for section in ("prescript", "postscript"):
            self.second.write_bytes(self.first.read_bytes().replace(b"prescript", section.encode())
                                    .replace(b'output="a"', b'output="b"'))
            result = self.compare("-q")
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertFalse(result.stdout)
        self.second.write_bytes(self.second.read_bytes() + b"trailing")
        result = self.compare("-q")
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"second input.xml", result.stderr)
        self.assertFalse(result.stdout)

    def test_stdin(self):
        data = '<kmaprun args="café"/>'.encode("utf-16")
        for a, b in (("-", self.first), (self.first, "-"), ("-", "-")):
            result = subprocess.run([sys.executable, "ndiff.py", "--xml", a, b],
                                    input=data, capture_output=True, timeout=10)
            if a == b:
                self.assertEqual(result.returncode, 2)
                self.assertIn(b"standard input", result.stderr)
                self.assertFalse(result.stdout)
            else:
                # A different banner alone leaves the equality status intact.
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("café".encode(), result.stdout)
                self.assertFalse(result.stderr)

    def test_skipped_element(self):
        self.second.write_bytes(b'<kmaprun><host><ports>'
                                b'<port protocol="tcp"><script id="note" output="text"/></port>'
                                b'<port portid="2" protocol="tcp"><state state="closed"/></port>'
                                b'</ports></host></kmaprun>')
        scan = Scan()
        with contextlib.redirect_stderr(io.StringIO()) as diagnostics:
            scan.load_from_file(self.second)
        self.assertIn("skipping", diagnostics.getvalue())
        self.assertEqual(list(scan.hosts[0].ports), [(2, "tcp")])
        self.assertEqual(scan.hosts[0].ports[(2, "tcp")].script_results, [])


def call_quiet(args, **kwargs):
    """Run the CLI with the test interpreter and discard its output."""
    return subprocess.run([sys.executable, *args], stdout=subprocess.DEVNULL,
                          stderr=subprocess.STDOUT, env=dict(os.environ, PYTHONPATH="."),
                          timeout=10, **kwargs).returncode


class fixture_privacy_test(unittest.TestCase):
    def convert(self, data):
        with tempfile.TemporaryDirectory() as work:
            source = Path(work) / "original.xml"
            source.write_bytes(data)
            return subprocess.run([sys.executable, "test-scans/anonymize.py", str(source)],
                                  capture_output=True, timeout=10)

    def test_private_fields_and_aliases(self):
        report = """<?xml version="1.0" encoding="UTF-16"?>
        <!-- original private name -->
        <kmaprun args="kmap secret.example">
          <host><address addrtype="ipv6" addr="2001:db8::1"/>
            <address addrtype="mac" addr="AA:BB:CC:DD:EE:FF"/>
            <hostnames><hostname type="PTR"
              name='secret&#46;example'/></hostnames>
            <ports><port protocol="tcp" portid="1">
              <state state="open" reason_ip="::ffff:192.0.2.9"/>
              <service name="test" hostname="SECRET.example" version="1.2.3.4"
                       servicefp='original fingerprint'/>
              <script id="sample" output="secret.example &amp; 2001:db8::1"/>
            </port></ports>
            <trace><hop host="secret.example" ipaddr="2001:0db8:0:0:0:0:0:1"/>
              <hop ipaddr="::1"/><hop ipaddr="192.0.2.9"/></trace>
          </host>
        </kmaprun>""".encode('utf-16')
        result = self.convert(report)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b'')
        self.assertEqual(result.stdout, self.convert(report).stdout)
        for original in [b'secret', b'original', b'2001:', b'192.0.2.9', b'aa:bb:', b'servicefp']:
            self.assertNotIn(original, result.stdout.lower())
        doc = ET.fromstring(result.stdout)
        self.assertNotIn('args', doc.attrib)
        name = doc.find('.//hostname').get('name')
        self.assertTrue(name.endswith('.example.com'))
        self.assertEqual(name, doc.find('.//service').get('hostname'))
        self.assertEqual(name, doc.find('.//hop').get('host'))
        self.assertEqual(doc.find('.//service').get('version'), '1.2.3.4')
        addr = doc.find('.//address').get('addr')
        self.assertEqual(addr, doc.find('.//hop').get('ipaddr'))
        self.assertEqual(doc.find('.//script').get('output'), f'{name} & {addr}')
        for value in [addr, doc.findall('.//hop')[1].get('ipaddr'), doc.find('.//state').get('reason_ip')]:
            self.assertIn(ipaddress.ip_address(value), ipaddress.ip_network('fd00::/8'))
        self.assertIn(ipaddress.ip_address(doc.findall('.//hop')[2].get('ipaddr')),
                      ipaddress.ip_network('10.0.0.0/8'))

    @unittest.skipUnless(Path("/dev/full").exists(), "needs /dev/full")
    def test_fixture_write_failure(self):
        # A forced color policy or terminal size can mask closed-stdout
        # errors in argparse when running interactively.
        env = os.environ.copy()
        for key in ("TERM", "NO_COLOR", "FORCE_COLOR", "PYTHON_COLORS", "COLUMNS", "LINES"):
            env.pop(key, None)
        with open("/dev/full", "wb") as full:
            result = subprocess.run([sys.executable, "test-scans/anonymize.py", "test-scans/simple.xml"],
                                    stdout=full, stderr=subprocess.PIPE, timeout=10, env=env)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn(b"could not write", result.stderr)
        self.assertNotIn(b"Exception ignored", result.stderr)
        self.assertNotIn(b"Traceback", result.stderr)

    def test_bad_fixture_does_not_emit_partial_xml_or_names(self):
        for data in (b'<kmaprun><hostname name="private.example"/>',
                     b'<kmaprun><address addr="private.example"/></kmaprun>'):
            result = self.convert(data)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, b'')
            self.assertNotIn(b'private.example', result.stderr)
            self.assertNotIn(b'Traceback', result.stderr)


class exit_code_test(unittest.TestCase):
    NDIFF = "./scripts/ndiff"

    def test_exit_equal(self):
        """Test that the exit code is 0 when the diff is empty."""
        for format in ("--text", "--xml"):
            code = call_quiet([self.NDIFF, format,
                "test-scans/simple.xml", "test-scans/simple.xml"])
            self.assertEqual(code, 0)
        # Should be independent of verbosity.
        for format in ("--text", "--xml"):
            code = call_quiet([self.NDIFF, "-v", format,
                "test-scans/simple.xml", "test-scans/simple.xml"])
            self.assertEqual(code, 0)

    def test_exit_different(self):
        """Test that the exit code is 1 when the diff is not empty."""
        for format in ("--text", "--xml"):
            code = call_quiet([self.NDIFF, format,
                "test-scans/simple.xml", "test-scans/complex.xml"])
            self.assertEqual(code, 1)

    def test_exit_error(self):
        """Test that the exit code is 2 when there is an error."""
        code = call_quiet([self.NDIFF])
        self.assertEqual(code, 2)
        code = call_quiet([self.NDIFF, "test-scans/simple.xml"])
        self.assertEqual(code, 2)
        code = call_quiet([self.NDIFF, "test-scans/simple.xml",
            "test-scans/nonexistent.xml"])
        self.assertEqual(code, 2)
        code = call_quiet([self.NDIFF, "--nothing"])
        self.assertEqual(code, 2)

unittest.main()
