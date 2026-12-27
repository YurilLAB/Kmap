#!/usr/bin/env python3

# Ndiff
#
# This programs reads two Kmap XML files and displays a list of their
# differences.
#
# Copyright 2021 Kmap Software LLC
# Ndiff is distributed under the same license as Kmap. See the file
# LICENSE in the Kmap source distribution or
# https://github.com/YurilLAB/Kmap/blob/master/LICENSE for more details.
#
# Original author was David Fifield based on a design by Michael Pattrick

import contextlib
import datetime
import difflib
import functools
import getopt
import sys
import time

# Prevent loading PyXML
import xml
xml.__path__ = [x for x in xml.__path__ if "_xmlplus" not in x]

import xml.sax
import xml.sax.saxutils
from io import StringIO

verbose = False

NDIFF_XML_VERSION = "1"


def _single_line(value):
    """Keep control characters in a field from becoming separate diff rows."""
    return value if value.isprintable() else repr(value)[1:-1]


class OverrideEntityResolver(xml.sax.handler.EntityResolver):
    """This class overrides the default behavior of xml.sax to download
    remote DTDs, instead returning blank strings"""
    empty = StringIO()

    def resolveEntity(self, publicId, systemId):
        return OverrideEntityResolver.empty


class _BorrowedStream:
    """SAX closes its source. The caller still owns the stream it passed in."""
    def __init__(self, stream):
        self.read = stream.read
        self.name = getattr(stream, "name", None)

    def close(self):
        pass


class Scan(object):
    """A single Kmap scan, corresponding to a single invocation of Kmap. It is
    a container for a list of hosts. It also has utility methods to load itself
    from an Kmap XML file."""
    def __init__(self):
        self.scanner = None
        self.version = None
        self.args = None
        self.start_date = None
        self.end_date = None
        self.hosts = []
        self.pre_script_results = []
        self.post_script_results = []

    def sort_hosts(self):
        self.hosts.sort(key=lambda h: h.get_id())

    def load(self, f):
        """Replace this scan only after a complete, successful parse."""
        pending = Scan()
        parser = xml.sax.make_parser()
        parser.setEntityResolver(OverrideEntityResolver())
        parser.setContentHandler(KmapContentHandler(pending))
        parser.parse(_BorrowedStream(f) if hasattr(f, "read") else f)
        pending.pre_script_results.sort()
        pending.post_script_results.sort()
        self.__dict__.update(pending.__dict__)

    def load_from_file(self, filename):
        """Load a scan from the Kmap XML file with the given filename."""
        # Give SAX the bytes so the BOM and XML declaration determine the
        # encoding, independent of the user's locale.
        with open(filename, "rb") as f:
            self.load(f)

    def kmaprun_attributes(self):
        attrs = {}
        if self.scanner is not None:
            attrs["scanner"] = self.scanner
        if self.args is not None:
            attrs["args"] = self.args
        if self.start_date is not None:
            attrs["start"] = "%d" % time.mktime(self.start_date.timetuple())
            attrs["startstr"] = self.start_date.strftime(
                    "%a %b %d %H:%M:%S %Y")
        if self.version is not None:
            attrs["version"] = self.version
        return attrs

    def write_kmaprun_open(self, writer):
        writer.startElement("kmaprun", self.kmaprun_attributes())

    def write_kmaprun_close(self, writer):
        writer.endElement("kmaprun")

    def kmaprun_to_dom_fragment(self, document):
        writer = _DOMWriter(document)
        writer.empty("kmaprun", **self.kmaprun_attributes())
        return writer.fragment


class _DOMWriter:
    """Keep the Python fragment API using the same events as streamed output."""
    def __init__(self, document):
        self.document = document
        self.fragment = document.createDocumentFragment()
        self.parent = self.fragment

    def start(self, tag, **attrs):
        elem = self.document.createElement(tag)
        for key, value in attrs.items():
            elem.setAttribute(key, value)
        self.parent.appendChild(elem)
        self.parent = elem

    def end(self, tag):
        self.parent = self.parent.parentNode

    def empty(self, tag, **attrs):
        self.start(tag, **attrs)
        self.end(tag)


class _XMLModel:
    def to_dom_fragment(self, document):
        writer = _DOMWriter(document)
        self.write_xml(writer)
        return writer.fragment


class Host(_XMLModel):
    """A host with its recorded state, addresses, names, ports and OS matches.
    A missing side of a comparison has state None."""
    def __init__(self):
        self.state = None
        self.addresses = []
        self.hostnames = []
        self.ports = {}
        self.extraports = {}
        self.os = []
        self.script_results = []

    def get_id(self):
        """Return an id that is used to determine if hosts are "the same"
        across scans."""
        address = str(min(self.addresses)) if self.addresses else ""
        if not address and not self.hostnames:
            raise ValueError("a host needs an address or hostname for comparison")
        hostname = min(self.hostnames) if self.hostnames else ""
        return address.ljust(40) + hostname

    def format_name(self):
        """Return a human-readable identifier for this host."""
        address_s = ", ".join(_single_line(a.s) for a in sorted(self.addresses))
        hostname_s = ", ".join(_single_line(name) for name in sorted(self.hostnames))
        if len(hostname_s) > 0:
            if len(address_s) > 0:
                return "%s (%s)" % (hostname_s, address_s)
            else:
                return hostname_s
        elif len(address_s) > 0:
            return address_s
        else:
            return "<no name>"

    def add_port(self, port):
        self.ports[port.spec] = port

    def add_address(self, address):
        if address not in self.addresses:
            self.addresses.append(address)

    def add_hostname(self, hostname):
        if hostname not in self.hostnames:
            self.hostnames.append(hostname)

    def is_extraports(self, state):
        return state is None or state in self.extraports

    def extraports_string(self):
        locallist = [(count, _single_line(state)) for state, count in self.extraports.items()]
        # Reverse-sort by count.
        locallist.sort(reverse=True)
        return ", ".join(
                ["%d %s ports" % (count, state) for (count, state) in locallist])

    def write_state(self, writer):
        if self.state is not None:
            writer.empty("status", state=self.state)

    def write_extraports(self, writer):
        for state, count in self.extraports.items():
            writer.empty("extraports", state=state, count=str(count))

    def state_to_dom_fragment(self, document):
        writer = _DOMWriter(document)
        self.write_state(writer)
        return writer.fragment

    def hostname_to_dom_fragment(self, document, hostname):
        writer = _DOMWriter(document)
        writer.empty("hostname", name=hostname)
        return writer.fragment

    def extraports_to_dom_fragment(self, document):
        writer = _DOMWriter(document)
        self.write_extraports(writer)
        return writer.fragment

    def os_to_dom_fragment(self, document, os):
        writer = _DOMWriter(document)
        writer.empty("osmatch", name=os)
        return writer.fragment

    def write_xml(self, writer):
        writer.start("host")
        self.write_state(writer)
        for addr in self.addresses:
            addr.write_xml(writer)
        if self.hostnames:
            writer.start("hostnames")
            for hostname in self.hostnames:
                writer.empty("hostname", name=hostname)
            writer.end("hostnames")

        has_ports = bool(self.extraports)
        if has_ports:
            writer.start("ports")
            self.write_extraports(writer)
        for port in sorted(self.ports.values()):
            if not self.is_extraports(port.state):
                if not has_ports:
                    writer.start("ports")
                    has_ports = True
                port.write_xml(writer)
        if has_ports:
            writer.end("ports")

        if self.os:
            writer.start("os")
            for name in self.os:
                writer.empty("osmatch", name=name)
            writer.end("os")
        if self.script_results:
            writer.start("hostscript")
            for result in self.script_results:
                result.write_xml(writer)
            writer.end("hostscript")
        writer.end("host")


class Address(_XMLModel):
    def __init__(self, s):
        self.s = s

    def __eq__(self, other):
        return self.sort_key() == other.sort_key()

    def __ne__(self, other):
        return not self.__eq__(other)

    def __hash__(self):
        return hash(self.sort_key())

    def __lt__(self, other):
        return self.sort_key() < other.sort_key()

    def __str__(self):
        return str(self.s)

    def __unicode__(self):
        return self.s

    def new(type, s):
        if type == "ipv4":
            return IPv4Address(s)
        elif type == "ipv6":
            return IPv6Address(s)
        elif type == "mac":
            return MACAddress(s)
        else:
            raise ValueError("Unknown address type %s." % type)
    new = staticmethod(new)

    def write_xml(self, writer):
        writer.empty("address", addr=self.s, addrtype=self.type)


# The sort_key method in the Address subclasses determines the order in which
# addresses are displayed. We do IPv4, then IPv6, then MAC.


class IPv4Address(Address):
    type = property(lambda self: "ipv4")

    def sort_key(self):
        return (0, self.s)


class IPv6Address(Address):
    type = property(lambda self: "ipv6")

    def sort_key(self):
        return (1, self.s)


class MACAddress(Address):
    type = property(lambda self: "mac")

    def sort_key(self):
        return (2, self.s)


class Port(_XMLModel):
    """A single port, consisting of a port specification, a state, and a
    service version. A specification, or "spec," is the 2-tuple (number,
    protocol). So (10, "tcp") corresponds to the port 10/tcp. Port states are
    strings, or None for "unknown"."""
    def __init__(self, spec, state=None):
        self.spec = spec
        self.state = state
        self.service = Service()
        self.script_results = []

    def state_string(self):
        if self.state is None:
            return "unknown"
        else:
            return str(self.state)

    def spec_string(self):
        return "%d/%s" % self.spec

    def table_columns(self):
        return [self.spec_string(), self.state_string(),
                self.service.name_string(), self.service.version_string()]

    def __hash__(self):
        return hash(self.spec)

    def __lt__(self, other):
        return (self.spec, self.service, self.script_results) < (
            other.spec, other.service, other.script_results)

    def write_open(self, writer):
        writer.start("port", portid=str(self.spec[0]), protocol=self.spec[1])
        if self.state is not None:
            writer.empty("state", state=self.state)

    def write_xml(self, writer):
        self.write_open(writer)
        self.service.write_xml(writer)
        for result in self.script_results:
            result.write_xml(writer)
        writer.end("port")


class Service(_XMLModel):
    """A service version as determined by -sV scan. Also contains the looked-up
    port name if -sV wasn't used."""
    FIELDS = ("name", "product", "version", "extrainfo", "tunnel")

    def __init__(self):
        self.name = None
        self.product = None
        self.version = None
        self.extrainfo = None
        self.tunnel = None

        # self.hostname = None
        # self.ostype = None
        # self.devicetype = None

    __hash__ = None

    def __eq__(self, other):
        return self.name == other.name \
            and self.product == other.product \
            and self.version == other.version \
            and self.extrainfo == other.extrainfo \
            and self.tunnel == other.tunnel

    def __ne__(self, other):
        return not self.__eq__(other)

    def name_string(self):
        parts = []
        if self.tunnel is not None:
            parts.append(self.tunnel)
        if self.name is not None:
            parts.append(self.name)

        if len(parts) == 0:
            return None
        else:
            return "/".join(parts)

    def version_string(self):
        """Get a string like in the VERSION column of Kmap output."""
        parts = []
        if self.product is not None:
            parts.append(self.product)
        if self.version is not None:
            parts.append(self.version)
        if self.extrainfo is not None:
            parts.append("(%s)" % self.extrainfo)

        if len(parts) == 0:
            return None
        else:
            return " ".join(parts)

    def write_xml(self, writer):
        attrs = {}
        for key in self.FIELDS:
            value = getattr(self, key)
            if value is not None:
                attrs[key] = value
        if attrs:
            writer.empty("service", **attrs)


class ScriptResult(_XMLModel):
    def __init__(self):
        self.id = None
        self.output = None

    __hash__ = None

    def __eq__(self, other):
        return self.id == other.id and self.output == other.output

    def __ne__(self, other):
        return not self.__eq__(other)

    def __lt__(self, other):
        # diff_lists merges by id. A stable sort retains the original
        # order of multiple results with the same id.
        return self.id < other.id

    def get_lines(self):
        result = []
        lines = self.output.splitlines()
        if not lines:
            return ["|_ " + _single_line(self.id) + ":"]
        lines[0] = _single_line(self.id) + ": " + lines[0]
        for line in lines[:-1]:
            result.append("|  " + line)
        result.append("|_ " + lines[-1])
        return result

    def write_xml(self, writer):
        writer.empty("script", id=self.id, output=self.output)


def format_banner(scan):
    """Format a startup banner more or less like Kmap does."""
    scanner = "Kmap"
    if scan.scanner is not None and scan.scanner != "kmap":
        scanner = scan.scanner
    parts = [scanner]
    if scan.version is not None:
        parts.append(scan.version)
    parts.append("scan")
    if scan.start_date is not None:
        parts.append("initiated %s" % scan.start_date.strftime(
            "%a %b %d %H:%M:%S %Y"))
    if scan.args is not None:
        parts.append("as: %s" % scan.args)
    return _single_line(" ".join(parts))


def print_script_result_diffs_text(title, script_results_a, script_results_b,
        script_result_diffs, f=sys.stdout):
    table = Table("*")
    for sr_diff in script_result_diffs:
        sr_diff.append_to_port_table(table)
    if len(table) > 0:
        print(file=f)
        if len(script_results_b) == 0:
            print("-%s:" % title, file=f)
        elif len(script_results_a) == 0:
            print("+%s:" % title, file=f)
        else:
            print(" %s:" % title, file=f)
        table.write(f)


def _script_side(a, b, diffs):
    if a and b:
        return None, diffs
    if a:
        return "a", a
    return "b", b


def _write_script_diffs(writer, tag, a, b, diffs):
    if not a and not b:
        return
    side, results = _script_side(a, b, diffs)
    if side:
        writer.start(side)
    writer.start(tag)
    for result in results:
        result.write_xml(writer)
    writer.end(tag)
    if side:
        writer.end(side)


def script_result_diffs_to_dom_fragment(elem, script_results_a,
        script_results_b, script_result_diffs, document):
    # Legacy callers supply an element to populate, possibly with attributes.
    if not script_results_a and not script_results_b:
        return document.createDocumentFragment()
    writer = _DOMWriter(document)
    writer.parent = elem
    tag, results = _script_side(script_results_a, script_results_b, script_result_diffs)
    for result in results:
        result.write_xml(writer)
    if not tag:
        return elem
    side = document.createElement(tag)
    side.appendChild(elem)
    return side


def host_pairs(a, b):
    """Take hosts lists a and b, which must be sorted by id, and return pairs.
    When the heads of both lists have the same ids, they are returned together.
    Otherwise the one with the smaller id is returned, with an empty host as
    its counterpart, and the one with the higher id will remain in its list for
    a later iteration."""
    i = 0
    j = 0
    while i < len(a) and j < len(b):
        id_a, id_b = a[i].get_id(), b[j].get_id()
        if id_a < id_b:
            yield a[i], Host()
            i += 1
        elif id_a > id_b:
            yield Host(), b[j]
            j += 1
        else:
            yield a[i], b[j]
            i += 1
            j += 1
    while i < len(a):
        yield a[i], Host()
        i += 1
    while j < len(b):
        yield Host(), b[j]
        j += 1


class ScanDiff(object):
    """An abstract class for different diff output types. Subclasses must
    define various output methods."""
    def __init__(self, scan_a, scan_b, f=sys.stdout):
        """Create a ScanDiff from the "before" scan_a and the "after"
        scan_b."""
        self.scan_a = scan_a
        self.scan_b = scan_b
        self.f = f

    def has_changes(self):
        """Check report content without building output or counting every change."""
        a, b = self.scan_a, self.scan_b
        if a.pre_script_results != b.pre_script_results or a.post_script_results != b.post_script_results:
            return True
        a.sort_hosts()
        b.sort_hosts()
        return any(HostDiff(left, right).cost for left, right in host_pairs(a.hosts, b.hosts))

    def output(self):
        self.scan_a.sort_hosts()
        self.scan_b.sort_hosts()

        self.output_beginning()

        pre_script_result_diffs = ScriptResultDiff.diff_lists(
                self.scan_a.pre_script_results, self.scan_b.pre_script_results)
        self.output_pre_scripts(pre_script_result_diffs)

        cost = sum(d.changed for d in pre_script_result_diffs)
        # Currently we never consider diffing hosts with a different id
        # (address or host name), which could lead to better diffs.
        for host_a, host_b in host_pairs(self.scan_a.hosts, self.scan_b.hosts):
            h_diff = HostDiff(host_a, host_b)
            cost += h_diff.cost
            if h_diff.cost > 0 or verbose:
                self.output_host_diff(h_diff)

        post_script_result_diffs = ScriptResultDiff.diff_lists(
                self.scan_a.post_script_results,
                self.scan_b.post_script_results)
        self.output_post_scripts(post_script_result_diffs)
        cost += sum(d.changed for d in post_script_result_diffs)

        self.output_ending()

        return cost


class ScanDiffText(ScanDiff):
    def __init__(self, scan_a, scan_b, f=sys.stdout):
        ScanDiff.__init__(self, scan_a, scan_b, f)

    def output_beginning(self):
        banner_a = format_banner(self.scan_a)
        banner_b = format_banner(self.scan_b)
        if banner_a != banner_b:
            print("-%s" % banner_a, file=self.f)
            print("+%s" % banner_b, file=self.f)
        elif verbose:
            print(" %s" % banner_a, file=self.f)

    def output_pre_scripts(self, pre_script_result_diffs):
        print_script_result_diffs_text("Pre-scan script results",
            self.scan_a.pre_script_results, self.scan_b.pre_script_results,
            pre_script_result_diffs, self.f)

    def output_post_scripts(self, post_script_result_diffs):
        print_script_result_diffs_text("Post-scan script results",
            self.scan_a.post_script_results, self.scan_b.post_script_results,
            post_script_result_diffs, self.f)

    def output_host_diff(self, h_diff):
        print(file=self.f)
        h_diff.print_text(self.f)

    def output_ending(self):
        pass


class ScanDiffXML(ScanDiff):
    def __init__(self, scan_a, scan_b, f=sys.stdout):
        super().__init__(scan_a, scan_b, f)
        self.writer = XMLWriter(f)

    @functools.cached_property
    def document(self):
        # Only Python callers asking for DOM fragments need a document.
        from xml.dom.minidom import Document
        return Document()

    def kmaprun_differs(self):
        # A finish time belongs to runstats and is absent from the header.
        return any(getattr(self.scan_a, key) != getattr(self.scan_b, key)
                   for key in ("scanner", "version", "args", "start_date"))

    def output_beginning(self):
        self.writer.startDocument()
        self.writer.startElement("kmapdiff", {"version": NDIFF_XML_VERSION})
        self.writer.startElement("scandiff", {})
        if self.kmaprun_differs():
            for side, scan in (("a", self.scan_a), ("b", self.scan_b)):
                self.writer.startElement(side, {})
                self.writer.empty("kmaprun", **scan.kmaprun_attributes())
                self.writer.endElement(side)
        elif verbose:
            self.writer.empty("kmaprun", **self.scan_a.kmaprun_attributes())

    def output_pre_scripts(self, pre_script_result_diffs):
        if pre_script_result_diffs or verbose:
            _write_script_diffs(self.writer, "prescript", self.scan_a.pre_script_results,
                                self.scan_b.pre_script_results, pre_script_result_diffs)

    def output_post_scripts(self, post_script_result_diffs):
        if post_script_result_diffs or verbose:
            _write_script_diffs(self.writer, "postscript", self.scan_a.post_script_results,
                                self.scan_b.post_script_results, post_script_result_diffs)

    def output_host_diff(self, h_diff):
        h_diff.write_xml(self.writer)

    def output_ending(self):
        self.writer.endElement("scandiff")
        self.writer.endElement("kmapdiff")
        self.writer.endDocument()


class HostDiff(_XMLModel):
    """A diff of two Hosts. It contains the two hosts, variables describing
    what changed, and a list of PortDiffs and OS differences."""
    def __init__(self, host_a, host_b):
        self.host_a = host_a
        self.host_b = host_b
        self.state_changed = False
        self.id_changed = False
        self.os_changed = False
        self.extraports_changed = False
        self.ports = []
        self.port_diffs = {}
        self.os_diffs = []
        self.script_result_diffs = []
        self.cost = 0

        self.diff()

    def diff(self):
        if self.host_a.state != self.host_b.state:
            self.state_changed = True
            self.cost += 1

        if ((self.host_a.addresses != self.host_b.addresses and
             set(self.host_a.addresses) != set(self.host_b.addresses)) or
            (self.host_a.hostnames != self.host_b.hostnames and
             set(self.host_a.hostnames) != set(self.host_b.hostnames))):
            self.id_changed = True
            self.cost += 1

        ports_a, ports_b = self.host_a.ports, self.host_b.ports
        specs = ports_a.keys()
        if specs != ports_b.keys():
            specs = specs | ports_b.keys()
        for spec in sorted(specs):
            # Currently we only compare ports with the same spec. This ignores
            # the possibility that a service is moved lock, stock, and barrel
            # to another port.
            port_a = ports_a.get(spec)
            port_b = ports_b.get(spec)
            if (not verbose and port_a is not None and port_b is not None
                    and port_a.state == port_b.state and port_a.service == port_b.service
                    and port_a.script_results == port_b.script_results):
                continue
            diff = PortDiff(port_a or Port(spec), port_b or Port(spec))
            if self.include_diff(diff):
                port = port_a or port_b
                self.ports.append(port)
                self.port_diffs[port] = diff
                self.cost += diff.cost

        if self.host_a.os == self.host_b.os:
            size = len(self.host_a.os)
            self.os_diffs = [("equal", 0, size, 0, size)] if size else []
        else:
            self.os_changed = True
            matcher = difflib.SequenceMatcher(None, self.host_a.os, self.host_b.os)
            self.os_diffs = matcher.get_opcodes()
            self.cost += sum(op[0] != "equal" for op in self.os_diffs)

        # A state/count summary is a mapping. Its XML order has no meaning.
        if self.host_a.extraports != self.host_b.extraports:
            self.extraports_changed = True
            self.cost += 1

        if self.host_a.script_results or self.host_b.script_results:
            self.script_result_diffs = ScriptResultDiff.diff_lists(
                    self.host_a.script_results, self.host_b.script_results)
            self.cost += sum(d.changed for d in self.script_result_diffs)

    def include_diff(self, diff):
        # Don't include the diff if the states are only extraports. Include all
        # diffs, even those with cost == 0, in verbose mode.
        if self.host_a.is_extraports(diff.port_a.state) and \
           self.host_b.is_extraports(diff.port_b.state):
            return False
        elif verbose:
            return True
        return diff.cost > 0

    def print_text(self, f=sys.stdout):
        host_a = self.host_a
        host_b = self.host_b

        # Names and addresses.
        if self.id_changed:
            if host_a.state is not None:
                print("-%s:" % host_a.format_name(), file=f)
            if self.host_b.state is not None:
                print("+%s:" % host_b.format_name(), file=f)
        else:
            print(" %s:" % host_a.format_name(), file=f)

        # State.
        if self.state_changed:
            if host_a.state is not None:
                print("-Host is %s." % _single_line(host_a.state), file=f)
            if host_b.state is not None:
                print("+Host is %s." % _single_line(host_b.state), file=f)
        elif verbose:
            print(" Host is %s." % _single_line(host_b.state), file=f)

        # Extraports.
        if self.extraports_changed:
            if len(host_a.extraports) > 0:
                print("-Not shown: %s" % host_a.extraports_string(), file=f)
            if len(host_b.extraports) > 0:
                print("+Not shown: %s" % host_b.extraports_string(), file=f)
        elif verbose:
            if len(host_a.extraports) > 0:
                print(" Not shown: %s" % host_a.extraports_string(), file=f)

        # Port table.
        port_table = Table("** * * *")
        if host_a.state is None:
            mark = "+"
        elif host_b.state is None:
            mark = "-"
        else:
            mark = " "
        port_table.append((mark, "PORT", "STATE", "SERVICE", "VERSION"))

        for port in self.ports:
            port_diff = self.port_diffs[port]
            port_diff.append_to_port_table(port_table, host_a, host_b)

        if len(port_table) > 1:
            port_table.write(f)

        # OS changes.
        if self.os_changed or verbose:
            if len(host_a.os) > 0:
                if len(host_b.os) > 0:
                    print(" OS details:", file=f)
                else:
                    print("-OS details:", file=f)
            elif len(host_b.os) > 0:
                print("+OS details:", file=f)
            # os_diffs is a list of 5-tuples returned by
            # difflib.SequenceMatcher.
            for op, i1, i2, j1, j2 in self.os_diffs:
                if op == "replace" or op == "delete":
                    for i in range(i1, i2):
                        print("-  %s" % _single_line(host_a.os[i]), file=f)
                if op == "replace" or op == "insert":
                    for i in range(j1, j2):
                        print("+  %s" % _single_line(host_b.os[i]), file=f)
                if op == "equal":
                    for i in range(i1, i2):
                        print("   %s" % _single_line(host_a.os[i]), file=f)

        print_script_result_diffs_text("Host script results",
            host_a.script_results, host_b.script_results,
            self.script_result_diffs, f)

    @staticmethod
    def _write_set(writer, left, right, emit):
        a, b = set(left), set(right)
        for item in sorted(a & b):
            emit(item)
        for side, items in (("a", a - b), ("b", b - a)):
            if items:
                writer.start(side)
                for item in sorted(items):
                    emit(item)
                writer.end(side)

    def write_xml(self, writer):
        a, b = self.host_a, self.host_b
        writer.start("hostdiff")
        if a.state is None or b.state is None:
            # The host is missing on one side. Output the other in full.
            for side, host in (("a", a), ("b", b)):
                if host.state is not None:
                    writer.start(side)
                    host.write_xml(writer)
                    writer.end(side)
            writer.end("hostdiff")
            return

        writer.start("host")
        if a.state != b.state:
            for side, host in (("a", a), ("b", b)):
                writer.start(side)
                host.write_state(writer)
                writer.end(side)
        elif verbose:
            a.write_state(writer)

        self._write_set(writer, a.addresses, b.addresses,
                        lambda addr: addr.write_xml(writer))
        if a.hostnames or b.hostnames:
            writer.start("hostnames")
            self._write_set(writer, a.hostnames, b.hostnames,
                            lambda name: writer.empty("hostname", name=name))
            writer.end("hostnames")

        if a.extraports or b.extraports or self.ports:
            writer.start("ports")
            if self.extraports_changed:
                for side, host in (("a", a), ("b", b)):
                    writer.start(side)
                    host.write_extraports(writer)
                    writer.end(side)
            else:
                a.write_extraports(writer)
            for port in self.ports:
                diff = self.port_diffs[port]
                if diff.cost:
                    diff.write_xml(writer)
                elif verbose:
                    port.write_xml(writer)
            writer.end("ports")

        if self.os_diffs and (self.os_changed or verbose):
            writer.start("os")
            for op, i1, i2, j1, j2 in self.os_diffs:
                if op in ("replace", "delete"):
                    writer.start("a")
                    for i in range(i1, i2):
                        writer.empty("osmatch", name=a.os[i])
                    writer.end("a")
                if op in ("replace", "insert"):
                    writer.start("b")
                    for j in range(j1, j2):
                        writer.empty("osmatch", name=b.os[j])
                    writer.end("b")
                if op == "equal":
                    for i in range(i1, i2):
                        writer.empty("osmatch", name=a.os[i])
            writer.end("os")

        if self.script_result_diffs or verbose:
            _write_script_diffs(writer, "hostscript", a.script_results,
                                b.script_results, self.script_result_diffs)
        writer.end("host")
        writer.end("hostdiff")


class PortDiff(_XMLModel):
    """A diff of two Ports. It contains the two ports and the cost of changing
    one into the other. If the cost is 0 then the two ports are the same."""
    def __init__(self, port_a, port_b):
        self.port_a = port_a
        self.port_b = port_b
        self.script_result_diffs = []
        self.cost = 0

        self.diff()

    def diff(self):
        if self.port_a.spec != self.port_b.spec:
            self.cost += 1

        if self.port_a.state != self.port_b.state:
            self.cost += 1

        if self.port_a.service != self.port_b.service:
            self.cost += 1

        if self.port_a.script_results or self.port_b.script_results:
            self.script_result_diffs = ScriptResultDiff.diff_lists(
                    self.port_a.script_results, self.port_b.script_results)
            self.cost += sum(d.changed for d in self.script_result_diffs)

    # PortDiffs are inserted into a Table and then printed, not printed out
    # directly. That's why this class has append_to_port_table instead of
    # print_text.
    def append_to_port_table(self, table, host_a, host_b):
        """Append this port diff to a Table containing five columns:
            +- PORT STATE SERVICE VERSION
        The "+-" stands for the diff indicator column."""
        a, b = self.port_a, self.port_b
        # A missing entry and an explicit state of "unknown" have the same
        # display string. Decide which sides exist before formatting them.
        if a.spec != b.spec or a.state != b.state:
            if not host_a.is_extraports(a.state):
                table.append(["-"] + a.table_columns())
            if not host_b.is_extraports(b.state):
                table.append(["+"] + b.table_columns())
        elif a.service != b.service:
            old, new = a.table_columns(), b.table_columns()
            # A product plus version can look identical to a product alone.
            if all((x or "").rstrip() == (y or "").rstrip() for x, y in zip(old, new)):
                table.append([" "] + old)
                for field in Service.FIELDS:
                    left, right = getattr(a.service, field), getattr(b.service, field)
                    if left != right:
                        for mark, value in (("-", left), ("+", right)):
                            text = repr(value) if value is not None else "<absent>"
                            table.append_raw(f"{mark}|_ {field}: {text}")
            else:
                if not host_a.is_extraports(a.state):
                    table.append(["-"] + old)
                if not host_b.is_extraports(b.state):
                    table.append(["+"] + new)
        elif verbose or self.script_result_diffs:
            table.append([" "] + a.table_columns())

        for sr_diff in self.script_result_diffs:
            sr_diff.append_to_port_table(table)

    def write_xml(self, writer):
        a, b = self.port_a, self.port_b
        writer.start("portdiff")
        if a.spec == b.spec and a.state == b.state:
            a.write_open(writer)
            if a.service == b.service:
                a.service.write_xml(writer)
            else:
                for side, port in (("a", a), ("b", b)):
                    writer.start(side)
                    port.service.write_xml(writer)
                    writer.end(side)
            for result in self.script_result_diffs:
                result.write_xml(writer)
            writer.end("port")
        else:
            for side, port in (("a", a), ("b", b)):
                writer.start(side)
                port.write_xml(writer)
                writer.end(side)
        writer.end("portdiff")


class ScriptResultDiff(_XMLModel):
    def __init__(self, sr_a, sr_b):
        """One of sr_a and sr_b may be None."""
        self.sr_a = sr_a
        self.sr_b = sr_b
        # Verbose mode includes identical results for display only.
        self.changed = sr_a is None or sr_b is None or sr_a != sr_b

    def diff_lists(a, b):
        """Return a list of ScriptResultDiffs from two sorted lists of
        ScriptResults."""
        diffs = []
        i = 0
        j = 0
        # This algorithm is like a merge of sorted lists.
        while i < len(a) and j < len(b):
            if a[i].id < b[j].id:
                diffs.append(ScriptResultDiff(a[i], None))
                i += 1
            elif a[i].id > b[j].id:
                diffs.append(ScriptResultDiff(None, b[j]))
                j += 1
            else:
                if a[i].output != b[j].output or verbose:
                    diffs.append(ScriptResultDiff(a[i], b[j]))
                i += 1
                j += 1
        while i < len(a):
            diffs.append(ScriptResultDiff(a[i], None))
            i += 1
        while j < len(b):
            diffs.append(ScriptResultDiff(None, b[j]))
            j += 1
        return diffs
    diff_lists = staticmethod(diff_lists)

    # Script result diffs are appended to a port table rather than being
    # printed directly, so append_to_port_table exists instead of print_text.
    def append_to_port_table(self, table):
        if self.sr_a is None or self.sr_b is None or not self.changed:
            if self.changed or verbose:
                mark = "+" if self.sr_a is None else "-" if self.sr_b is None else " "
                for line in (self.sr_a or self.sr_b).get_lines():
                    table.append_raw(mark + line)
            return
        a_lines = self.sr_a.get_lines()
        b_lines = self.sr_b.get_lines()
        if (len(a_lines) == len(b_lines) and
                all(a.rstrip() == b.rstrip() for a, b in zip(a_lines, b_lines))):
            # splitlines() drops separators and a final newline. Trailing
            # whitespace is hard to see. Show the actual values in both cases.
            for mark, result in (("-", self.sr_a), ("+", self.sr_b)):
                table.append_raw(f"{mark}|_ {_single_line(result.id)}: {result.output!r}")
            return
        diffs = difflib.SequenceMatcher(None, a_lines, b_lines)
        for op, i1, i2, j1, j2 in diffs.get_opcodes():
            if op == "replace" or op == "delete":
                for k in range(i1, i2):
                    table.append_raw("-" + a_lines[k])
            if op == "replace" or op == "insert":
                for k in range(j1, j2):
                    table.append_raw("+" + b_lines[k])
            if op == "equal":
                for k in range(i1, i2):
                    table.append_raw(" " + a_lines[k])

    def write_xml(self, writer):
        if not self.changed:
            self.sr_a.write_xml(writer)
            return
        for side, result in (("a", self.sr_a), ("b", self.sr_b)):
            if result is not None:
                writer.start(side)
                result.write_xml(writer)
                writer.end(side)


class Table(object):
    """A table of character data, like KmapOutputTable."""
    def __init__(self, template):
        """template is a string consisting of "*" and other characters. Each
        "*" is a left-justified space-padded field. All other characters are
        copied to the output."""
        self.widths = []
        self.rows = []
        self.prefix = ""
        self.padding = []
        j = 0
        while j < len(template) and template[j] != "*":
            j += 1
        self.prefix = template[:j]
        j += 1
        i = j
        while j < len(template):
            while j < len(template) and template[j] != "*":
                j += 1
            self.padding.append(template[i:j])
            j += 1
            i = j

    def append(self, row):
        row = list(row)
        # Remove trailing Nones.
        while len(row) > 0 and row[-1] is None:
            row.pop()

        for i in range(len(row)):
            if row[i] is None:
                s = ""
            else:
                s = _single_line(str(row[i]))
            if i == len(self.widths):
                self.widths.append(len(s))
            elif len(s) > self.widths[i]:
                self.widths[i] = len(s)
            row[i] = s
        self.rows.append(row)

    def append_raw(self, s):
        """Append a raw string for a row that is not formatted into columns."""
        self.rows.append(s)

    def __len__(self):
        return len(self.rows)

    def lines(self):
        for row in self.rows:
            if isinstance(row, str):
                yield row
                continue
            parts = [self.prefix]
            for i, field in enumerate(row):
                padding = self.padding[i] if i < len(self.padding) else ""
                # Right padding on the final column is normally stripped.
                # Avoid allocating it for every row with a long outlier.
                if i + 1 < len(row) or padding.rstrip():
                    field = field.ljust(self.widths[i])
                parts.extend((field, padding))
            yield "".join(parts).rstrip()

    def write(self, f):
        # Don't materialize a second, fully padded copy of a large table.
        for line in self.lines():
            f.write(line + "\n")

    def __str__(self):
        return "\n".join(self.lines())


def warn(message):
    """Print a warning to stderr."""
    print(_single_line(message), file=sys.stderr)


class KmapContentHandler(xml.sax.handler.ContentHandler):
    """The xml.sax ContentHandler for the XML parser. It contains a Scan object
    that is filled in and can be read back again once the parse method is
    finished."""
    def __init__(self, scan):
        xml.sax.handler.ContentHandler.__init__(self)
        self.scan = scan

        # We keep a stack of the elements we've seen, pushing on start and
        # popping on end.
        self.element_stack = []

        self.current_host = None
        self.current_port = None
        self.skip_depth = 0
        self._labels = {}

    def _label(self, value):
        # Expat creates fresh strings even for common labels repeated across
        # thousands of entries. Bound both entry size and count per document.
        if value is None or len(value) > 64:
            return value
        if len(self._labels) >= 256:
            return self._labels.get(value, value)
        return self._labels.setdefault(value, value)

    # Validate the containers of fields we consume. Other extensions may
    # be present. Never use assertions to validate input XML (python -O).
    _parents = {
        "kmaprun": None, "host": "kmaprun", "hosthint": "kmaprun",
        "prescript": "kmaprun", "postscript": "kmaprun", "runstats": "kmaprun",
        "status": "host", "address": "host", "hostnames": "host",
        "ports": "host", "os": "host", "hostscript": "host",
        "hostname": "hostnames", "extraports": "ports", "port": "ports",
        "state": "port", "service": "port", "osmatch": "os", "finished": "runstats",
    }

    def parent_element(self):
        """Return the name of the element containing the current one, or None
        if this is the root element."""
        if len(self.element_stack) == 0:
            return None
        return self.element_stack[-1]

    def startElement(self, name, attrs):
        if self.skip_depth:
            self.skip_depth += 1
            return
        parent = self.element_stack[-1] if self.element_stack else None
        if parent is None and name != "kmaprun":
            raise xml.sax.SAXParseException(f"expected <kmaprun>, found <{name}>",
                                           None, self._locator)
        if self._parents.get(name, parent) != parent:
            raise xml.sax.SAXParseException(f"unexpected <{name}> inside <{parent}>",
                                           None, self._locator)
        if name == "hosthint":
            # Ignore the entire hint, including nested end tags.
            self.skip_depth = 1
            return
        handler = self._starts.get(name)
        if handler is not None:
            handler(self, name, attrs)
        self.element_stack.append(name)

    def endElement(self, name):
        if self.skip_depth:
            self.skip_depth -= 1
            return
        self.element_stack.pop()
        if name == "host":
            self._end_host()
        elif name == "port":
            self._end_port()

    def _timestamp(self, name, attrs, key):
        try:
            return datetime.datetime.fromtimestamp(int(attrs[key]))
        except (ValueError, OverflowError, OSError) as error:
            raise xml.sax.SAXParseException(
                f"invalid {key} timestamp in <{name}> (expected Unix seconds)",
                error, self._locator) from error

    def _start_kmaprun(self, name, attrs):
        if "start" in attrs:
            self.scan.start_date = self._timestamp(name, attrs, "start")
        self.scan.scanner = attrs.get("scanner")
        self.scan.args = attrs.get("args")
        self.scan.version = attrs.get("version")

    def _start_host(self, name, attrs):
        self.current_host = Host()
        self.scan.hosts.append(self.current_host)

    def _start_status(self, name, attrs):
        state = self._label(attrs.get("state"))
        if not state:
            warn('%s element of host %s is missing the "state" attribute; '
                    'assuming "unknown".' % (
                        name, self.current_host.format_name()))
            state = "unknown"
        self.current_host.state = state

    def _start_address(self, name, attrs):
        addr = attrs.get("addr")
        if not addr:
            warn('%s element of host %s is missing the "addr" '
                    'attribute; skipping.' % (
                        name, self.current_host.format_name()))
            return
        addrtype = attrs.get("addrtype", "ipv4")
        self.current_host.add_address(Address.new(addrtype, addr))

    def _start_hostname(self, name, attrs):
        hostname = attrs.get("name")
        if not hostname:
            warn('%s element of host %s is missing the "name" '
                    'attribute; skipping.' % (
                        name, self.current_host.format_name()))
            return
        self.current_host.add_hostname(hostname)

    def _start_extraports(self, name, attrs):
        state = self._label(attrs.get("state"))
        if not state:
            warn('%s element of host %s is missing the "state" '
                    'attribute; assuming "unknown".' % (
                        name, self.current_host.format_name()))
            state = "unknown"
        if state in self.current_host.extraports:
            warn('Duplicate extraports state "%s" in host %s.' % (
                state, self.current_host.format_name()))

        count = attrs.get("count")
        if count is None:
            warn('%s element of host %s is missing the "count" '
                    'attribute; assuming 0.' % (
                        name, self.current_host.format_name()))
            count = 0
        else:
            try:
                count = int(count)
            except ValueError:
                warn("Can't convert extraports count \"%s\" "
                        "to an integer in host %s; assuming 0." % (
                            attrs["count"], self.current_host.format_name()))
                count = 0
        self.current_host.extraports[state] = count

    def _start_port(self, name, attrs):
        portid_str = attrs.get("portid")
        if portid_str is None:
            warn('%s element of host %s missing the "portid" '
                    'attribute; skipping.' % (
                        name, self.current_host.format_name()))
            return
        try:
            portid = int(portid_str)
        except ValueError:
            warn("Can't convert portid \"%s\" to an integer "
                    "in host %s; skipping port." % (
                        portid_str, self.current_host.format_name()))
            return
        protocol = self._label(attrs.get("protocol"))
        if not protocol:
            warn('%s element of host %s missing the "protocol" '
                    'attribute; skipping.' % (
                        name, self.current_host.format_name()))
            return
        self.current_port = Port((portid, protocol))

    def _start_state(self, name, attrs):
        if self.current_port is None:
            return
        if not attrs.get("state"):
            warn('%s element of port %s is missing the "state" '
                    'attribute; assuming "unknown".' % (
                        name, self.current_port.spec_string()))
            self.current_port.state = "unknown"
        else:
            self.current_port.state = self._label(attrs["state"])

    def _start_service(self, name, attrs):
        if self.current_port is None:
            return
        self.current_port.service.name = self._label(attrs.get("name"))
        self.current_port.service.product = self._label(attrs.get("product"))
        self.current_port.service.version = self._label(attrs.get("version"))
        self.current_port.service.extrainfo = attrs.get("extrainfo")
        self.current_port.service.tunnel = self._label(attrs.get("tunnel"))

    def _start_script(self, name, attrs):
        result = ScriptResult()
        result.id = self._label(attrs.get("id"))
        if not result.id:
            warn('%s element missing the "id" attribute; skipping.' % name)
            return

        result.output = attrs.get("output")
        if result.output is None:
            warn('%s element missing the "output" attribute; skipping.'
                    % name)
            return
        if self.parent_element() == "prescript":
            self.scan.pre_script_results.append(result)
        elif self.parent_element() == "postscript":
            self.scan.post_script_results.append(result)
        elif self.parent_element() == "hostscript":
            self.current_host.script_results.append(result)
        elif self.parent_element() == "port":
            if self.current_port is not None:
                self.current_port.script_results.append(result)
        else:
            warn("%s element not inside prescript, postscript, hostscript, "
                    "or port element; ignoring." % name)
            return

    def _start_osmatch(self, name, attrs):
        if "name" not in attrs:
            warn('%s element of host %s is missing the "name" '
                    'attribute; skipping.' % (
                        name, self.current_host.format_name()))
            return
        self.current_host.os.append(attrs["name"])

    def _start_finished(self, name, attrs):
        if "time" in attrs:
            self.scan.end_date = self._timestamp(name, attrs, "time")

    def _end_host(self):
        if self.current_host.state is None:
            warn('Host %s has no status; assuming "unknown".' % self.current_host.format_name())
            self.current_host.state = "unknown"
        self.current_host.script_results.sort()
        self.current_host = None

    def _end_port(self):
        # _start_port may have warned and skipped this element.
        if self.current_port is not None:
            if self.current_port.state is None:
                warn('Port %s has no state; assuming "unknown".' % self.current_port.spec_string())
                self.current_port.state = "unknown"
            self.current_port.script_results.sort()
            self.current_host.add_port(self.current_port)
            self.current_port = None

    # Unbound methods keep the parser from retaining a complete scan via
    # a cycle of handler -> bound method -> handler.
    _starts = {
        "kmaprun": _start_kmaprun, "host": _start_host, "status": _start_status,
        "address": _start_address, "hostname": _start_hostname,
        "extraports": _start_extraports, "port": _start_port,
        "state": _start_state, "service": _start_service, "script": _start_script,
        "osmatch": _start_osmatch, "finished": _start_finished,
    }


class XMLWriter(xml.sax.saxutils.XMLGenerator):
    """Write XML as it is visited, retaining at most one opening tag.

    quoteattr emits character references for tabs, newlines and carriage
    returns, which XML parsers would otherwise normalize to spaces.
    """
    def __init__(self, f):
        super().__init__(f, "utf-8")
        self.f = f
        self.pending = None

    @staticmethod
    def _tag(tag, attrs):
        parts = ["<", tag]
        for key, value in attrs.items():
            quoted = xml.sax.saxutils.quoteattr(value, {'"': '&quot;'})
            parts.extend((" ", key, "=", quoted))
        return "".join(parts)

    def _flush_open(self):
        if self.pending is not None:
            self.f.write(self.pending + ">\n")
            self.pending = None

    def start(self, tag, **attrs):
        self._flush_open()
        self.pending = self._tag(tag, attrs)

    def empty(self, tag, **attrs):
        self._flush_open()
        self.f.write(self._tag(tag, attrs) + "/>\n")

    def end(self, tag):
        if self.pending is not None:
            self.f.write(self.pending + "/>\n")
            self.pending = None
        else:
            self.f.write("</" + tag + ">\n")

    def frag(self, frag):
        if frag.nodeType == frag.ELEMENT_NODE:
            self.start(frag.tagName, **dict(frag.attributes.items()))
            for child in frag.childNodes:
                self.frag(child)
            self.end(frag.tagName)
        elif frag.nodeType == frag.DOCUMENT_FRAGMENT_NODE:
            for child in frag.childNodes:
                self.frag(child)
        else:
            self._flush_open()
            frag.writexml(self.f, newl="\n")

    def frag_a(self, frag):
        self.startElement("a", {})
        self.frag(frag)
        self.endElement("a")

    def frag_b(self, frag):
        self.startElement("b", {})
        self.frag(frag)
        self.endElement("b")


def usage():
    print("""\
Usage: %s [OPTIONS] BEFORE.xml AFTER.xml
Compare two saved Kmap XML reports. Use - for one input to read from stdin.

  -h, --help     show this help
  -v, --verbose  also show unchanged records
  -q, --quiet    use exit status only, without verbose or format options
  --text         show a text comparison (default)
  --xml          write a UTF-8 XML comparison

Examples
  ndiff before.xml after.xml
  ndiff --xml before.xml - < after.xml > changes.xml
  ndiff -q before.xml after.xml

Exit status is 0 for no changes, 1 for changes, or 2 for an error.
Differences in the report header alone do not change the exit status.""" % sys.argv[0])


EXIT_EQUAL = 0
EXIT_DIFFERENT = 1
EXIT_ERROR = 2


def usage_error(msg):
    print("%s: %s" % (sys.argv[0], msg), file=sys.stderr)
    print("Try '%s -h' for help." % sys.argv[0], file=sys.stderr)
    sys.exit(EXIT_ERROR)


def main():
    global verbose
    verbose = False
    quiet = False
    output_format = None
    try:
        opts, input_filenames = getopt.gnu_getopt(
                sys.argv[1:], "hqv", ["help", "quiet", "text", "verbose", "xml"])
    except getopt.GetoptError as e:
        usage_error(e.msg)
    for option, _ in opts:
        if option in ("-h", "--help"):
            usage()
            return EXIT_EQUAL
        if option in ("-v", "--verbose"):
            verbose = True
        elif option in ("-q", "--quiet"):
            quiet = True
        elif option in ("--text", "--xml"):
            if output_format is not None and option != output_format:
                usage_error("choose either --text or --xml.")
            output_format = option

    if quiet and (verbose or output_format):
        usage_error("use --quiet without --verbose, --text or --xml.")
    if len(input_filenames) != 2:
        usage_error("specify two XML reports, BEFORE and AFTER.")
    if input_filenames.count("-") > 1:
        usage_error("only one report can be read from standard input.")

    scan_a, scan_b = Scan(), Scan()
    for scan, filename in zip((scan_a, scan_b), input_filenames):
        try:
            if filename == "-":
                filename = "standard input"
                scan.load(getattr(sys.stdin, "buffer", sys.stdin))
            else:
                scan.load_from_file(filename)
            for number, host in enumerate(scan.hosts, 1):
                if not host.addresses and not host.hostnames:
                    raise ValueError(f"host {number} needs an address or hostname for comparison")
        except OSError as e:
            print("Can't open file: %s" % e, file=sys.stderr)
            return EXIT_ERROR
        except xml.sax.SAXParseException as e:
            # The parser includes the filename, line and column.
            print(f"Can't parse XML: {e}", file=sys.stderr)
            return EXIT_ERROR
        except (xml.sax.SAXException, ValueError, OverflowError, LookupError) as e:
            print(f"Can't parse {filename}: {e}", file=sys.stderr)
            return EXIT_ERROR

    if quiet:
        changed = ScanDiff(scan_a, scan_b).has_changes()
    elif output_format == "--xml":
        # XMLWriter declares UTF-8, even when redirected stdout defaults to
        # a legacy encoding. Text output still uses the user's encoding.
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")
        changed = ScanDiffXML(scan_a, scan_b, sys.stdout).output()
    else:
        changed = ScanDiffText(scan_a, scan_b, sys.stdout).output()
    return EXIT_DIFFERENT if changed else EXIT_EQUAL


# Catch uncaught exceptions so they can produce an exit code of 2 (EXIT_ERROR),
# not 1 like they would by default.
def excepthook(type, value, tb):
    sys.__excepthook__(type, value, tb)
    sys.exit(EXIT_ERROR)

def run_main():
    sys.excepthook = excepthook
    try:
        status = main()
        sys.stdout.flush()
    except MemoryError:
        print("Not enough memory to compare these reports.", file=sys.stderr)
        status = EXIT_ERROR
    except (OSError, UnicodeError) as e:
        # A second failed flush at interpreter shutdown would replace the
        # documented error status with Python's exit code 120.
        with contextlib.suppress(OSError, UnicodeError):
            sys.stdout.close()
        print(f"Can't write output: {e}", file=sys.stderr)
        status = EXIT_ERROR
    sys.exit(status)

if __name__ == "__main__":
    run_main()
