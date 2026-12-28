#!/usr/bin/env python3
"""Render saved XML with the installed report stylesheet, entirely offline."""
from pathlib import Path
import unittest

from lxml import etree, html


ROOT = Path(__file__).resolve().parents[1]
REPORT = b"""<kmaprun scanner="kmap" version="7.99" xmloutputversion="1.05">
<verbose level="0"/><debugging level="0"/>
<host>
  <status state="up" reason="user-set" reason_ttl="0"/>
  <address addr="2001:db8::1" addrtype="ipv6"/>
  <hostnames>
    <hostname name="reverse.example" type="PTR"/>
    <hostname name="requested.example" type="user"/>
  </hostnames>
  <ports>
    <port protocol="udp" portid="100">
      <state state="open|filtered" reason="no-response" reason_ttl="0"/>
      <script id="details" output="a &amp; b &lt; c"/>
    </port>
    <port protocol="tcp" portid="101">
      <state state="closed" reason="reset" reason_ttl="0"/>
      <script id="first" output="one"/><script id="second" output="two"/>
    </port>
    <port protocol="tcp" portid="102">
      <state state="filtered" reason="no-response" reason_ttl="0"/>
      <script id="third" output="three"/>
    </port>
    <port protocol="tcp" portid="103">
      <state state="open" reason="syn-ack" reason_ttl="42" reason_ip="2001:db8::2"/>
      <service name="example" product="Product" version="2" method="table" conf="3"/>
      <script id="last" output="four"/>
    </port>
  </ports>
  <trace proto="icmp">
    <hop ttl="1" rtt="0.00" ipaddr="2001:db8::2" host="first.example"/>
    <hop ttl="2" ipaddr="2001:db8::3"/>
  </trace>
</host>
<host>
  <status state="down" reason="no-response" reason_ttl="0"/>
  <address addr="2001:db8::1" addrtype="ipv6"/>
  <trace proto="tcp" port="80"><hop ttl="1" rtt="--"/></trace>
</host>
<runstats><finished time="1" elapsed="1"/><hosts up="1" down="1" total="2"/></runstats>
</kmaprun>"""


class ReportStylesheet(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = etree.fromstring(REPORT)
        etree.DTD(str(ROOT / 'docs/kmap.dtd')).assertValid(source)
        transform = etree.XSLT(etree.parse(str(ROOT / 'docs/kmap.xsl')),
                               access_control=etree.XSLTAccessControl.DENY_ALL)
        cls.page = html.fromstring(bytes(transform(source)))

    def test_port_details_stay_with_their_state(self):
        groups = self.page.xpath('//table[starts-with(@id, "porttable_")]/tbody')
        self.assertEqual(len(groups), 4)
        for group, state, outputs in zip(groups, ['open|filtered', 'closed', 'filtered', 'open'],
                                         [['a & b < c'], ['one', 'two'], ['three'], ['four']]):
            self.assertEqual(group.xpath('string(tr[1]/td[3])'), state)
            if state in ('closed', 'filtered'):
                self.assertEqual(group.get('class'), state)
            self.assertEqual([node.text_content().strip() for node in group.xpath('.//pre')], outputs)
        self.assertEqual([cell.text_content().strip() for cell in groups[-1].xpath('tr[1]/td')],
                         ['103', 'tcp', 'open', 'example', 'syn-ack from 2001:db8::2',
                          'Product', '2', ''])

    def test_host_menu(self):
        links = self.page.xpath('//ul[@id="menu"]//a[starts-with(@href,"#host_")]')
        self.assertEqual([link.text_content().strip() for link in links],
                         ['requested.example (2001:db8::1)', '2001:db8::1'])
        anchors = [link.get('href')[1:] for link in links]
        self.assertEqual(len(set(anchors)), 2)
        self.assertEqual(anchors, self.page.xpath('//a[starts-with(@name,"host_")]/@name'))

    def test_controls_target_distinct_sections(self):
        ids = self.page.xpath('//@id')
        self.assertEqual(len(ids), len(set(ids)))
        for href in self.page.xpath('//a[starts-with(@href, "javascript:toggle")]/@href'):
            if not href.startswith('javascript:toggleAll'):
                self.assertIn(href.split("'")[1], ids)

    def test_trace_without_port_or_positive_time(self):
        traces = self.page.xpath('//div[starts-with(@id,"trace_")]')
        self.assertEqual(len(traces), 2)
        self.assertIn('icmp', traces[0].text_content())
        self.assertEqual(traces[0].xpath('.//tr[2]/td/text()'),
                         ['1', '0.00', '2001:db8::2', 'first.example'])
        self.assertIn('2001:db8::3', traces[0].text_content())
        self.assertIn('80/tcp', traces[1].text_content())
        self.assertIn('--', traces[1].text_content())


if __name__ == '__main__':
    unittest.main()
