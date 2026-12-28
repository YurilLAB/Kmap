#!/usr/bin/env python3
"""Pseudonymize a saved Kmap XML fixture. Review free text before sharing.

Aliases are deterministic and are not a guarantee of anonymity. Unknown
hostnames in script output, product details and other identifiers may remain.
"""

import argparse
import contextlib
import hashlib
import ipaddress
import random
import re
import sys
import xml.etree.ElementTree as ET


def generator(value):
    # Retain the original fixture generator's deterministic seed.
    return random.Random(int.from_bytes(hashlib.sha512(value.encode()).digest(), 'big'))


def anonymize_hostname(name):
    r = generator(name)
    prefix = ''.join(r.sample('acbdefghijklmnopqrstuvwxyz', r.randrange(5, 10)))
    return f'{prefix}-{r.randrange(1000)}.example.com'


MAC = re.compile(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}')


def anonymize_address(value):
    if MAC.fullmatch(value):
        r = generator(value.upper())
        return '00:00:00:' + ':'.join(f'{r.randrange(256):02X}' for _ in range(3))
    address = ipaddress.ip_address(value)
    r = generator(str(address))
    if address.version == 4:
        return '10.' + '.'.join(str(r.randrange(256)) for _ in range(3))
    groups = [0xFD00 + r.randrange(256)] + [r.randrange(65536) for _ in range(7)]
    return ':'.join(f'{group:04X}' for group in groups)


# Structured fields are handled directly. Also replace recognizable address
# literals and previously declared hostnames in free-form text.
TOKEN = re.compile(r'(?<![\w:])(?:[\da-fA-F]*:[\da-fA-F:.]+(?:%[\w.-]+)?|[\w.-]+)')


def anonymize_file(source):
    # Parse before writing anything. This respects XML encoding, character
    # references and attribute order, and drops comments and processing
    # instructions which often repeat the original command line.
    tree = ET.parse(source)
    root = tree.getroot()
    if root.tag != 'kmaprun':
        raise ValueError('expected a Kmap report')
    root.attrib.pop('args', None)
    root.attrib.pop('profile_name', None)
    names = {}
    for element in tree.iter():
        element.attrib.pop('servicefp', None)
        if element.tag == 'target' and 'specification' in element.attrib:
            element.set('specification', '[redacted]')
        for key, value in element.attrib.items():
            if key in ('addr', 'ipaddr', 'reason_ip', 'reasonsrc'):
                element.set(key, anonymize_address(value))
            elif key in ('hostname', 'host') or (element.tag == 'hostname' and key == 'name'):
                if value:
                    name = value.casefold().rstrip('.')
                    if name not in names:
                        names[name] = anonymize_hostname(name)
                    element.set(key, names[name])

    def replace(match):
        token = match.group()
        value = token.rstrip('.')
        alias = names.get(value.casefold())
        if alias is None:
            if ':' not in value and value.count('.') != 3:
                return token
            try:
                alias = anonymize_address(value)
            except ValueError:
                return token
        return alias + token[len(value):]

    for element in tree.iter():
        for key in ('output', 'product', 'extrainfo', 'comment', 'summary', 'errormsg', 'key'):
            if key in element.attrib:
                element.set(key, TOKEN.sub(replace, element.get(key)))
        if element.text:
            element.text = TOKEN.sub(replace, element.text)
        if element.tail:
            element.tail = TOKEN.sub(replace, element.tail)
    return tree


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('filename')
    args = parser.parse_args()
    try:
        with open(args.filename, 'rb') as source:
            tree = anonymize_file(source)
    except (ET.ParseError, LookupError, ValueError, OSError, RecursionError):
        # Parser exceptions can contain private input. Never log the mapping.
        parser.error('could not read or pseudonymize the XML report')
    try:
        tree.write(sys.stdout.buffer, encoding='utf-8', xml_declaration=True)
        sys.stdout.buffer.flush()
    except (OSError, RecursionError):
        # Do not retry a failed flush at interpreter shutdown (exit 120).
        with contextlib.suppress(OSError):
            sys.stdout.close()
        # Formatting usage can inspect stdout for color or terminal width.
        parser.exit(2, f'{parser.prog}: could not write the XML report\n')


if __name__ == '__main__':
    main()
