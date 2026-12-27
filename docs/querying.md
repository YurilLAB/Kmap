# Querying collected scan data

`--net-scan` and `--watchlist` persist everything they find into a sharded
SQLite store. `--net-query` searches that store after the fact — no re-scan
needed — so you can slice a large sweep by port, service, CVE, ASN, country,
web fingerprint, or device class.

## Choose a saved-data command

Run `kmap --help-data` for a short guide. Both commands below work on an
existing local directory. Replace `kmap-data` with your catalog path.

```sh
kmap --data-dir kmap-data --net-query --nq-count --nq-format json
kmap --data-dir kmap-data --search "inventory"
```

| Goal | Command | Save the output |
|---|---|---|
| List structured records or count them with `--nq-count` | `--net-query` | `--nq-format json --nq-output report.json` |
| Look up text in saved records | `--search "inventory"` | `--search-format json --search-output report.json` |

- `--data-dir` selects the catalog. `--datadir` locates Kmap program resources.
- Choose one command per invocation. Keep `--nq-*` and `--search-*` options
  with their respective commands. Extra positional words cause an error.
  Omit unused filters. An empty option value is an error. Repeating a
  single-value option uses the last valid setting.
- Quote a multiword search so the shell passes one argument. SQLite parses
  that argument as an [FTS5 expression](https://sqlite.org/fts5.html#full_text_query_syntax).
  An empty, whitespace-only or malformed expression fails even in an empty directory.
  The default limit is 100 rows. `--search-limit` accepts 1 through 1,000,000.
- For scripts, check the exit status before reading the result. A successful
  JSON list with no matches is `[]`. A successful JSON count is an object
  such as `{"count":0}`. For both formats, stdout carries the report and
  stderr carries the startup banner and result summary when printing to stdout.
  Kmap prints the query summary only after the report has been written successfully.
  Text reports collapse line breaks, including Unicode line and paragraph
  separators, so each record stays on one line. JSON preserves those characters
  and embedded zero bytes, and repairs invalid UTF-8.

## Select the output destination

Omit the output option or give it `-` to write to standard output.
For example, this prints just the count on stdout.

```sh
kmap --data-dir kmap-data --net-query --nq-count --nq-output -
```

For a regular file, use the command's own output option. These commands
replace the named report after a successful export. Scan log options
(`-oN`, `-oX`, `-oG`, `-oS`, `-oJ`, `-oA`, `--report`) and `--append-output`
cause an error before opening a report.

```sh
kmap --data-dir kmap-data --search "inventory" --search-format json --search-output inventory.json
```

If a value begins with a dash, attach it using `=` so it cannot be mistaken
for another option. Use `--search-output=--report.json` or
`--search-output ./--report.json` for a file called `--report.json`.
Use `./-` as the path for a file literally named `-`. Shell redirection
opens the destination before Kmap starts, so use the file option to
preserve a previous report if a read or write fails.

## Keep the catalog and reports separate

Keep the live catalog on a local disk. SQLite's [write-ahead log](https://sqlite.org/wal.html#overview)
uses shared memory on one computer. For a NAS or router storage, transfer
a completed export as described in the [home inventory guide](home-inventory.md#where-to-keep-the-catalog).

Use a dedicated report name. Kmap reserves the 32 shard names, `watchlist.db`,
`topo.db` and their SQLite `-wal`, `-shm` and `-journal` files even when
absent. The names are reserved in any letter case inside the selected
catalog so a report cannot turn into a database when copied to a drive
such as FAT32. Kmap also checks existing file aliases, including hard links.

If a database is a symbolic link, Kmap protects the database and journal
names beside both the link and its target. [SQLite on Unix](https://www.sqlite.org/howtocorrupt.html#_multiple_links_to_the_same_file)
resolves the link before opening the database. A missing shard is normal.
A broken database link, directory or pipe at a database path makes a file
export fail. If a local drive was disconnected, reconnect it and check the
link before retrying. Keep the directory and its links stable while exporting.

Opening a legacy catalog can upgrade its schema. For a file-level backup,
close all applications using the catalog and copy the entire directory
together with any [SQLite WAL files](https://sqlite.org/wal.html#the_wal_file).
If you use symbolic links, include the linked databases and their WALs in
the backup. An export contains selected records and cannot restore a
complete catalog.

For query, search, cluster, entity graph and topology exports, Kmap writes a
regular file beside its destination and replaces the previous report only
after successful reads, writes and close. This needs a writable directory
and space for the new report alongside the old one. A failed command can
leave **the previous report** at that path. Check the exit status to tell
whether the report is fresh.

- A valid symbolic link continues to point to its target. A dangling link
  is rejected. Other hard links keep the old contents.
- New files start private on POSIX. Replacement preserves ordinary permission
  bits. A replacement is a new file, so ownership, ACLs and extended attributes
  can change. Use a private report directory. Windows alternate data streams
  are unsupported as report destinations.
- Stdout, pipes and devices stream directly. A failed stream may contain
  partial output. A forced shutdown may leave a `.kmap-output-*` temporary file.
  File replacement does not guarantee durability across a power failure.

See [reproducible testing](testing.md#query-accuracy-and-local-performance)
for the offline catalog and export checks.

## Basic use

```
kmap --net-query                      # list everything collected
kmap --net-query --nq-service ssh     # only SSH services
kmap --net-query --nq-port 443 --nq-country US   # 443 in the US
```

`--net-query` (and every `--nq-*` flag) implies query mode, so you can omit the
bare `--net-query` when you pass any filter.

## Filters

| Flag                      | Argument           | Match behavior                                              |
|---------------------------|--------------------|------------------------------------------------------------|
| `--nq-port <1-65535>`     | port number        | exact                                                       |
| `--nq-service <name>`     | service name       | case-insensitive **substring** (`%name%`)                  |
| `--nq-cve <id>`           | CVE id fragment    | case-insensitive literal substring of a CVE object's `id` field |
| `--nq-min-cvss <0.0-10.0>`| minimum CVSS       | keeps rows whose highest CVE score ≥ the value             |
| `--nq-kev`                | CISA KEV only      | keeps rows with a Known-Exploited (in-the-wild) CVE        |
| `--nq-min-epss <0.0-1.0>` | minimum EPSS       | keeps rows whose highest EPSS exploitation probability ≥ the value |
| `--nq-web-title <text>`   | page title         | case-insensitive substring                                 |
| `--nq-web-server <text>`  | `Server:` header   | case-insensitive substring                                 |
| `--nq-asn <number>`       | ASN                | exact                                                       |
| `--nq-country <CC>`       | ISO 2-letter code  | exact, case-insensitive (`us` == `US`)                     |
| `--nq-ip-range <cidr>`    | e.g. `8.8.0.0/16`  | restricts the search to shards overlapping that CIDR       |
| `--nq-device <tag>`       | device class       | one of: web, ssh, ftp, telnet, smtp, mail, dns, db, rdp, vnc, snmp, smb, iot, router |
| `--nq-tag <tag>`          | derived tag        | host carries the tag: self-signed, cloud, cdn, database, ics, vuln, kev, ransomware, eol-product |

**Multiple filters combine with AND.** `--nq-service http --nq-country DE`
returns only German web hosts. A service substring of `http` matches both
`http` and `https` (it's a `%http%` `LIKE`).

SQL filter values use **bound parameters**, never SQL concatenation. CVE
fragments are compared against parsed `id` fields: `2000-0001` matches
`CVE-2000-0001`, including JSON-escaped IDs, but a mention in a description does
not match. `%` and `_` are ordinary characters in CVE fragments, not wildcards.

## Output

| Flag                  | Effect                                                       |
|-----------------------|-------------------------------------------------------------|
| `--nq-count`          | print just the number of matching rows, not the rows        |
| `--nq-format <fmt>`   | `text` (default) or `json`                                  |
| `--nq-output <file>`  | write results to a file instead of stdout                   |

## Examples

```
# Count exposed RDP across the dataset
kmap --net-query --nq-device rdp --nq-count

# Critical-CVSS web servers in Germany, as JSON to a file
kmap --net-query --nq-device web --nq-country DE --nq-min-cvss 9.0 \
     --nq-format json --nq-output critical-de-web.json

# Everything in a /16 running nginx
kmap --net-query --nq-ip-range 203.0.113.0/16 --nq-web-server nginx

# Hosts tagged with a specific CVE
kmap --net-query --nq-cve CVE-2024-6387

# Actively-exploited exposure: hosts with a CISA-KEV CVE (count only)
kmap --net-query --nq-kev --nq-count

# High exploit-likelihood (EPSS ≥ 90%) web servers, as JSON
kmap --net-query --nq-min-epss 0.9 --nq-device web --nq-format json

# End-of-life software exposed to the internet
kmap --net-query --nq-tag eol-product

# Self-signed TLS services in Germany (shadow IT / dev boxes)
kmap --net-query --nq-tag self-signed --nq-country DE
```

> **EPSS** (0–1) is FIRST.org's predicted probability a CVE will be exploited
> in the next 30 days; **KEV** is CISA's catalog of CVEs confirmed exploited in
> the wild. Both are layered onto matched CVEs during enrichment and refreshed
> with [`scripts/update_epss_kev.py`](../scripts/update_epss_kev.py).

### Tags

Every result line carries derived **tags** (Shodan's faceting model) computed on
the fly from the stored columns — no re-scan needed:

| Tag | Means |
|-----|-------|
| `self-signed` | TLS leaf cert did not chain-validate |
| `cloud` | IP is in a known cloud-provider range |
| `cdn` | cloud provider is a known CDN (Cloudflare, Akamai, Fastly, …) |
| `database` | service is a database engine |
| `ics` | service port is a known ICS/SCADA protocol (Modbus, S7, DNP3, BACnet, …) |
| `vuln` | at least one CVE matched |
| `kev` | a matched CVE is in the CISA KEV catalog |
| `ransomware` | a matched KEV CVE is tied to a ransomware campaign |
| `eol-product` | detected product/version is past end-of-life |

Text output appends them in `[brackets]`; JSON adds a `"tags":[...]` array.
`--nq-tag <tag>` keeps only hosts carrying that tag.

## How the data gets there

`--net-query` and `--search` read the stores that the scanners write. A port
found by both kinds of scan is listed once, from the record that was seen last:

- `--net-scan <targets>` — discover + enrich + persist (see
  [`performance.md`](performance.md) for the resource modes).
- `--watchlist <file>` — bounded re-scan of a fixed IP list, kept in
  `watchlist.db` beside the shards; the hosts table
  is **cumulative**, so re-runs update `last_seen`/`scan_count` and snapshot
  prior CVE/service state for diffing rather than overwriting history.

Because the store is cumulative, querying after several scans reflects the
union of everything seen, with first-seen/last-seen timestamps per host.
