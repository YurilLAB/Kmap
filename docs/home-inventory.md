# Reviewing a household device inventory

A router, a phone and an existing computer can answer different questions.
Use the router for current connections, the phone to confirm a device's
identity, and the computer to compare saved Kmap reports offline.

## Check the router first

On [ASUS routers](https://www.asus.com/us/support/faq/1005513/), open
**Network Map → Clients** in the web interface. The router app also lists
offline devices. On [Nest Wifi or Google Wifi](https://support.google.com/googlenest/answer/6263633?hl=en),
Google Home shows connected devices and data usage. Record the time and
distinguish a historical entry from a current connection. Check the guest
network separately if your router shows it separately.

| Observation | What to verify |
|---|---|
| A new address appears under an old device name | Check the device's current Wi-Fi details. [DHCP leases](https://www.rfc-editor.org/rfc/rfc2131.html#section-1) can expire and addresses can be reassigned. |
| One phone appears twice | Confirm its private address for this network. [Apple](https://support.apple.com/en-us/102509) supports fixed and rotating addresses. [Android](https://source.android.com/docs/core/connect/wifi-mac-randomization-behavior) uses persistent randomization by default and supports changes on some networks. Leave privacy settings enabled. |
| An expected device disappears | Check power, sleep state and which Wi-Fi network the device joined. A single absence does not establish removal. |

Keep the router firmware current and use a separate guest network where
appropriate. The [FTC home Wi-Fi guide](https://consumer.ftc.gov/articles/how-secure-your-home-wi-fi-network)
covers both steps.

## Where to keep the catalog

Keep `--data-dir` on the local drive of the computer running Kmap. Kmap
requests SQLite [write-ahead logging](https://sqlite.org/wal.html#overview),
which needs shared memory on a single computer. An Ethernet cable can change
transfer speed, but the same SQLite restriction applies to a network drive
over Ethernet and Wi-Fi.

To share an inventory with another device, save a report locally first.
Check that Kmap exited successfully, then copy the completed report to a
private folder on the network drive. A failed export can leave the previous
report in place. See the [catalog and backup guide](querying.md#keep-the-catalog-and-reports-separate)
before moving the database itself.

## Compare saved reports

Ndiff reads two Kmap XML reports. A router's device list or CSV export
requires a separate review. From the repository root, with two existing
reports stored locally, run

```sh
python3 ndiff/ndiff.py --text earlier.xml later.xml
```

Exit status **0** means no compared changes, **1** means differences, and
**2** means an error. Check stderr for warnings about skipped data. Keep
reports private because they can contain device names and network details.

Use `--quiet` when a script only needs the exit status. If one input comes
from a pipe, use `-` in its place. [Ndiff's guide](../ndiff/README)
covers the options and error handling. Ndiff keeps both inputs in memory
for sorting and emits XML incrementally, so the space needed still depends
on the size and contents of both reports.

## How much hardware helps?

A small offline comparison is a good first task for an existing laptop.
In a Linux x86-64 virtual machine running Python 3.12, comparing two
synthetic reports with 250 named devices, one changed state and no service
details took about 70 ms with either one or four logical CPUs available.
Peak resident memory was about 18 MiB. Both configurations produced identical
verbose XML output.

The measurement included Python startup, parsing and writing the comparison
to a local file. It used one warm-up per configuration, 15 alternating timed
runs per configuration, median elapsed time and a 128 MiB address-space
limit. Large reports and slower storage can give different results. These
figures cover offline comparisons only and do not estimate network performance
or represent a specific router or laptop.

### Comparing larger XML reports

On one logical CPU, the biggest improvement came from writing each XML
entry as it was visited. The following medians compare the
[previous reader and writer](https://github.com/YurilLAB/Kmap/commit/10e00f496c5130c4e8e3aaf2626d6d1d2126f18d)
with this version on the same synthetic input files.

| Reports compared | Output | Earlier time | Updated time | Earlier peak RSS | Updated peak RSS |
|---|---|---:|---:|---:|---:|
| One device with 15,000 entries in both | Verbose XML | 794 ms | 252 ms | 97.6 MiB | 34.7 MiB |
| Empty report and one device with 15,000 entries | XML | 722 ms | 202 ms | 92.1 MiB | 32.5 MiB |
| 2,500 devices with six entries each in both | Text | 243 ms | 197 ms | 39.5 MiB | 33.5 MiB |
| 30,000 named devices without ports in both | Text | 441 ms | 391 ms | 59.1 MiB | 56.2 MiB |

Each run started a fresh Python 3.12 process on Linux x86-64 and wrote a
local file. The comparison used one warm-up and 12 timed pairs per case
with alternating run order. Peak RSS measures resident memory. Every
timed pair had matching output bytes and exit status. The first two cases
also completed under a separate 72 MiB address-space limit that stopped
the earlier writer. Memory requirements can vary with Python version and report contents.

### Exporting a saved catalog

In a Linux x86-64 VM, exporting 50,000 saved records took 55–56 ms
for text and 81–84 ms for JSON. Relative to the
[earlier build](https://github.com/YurilLAB/Kmap/commit/03d45e8edfa30c426bc9a2fd175e3c77d96ace22),
the updated exports took about 12% less time for text and 6–7% less for JSON.
All files matched the earlier build byte for byte.

| Report | Logical CPUs available | Earlier median | Updated median | Earlier peak memory | Updated peak memory |
|---|---:|---:|---:|---:|---:|
| Text | 1 | 62.67 ms | 55.40 ms | 21.86 MiB | 22.10 MiB |
| Text | 4 | 64.07 ms | 56.39 ms | 21.81 MiB | 22.12 MiB |
| JSON | 1 | 87.59 ms | 81.12 ms | 27.80 MiB | 27.68 MiB |
| JSON | 4 | 89.19 ms | 84.02 ms | 27.82 MiB | 27.77 MiB |

The test used the [offline query fixtures](testing.md#query-accuracy-and-local-performance),
local disk and a 256 MiB address-space limit. Each configuration had two
warm-ups and 60 timed exports per build. The order of the two builds
alternated. The test shuffled the order of the four configurations each
round. Timing included process startup and replacement of an existing
report. Peak memory is the maximum resident set size of the child process.

The updated writer preserves the prior report if a read or write fails.
Extra cores showed no consistent advantage for this fixture. Larger
catalogs, longer text fields and other storage devices can give different
results.
