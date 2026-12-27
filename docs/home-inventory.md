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
