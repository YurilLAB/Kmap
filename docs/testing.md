# Reproducible local testing

Use a disposable checkout and keep generated databases and test results separate
from collected scan data. The commands below exercise local fixtures; the runtime
smoke test creates its own HTTP service bound to `127.0.0.1` and explicitly uses
unprivileged TCP connect mode with DNS disabled.

## Build and unit tests

On Linux, install the compiler/build dependencies described in the README, then:

```sh
./configure
make -j2
python3 tests/check_test_gate.py
make -j2 check-kmap
make check-ndiff
python3 tests/cli_info_output.py ./kmap
python3 tests/output_table_errors.py
python3 tests/runtime_smoke.py ./kmap --artifacts test-results/runtime
python3 tests/http_metadata_smoke.py ./kmap --artifacts test-results/http-metadata
python3 tests/catalog_files.py ./kmap -v
python3 tests/export_paths.py ./kmap --artifacts test-results/export-paths
python3 tests/query_smoke.py ./kmap --artifacts test-results/query
python3 tests/query_filters.py ./kmap --artifacts test-results/query-filters
```

Configure detects stack protection separately for C and C++, preferring
`-fstack-protector-strong` with a `-fstack-protector` fallback. On ELF targets it
also tests full RELRO with both compiler drivers. Unsupported or warning-only
options are omitted. Defaults precede explicit `CFLAGS`, `CXXFLAGS` and
`LDFLAGS`, so user overrides retain precedence; `--disable-hardening` omits these
automatic stack/RELRO defaults. Existing platform PIE/NX defaults and the
Makefile's FORTIFY definition continue to apply.

The configure regression builds tiny offline C/C++ fixtures and checks their
ELF metadata, flag fallback, unsupported-option rejection and user overrides.
It requires Autoconf, make and readelf:

```sh
python3 tests/configure_hardening_test.py
python3 tests/subtool_ssp_test.py
python3 tests/distributed_configure_test.py
```

Nping and Ncat independently probe their own compiler driver for the stack
runtime link option. Their configured Makefiles retain that option for shared
archives built by Kmap, including libnetutil and Lua, without changing the
helpers' compile flags. The subtool regression executes their actual link
recipes against an archive requiring a separate runtime and verifies that
removing the driver option fails at the linker.

Normal builds use the checked-in configure scripts and do not require Autoconf.
After editing `m4/kmap_hardening.m4`, maintainers must explicitly regenerate all
three scripts with Autoconf and commit them together with the macro:

```sh
autoconf
(cd nping && autoconf)
(cd ncat && autoconf)
```

The distributed-configure regression checks the actual Makefile rules with
the macro newer than the generated scripts and no Autoconf on `PATH`.

`make check-kmap` builds the application and its libraries first and stops when
any test fails. It includes storage migration rollback, missing latency batches,
64-bit topology counters and strict graph JSON. It is a smaller, reviewed suite
than the inherited `make check`.

The gate check uses GNU Make with disposable stand-ins for every
`tests/*_test.cc` binary. It verifies that the suite runs each test once,
stops at early and late failures, propagates checkpoint driver failures and
removes all unit binaries on `make clean-tests`. Parallel builds still run
the test executables sequentially.

`tests/output_table_test` checks blank and sparse rows, copied slices, spans,
padding at buffer boundaries and repeated rendering. After building it, run
`python3 tests/output_table_errors.py` to verify invalid dimensions and the
4095-byte formatted cell limit in separate processes.

`tests/progress_output_test` supplies fixed timestamps to the ordinary
stage meter. It checks terminal durations against both XML timestamps and
the XML remaining seconds. It also covers invalid samples, early progress,
clock rollback, rounding and completion without sending traffic. Linux
and macOS build jobs also run it in UTC and Asia/Kathmandu to check
local times with a fractional-hour offset.

The Linux help, saved-data help and version checks use GNU `stdbuf` and `/dev/full` to verify
that both immediate and buffered write failures produce a diagnostic and a
nonzero exit status. They also compare the short and long option aliases.

The offline Ndiff tests run without an installed package. You can also use
`(cd ndiff && python3 ndifftest.py)` before configuring Kmap. The suite
checks XML encodings, control characters, missing fields, transactional
reloads, text and XML comparisons, standard input and all three exit codes.
A large-record test verifies that the writer emits the first entry before
visiting the last. It avoids hardware-dependent timing and memory limits.

The Python 3.10 and 3.14 jobs run the top-level configure and Ndiff build
rules with Python packaging tools installed. They check that the CLI checkout
skips the absent Zekmap GUI and that an explicit GUI request fails at configure
time. They build a wheel from the source archive, install it and exercise the
installed command outside the checkout after staging a second copy. They run
the suite in the checkout and repeat it with Python optimization from the
unpacked source archive to detect missing tests, helpers or fixtures.

The same jobs render a DTD-validated saved report with the shipped
[HTML stylesheet](kmap.xsl). The fixture checks repeated addresses, hostname
selection, port details and traces with optional fields.
The jobs install `lxml` to validate output against [ndiff.dtd](../ndiff/docs/ndiff.dtd)
for every pair of bundled and synthetic reports in both verbosity modes.
Local runs skip this check if `lxml` is unavailable. The write failure check
requires `/dev/full`. To reproduce the build and XML tests in a fresh checkout
with a virtual environment, run

```sh
python -m pip install build setuptools 'lxml>=5,<7'
./configure --no-recursion
make -o makefile.dep build-ndiff
python tests/report_stylesheet.py -v
python -m pip install --force-reinstall --no-deps ndiff/dist/*.whl
ndiff --quiet ndiff/test-scans/empty.xml ndiff/test-scans/empty.xml
(cd ndiff && python ndifftest.py && python -O ndifftest.py)
```

The critical-state regressions also exercise the actual checkpoint, work-ownership,
worker-joining and persistence-ordering helpers. They pause a claimed job before
publication, inject thread-launch/worker failures, reject checkpoint write and
replacement stages, and verify that failed commits cannot advance progress.
Storage tests use real SQLite locks, read-only files, interrupted writes and
page limits. A 100-cycle test checks statements, repeated open/query/export/close,
unfinished-transaction rollback and reopen behavior. These tests use inert jobs
and generated files; they do not establish whole-scanner cancellation latency,
cross-database atomicity or disk power-loss durability.

`make check-kmap` also runs `tests/checkpoint_recovery.py` against the built
checkpoint unit executable. Six children exit abruptly with the expected code
73 during partial write, flush, close and replacement stages, including a
first-ever checkpoint. The parent checks the surviving main/temporary files
and launches a fresh process to verify every recovered field. Each child has
a 10-second timeout and the suite a 90-second budget. Logs and fixtures remain
under a unique `test-results/checkpoint-recovery/` directory, including failures
and visible snapshot copies of checkpoint dotfiles for CI artifact upload.
This is process-crash recovery testing, not power-loss or disk-cache testing.
The sanitizer manifest runs the same mandatory parent driver with its
instrumented checkpoint unit executable. To run it separately:

```sh
python3 tests/checkpoint_recovery.py ./tests/checkpoint_persistence_test \
  --artifacts test-results/checkpoint-recovery-manual
```

For the native Windows build, see [windows-build.md](windows-build.md). The two
Python smoke scripts accept `mswin32/Release/kmap.exe` as their binary argument.
Run `python tests/windows_build_test.py` to test setup failure propagation with
inert local tools. Python 3.10+ is required for these test drivers.

The runtime driver checks XML and JSON against the same fixture, including an
open HTTP port, a reserved non-listening port, repeated scans, malformed CLI
input, and cleanup. POSIX also checks interruption after a real local connection;
Windows reports that interruption case as skipped. The query driver uses inert
documentation-range addresses stored in SQLite; it never scans those addresses.
The HTTP metadata driver serves header-like lines in a local response body and
checks that web recon ignores them for server, security, cookie and redirect
metadata while retaining real headers and the page title.

## Query accuracy and local performance

`catalog_files.py` runs the built CLI against disposable SQLite files on
Linux, macOS and Windows. It checks the help examples, command errors,
empty catalogs, text and JSON layout, Unicode line breaks, mixed-case database
names, watchlist aliases and failed exports. It compares stdout with file
contents, checks repeated and missing option values, and verifies that
incompatible output flags preserve existing files. POSIX cases cover named pipes,
links, permission failures and retries, file modes and a forced short write.
On systems with `/dev/full`, buffered text and JSON output must return a
write error without printing a success count. The tests also keep a second
SQLite connection open while checking that a linked
database's WAL and shared memory files survive a rejected export. Broken
links must fail without creating a replacement database. `export_paths.py`
checks other reserved paths.

The Linux unit job repeats the catalog suite with GCC LeakSanitizer
loaded into the Kmap child process. The checks include repeated options,
date-expanded filenames and output options rejected before opening files.
To reproduce the run on Linux with liblsan installed, use

```sh
KMAP_TEST_LSAN=1 python3 tests/catalog_files.py ./kmap -v
```

A separate test updates two rows in a WAL database while both saved-data
commands read it. Neither reader should see an uncommitted half-update.
The test checks the new values after commit and again after a rollback.

`tests/net_db_failure_test` forces an error during the final replacement.
`tests/net_db_bind_test` checks that a successful retry clears an earlier
search error. Both C++ tests also run under the storage sanitizer harnesses.
`tests/report_lifetime_test` lowers SQLite's value limit for a structured
query and checks that a rejected filter preserves the previous count.
A valid query with zero matches must still replace it.

`query_filters.py` validates stored CVE identifiers, structured numeric metadata,
JSON formatting variants, malformed input and argument bounds against the actual
CLI. It is a mandatory CI step. All fixtures are offline SQLite records.

For descriptive performance measurements, use a fresh artifact directory:

```sh
python3 tests/query_performance.py prepare ./kmap --artifacts test-results/query-perf
python3 tests/query_performance.py contracts ./kmap --artifacts test-results/query-perf
python3 tests/query_performance.py benchmark ./kmap --artifacts test-results/query-perf
```

The driver checks every result before accepting a timing. The default
fixtures contain 1,000, 10,000 and 50,000 rows. Workloads cover a JSON
list, a count, a filtered list and both JSON and text file exports. Before
each file run, the driver marks the previous report so a stale result
cannot pass. This setup happens outside the timed interval. CI checks the
1,000-row fixture and rejects incorrect results without imposing a speed
threshold.

To compare builds, run all three phases for each binary with a fresh
artifact directory. Use the same driver, fixture sizes, machine and
program resources. The driver supplies the checkout as `--datadir` for
both executables and records the binary and driver hashes, warm-up and
individual timings. It records child process metrics where supported.
Compare the median times under quiet conditions. These measurements
cover saved-data operations only. Disk caches and other workloads can
affect the results.

`export_paths.py` checks that query, search, graph and topology exports refuse
store-file destinations. It covers existing and absent database/SQLite sidecar
paths, relative names and Windows case, trailing-dot/space and stream aliases.
Exports to distinct files inside the store remain valid.
These tests create no filesystem links. Do not move or replace store paths
concurrently with an export.

`graph_read_test.cc` checks SQLite read failures and graph depths against an
independent distance oracle for 100 small seeded graphs (seeds 1 and 1337).
`graph_contracts.py` exercises the actual offline CLI, including corrupt shards,
broken links on POSIX, Unicode, empty stores, repeated output and closed pipes.
A nonzero pipe exit shows that the error reached the caller. It does not
verify graceful cancellation.

## Sanitizer harnesses

```sh
python3 tests/run_sanitizer_harnesses.py --validate-only
python3 tests/run_sanitizer_harnesses.py --output test-results/sanitizers
```

The executable manifest must match every `fuzz/*.cc` file. Each build/run gets a
fresh directory and temporary directory, so fixed checkpoint/database names
cannot overwrite user data or another run. Nonzero exits, timeouts, missing
tools, and incomplete plans fail the runner. Logs, commands, timings, fixtures,
compiler versions and incremental `results.json` are retained.

This Linux runner instruments project code and bundled SQLite with ASan/UBSan.
It preserves SQLite's `SQLITE_THREADSAFE=0` and `SQLITE_ENABLE_FTS5` production
defines. Passing these tests does not prove thread safety: some old harnesses
copy models/parsers instead of linking production functions. The manifest labels
that distinction. In particular, copied protocol/query models do not validate
the application's socket lifecycle or its CLI output.

## Coverage-guided JSON fuzzing

The JSON target includes the actual shared serializer and uses nlohmann's strict
parser plus repair/round-trip invariants as an independent oracle. Its committed
corpus includes ordinary text, Unicode, controls, a one-byte malformed UTF-8
input, a surrogate sequence and a truncated multibyte sequence.

```sh
mkdir -p test-results
clang++ -O1 -g -std=c++17 -fsanitize=fuzzer,address,undefined \
  -fno-sanitize-recover=all -fno-omit-frame-pointer \
  fuzz/ossfuzz/fuzz_jsonescape.cc -o test-results/fuzz_jsonescape
python3 tests/run_offline_fuzz.py --binary test-results/fuzz_jsonescape \
  --output test-results/json-seed1 --seconds 30 --seed 1
python3 tests/run_offline_fuzz.py --binary test-results/fuzz_jsonescape \
  --output test-results/json-seed1337 --seconds 30 --seed 1337
```

Use a new output directory per run. Limits are explicit: 4 KiB inputs, 512 MiB
RSS, 5 seconds per input, and a wall timeout beyond the requested fuzz budget.
Retain the generated corpus and any failure artifact. To replay one artifact:

```sh
test-results/fuzz_jsonescape path/to/crash-artifact
```

On a supported MSVC developer prompt, build the same target with separate
`/fsanitize=address /fsanitize=fuzzer` switches, `/std:c++17 /EHsc /O1 /Zi`.
That is Windows ASan coverage; it does **not** establish UBSan or leak-sanitizer
coverage. Sources: [LLVM libFuzzer options](https://llvm.org/docs/LibFuzzer.html#options),
[Clang ASan](https://clang.llvm.org/docs/AddressSanitizer.html), and
[Microsoft sanitizer flags](https://learn.microsoft.com/en-us/cpp/build/reference/fsanitize).

## CI interpretation

The multiplatform job selects its named C/C++ compiler. Unit/runtime and static
analysis jobs preserve diagnostics; tool invocation failures fail their gates.
The sanitizer job uses the same manifest runner as local testing, and the JSON
libFuzzer job saves corpus, artifacts and actual execution statistics.

ClusterFuzzLite retains its own crash/corpus artifacts. It has no configured
coverage storage here, so its code-change mode must not be described as proof
that only changed production functions were fuzzed. See the
[official integration documentation](https://google.github.io/clusterfuzzlite/running-clusterfuzzlite/github-actions/).

A local green run covers only the recorded platform, inputs and configuration.
Hosted CI, other operating systems, production-size data, live external services,
and inherited tests outside these entry points require separate validation.
