#!/usr/bin/env python3
"""Offline checks of catalog file publication and saved-data CLI diagnostics."""
from argparse import Namespace
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from query_performance import Driver
from query_smoke import CVES, write_store


ROOT = Path(__file__).resolve().parents[1]
BINARY = ROOT / "kmap"
ENV = dict(os.environ, KMAP_NO_ASN="1", KMAP_NO_DNS="1")
ENV.pop("KMAP_ARGS", None)
PREVIOUS = b"last complete export\n"
MODES = (
    ("--net-query", "--nq-format", "json", "--nq-output"),
    ("--search", "inventory", "--search-format", "json", "--search-output"),
)


class CatalogFiles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.environ.get("KMAP_TEST_LSAN") == "1":
            # Instrument only the Kmap subprocess, leaving the test runner alone.
            library = subprocess.check_output(["g++", "-print-file-name=liblsan.so"],
                                              text=True).strip()
            if not Path(library).is_file():
                raise RuntimeError("LeakSanitizer runtime missing")
            instrument = patch.dict(ENV, LD_PRELOAD=library,
                                    LSAN_OPTIONS="exitcode=23:fast_unwind_on_malloc=0")
            instrument.start()
            cls.addClassCleanup(instrument.stop)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data = Path(tmp.name)
        self.store = self.data / "watchlist.db"
        self.output = self.data / "saved report.json"

    def invoke(self, *args, success=True, stdout=subprocess.PIPE, **kwargs):
        location = () if "--data-dir" in args else ("--data-dir", ".")
        result = subprocess.run([str(BINARY), "--datadir", str(ROOT), *location, *args],
                                cwd=self.data, env=ENV, stdout=stdout, stderr=subprocess.PIPE,
                                stdin=subprocess.DEVNULL, timeout=10, **kwargs)
        self.assertEqual(result.returncode, 0 if success else 1, (args, result.stderr, result.stdout))
        self.assertFalse(list(self.data.glob(".kmap-output-*")), "temporary export left behind")
        return result

    def create_store(self):
        write_store(self.store, [("192.0.2.9", 100, "inventory", 200)])

    def test_watchlist_is_never_an_output(self):
        for mode in MODES:
            with self.subTest(mode=mode[0]):
                self.store.unlink(missing_ok=True)
                self.create_store()
                before = self.store.read_bytes()
                result = self.invoke(*mode, self.store.name, success=False)
                self.assertIn(b"aliases a store file", result.stderr)
                self.assertEqual(self.store.read_bytes(), before)
                with closing(sqlite3.connect(self.store)) as db:
                    self.assertEqual(db.execute("PRAGMA integrity_check").fetchone(), ("ok",))
                    self.assertEqual(db.execute("SELECT COUNT(*) FROM hosts").fetchone(), (1,))

    def test_reserved_names(self):
        for mode in MODES:
            for suffix in ("", "-journal", "-wal", "-shm"):
                with self.subTest(mode=mode[0], suffix=suffix):
                    path = self.data / ("watchlist.db" + suffix)
                    path.unlink(missing_ok=True)
                    result = self.invoke(*mode, path, success=False)
                    self.assertIn(b"aliases a store file", result.stderr)
                    self.assertFalse(path.exists())

    @unittest.skipIf(os.name == "nt", "link creation requires additional Windows privileges")
    def test_links(self):
        self.create_store()
        before = self.store.read_bytes()
        for link in (os.link, os.symlink):
            link(self.store, self.output)
            for mode in MODES:
                with self.subTest(mode=mode[0], link=link.__name__):
                    result = self.invoke(*mode, self.output, success=False)
                    self.assertIn(b"aliases a store file", result.stderr)
                    self.assertEqual(self.store.read_bytes(), before)
            self.output.unlink()

    @unittest.skipIf(os.name == "nt", "link creation requires additional Windows privileges")
    def test_linked_database_and_journals(self):
        # SQLite on Unix places its WAL beside the final target of a symlink.
        # Reserve those names both before and while another connection uses them.
        target = self.data / "other directory" / "History.db"
        write_store(target, [("192.0.2.9", 100, "inventory", 200)])
        link = self.data / "history"
        link.symlink_to(target.relative_to(self.data))
        self.store.symlink_to(link.name)
        for mode in MODES:
            with self.subTest(mode=mode[0], kind="valid link"):
                self.invoke(*mode, self.output)
                row, = json.loads(self.output.read_bytes())
                self.assertEqual(row["service"], "inventory")
                self.assertTrue(self.store.is_symlink() and link.is_symlink())
        for suffix in ("-journal", "-wal", "-shm"):
            path = target.with_name(target.name + suffix)
            self.assertFalse(path.exists())
            for mode in MODES:
                with self.subTest(mode=mode[0], suffix=suffix):
                    result = self.invoke(*mode, path, success=False)
                    self.assertIn(b"aliases a store file", result.stderr)
                    self.assertFalse(path.exists())
        with closing(sqlite3.connect(target)) as db:
            self.assertEqual(db.execute("PRAGMA journal_mode=WAL").fetchone(), ("wal",))
            db.execute("CREATE TABLE extra(i)")
            db.execute("INSERT INTO extra VALUES(9)")
            db.commit()
            for suffix in ("-wal", "-shm"):
                path = target.with_name(target.name + suffix)
                alias = self.data / "alias"
                os.link(path, alias)
                try:
                    before = path.read_bytes()
                    for destination in (path, alias):
                        for mode in MODES:
                            with self.subTest(mode=mode[0], path=destination.name, suffix=suffix):
                                result = self.invoke(*mode, destination, success=False)
                                self.assertIn(b"aliases a store file", result.stderr)
                                self.assertTrue(alias.samefile(path))
                                self.assertEqual(path.read_bytes(), before)
                finally:
                    alias.unlink()
            self.assertEqual(db.execute("SELECT i FROM extra").fetchone(), (9,))
        with closing(sqlite3.connect(target)) as db:
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone(), ("ok",))
            self.assertEqual(db.execute("SELECT i FROM extra").fetchone(), (9,))

    @unittest.skipIf(os.name == "nt", "link creation requires additional Windows privileges")
    def test_broken_database_link_is_a_read_error(self):
        missing = self.data / "offline" / "history.db"
        self.output.write_bytes(PREVIOUS)
        for link in (self.store, self.data / "shard_008.db"):
            if link != self.store:
                self.create_store()
            link.symlink_to(missing)
            for mode in MODES:
                for output in ((), (mode[-1], self.output)):
                    with self.subTest(mode=mode[0], link=link.name, file=bool(output)):
                        result = self.invoke(*mode[:-1], *output, success=False)
                        self.assertIn(link.name.encode(), result.stderr)
                        self.assertNotIn(b"result(s) from", result.stdout + result.stderr)
                        self.assertEqual(self.output.read_bytes(), PREVIOUS)
                        self.assertTrue(link.is_symlink())
                        self.assertFalse(missing.exists())
            link.unlink()

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires named pipes")
    def test_pipe_in_place_of_database(self):
        os.mkfifo(self.store)
        self.output.write_bytes(PREVIOUS)
        for mode in MODES:
            for output in ((), (mode[-1], self.output)):
                with self.subTest(mode=mode[0], file=bool(output)):
                    result = self.invoke(*mode[:-1], *output, success=False)
                    self.assertIn(b"regular file", result.stderr)
                    self.assertTrue(self.store.is_fifo())
                    self.assertEqual(self.output.read_bytes(), PREVIOUS)

    def test_directory_in_place_of_database(self):
        self.store.mkdir()
        self.output.write_bytes(PREVIOUS)
        for mode in MODES:
            for output in ((), (mode[-1], self.output)):
                with self.subTest(mode=mode[0], file=bool(output)):
                    result = self.invoke(*mode[:-1], *output, success=False)
                    self.assertIn(b"regular file", result.stderr)
                    self.assertEqual(self.output.read_bytes(), PREVIOUS)

    @unittest.skipIf(os.name == "nt", "link creation requires additional Windows privileges")
    def test_topology_does_not_initialize_a_broken_link(self):
        link = self.data / "topo.db"
        link.symlink_to("unavailable.db")
        self.output.write_bytes(PREVIOUS)
        result = self.invoke("--topo-export", self.output, success=False)
        self.assertIn(b"cannot read", result.stderr)
        self.assertTrue(link.is_symlink())
        self.assertFalse(link.exists())
        self.assertEqual(self.output.read_bytes(), PREVIOUS)

    def test_readers_see_only_committed_rows(self):
        write_store(self.store, [("192.0.2.1", 100, "inventory", 200),
                                 ("192.0.2.2", 100, "inventory", 200)])
        self.invoke("--net-query", "--nq-count", "--nq-format", "json")  # apply migrations

        def check_versions(expected):
            for mode in MODES:
                with self.subTest(mode=mode[0], expected=expected):
                    self.invoke(*mode, self.output)
                    rows = json.loads(self.output.read_bytes())
                    self.assertEqual([row["version"] for row in rows], [expected, expected])

        with closing(sqlite3.connect(self.store)) as db:
            self.assertEqual(db.execute("PRAGMA journal_mode").fetchone(), ("wal",))
            db.execute("UPDATE hosts SET version='first'")
            db.commit()
            db.execute("UPDATE hosts SET version='next' WHERE ip='192.0.2.1'")
            self.assertEqual(db.execute("SELECT COUNT(DISTINCT version) FROM hosts").fetchone(), (2,))
            check_versions("first")
            db.execute("UPDATE hosts SET version='next' WHERE ip='192.0.2.2'")
            db.commit()
            check_versions("next")
            db.execute("UPDATE hosts SET version='aborted'")
            db.rollback()
            check_versions("next")
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone(), ("ok",))

    def test_existing_sidecars(self):
        for suffix in ("-journal", "-wal", "-shm"):
            sidecar = self.data / ("watchlist.db" + suffix)
            for mode in MODES:
                with self.subTest(mode=mode[0], suffix=suffix):
                    sidecar.write_bytes(PREVIOUS)
                    result = self.invoke(*mode, sidecar, success=False)
                    self.assertIn(b"aliases a store file", result.stderr)
                    self.assertEqual(sidecar.read_bytes(), PREVIOUS)

    @unittest.skipIf(os.name == "nt", "symbolic links require additional Windows privileges")
    def test_export_link(self):
        self.create_store()
        target = self.data / "report.json"
        self.output.symlink_to(target.name)
        for mode in MODES:
            with self.subTest(mode=mode[0]):
                target.unlink(missing_ok=True)
                self.invoke(*mode, self.output, success=False)
                self.assertTrue(self.output.is_symlink())
                self.assertFalse(target.exists())
                target.write_bytes(PREVIOUS)
                self.invoke(*mode, self.output)
                self.assertTrue(self.output.is_symlink())
                self.assertEqual(json.loads(target.read_bytes())[0]["service"], "inventory")

    @unittest.skipUnless(os.name == "posix" and os.geteuid() != 0, "requires unprivileged POSIX access")
    def test_permission_failure_then_retry(self):
        catalog = self.data / "catalog"
        db = catalog / "watchlist.db"
        write_store(db, [("192.0.2.9", 100, "inventory", 200)])
        for mode in MODES:
            args = ("--data-dir", catalog, *mode, self.output)
            self.invoke(*args)  # apply migrations before testing access failures
            for path, bits in ((db, 0), (catalog, 0), (self.output, 0o400), (self.data, 0o555)):
                with self.subTest(mode=mode[0], path=path.name):
                    self.output.write_bytes(PREVIOUS)
                    previous_mode = path.stat().st_mode & 0o777
                    try:
                        path.chmod(bits)
                        result = self.invoke(*args, success=False)
                    finally:
                        path.chmod(previous_mode)
                    self.assertTrue(result.stderr)
                    self.assertEqual(self.output.read_bytes(), PREVIOUS)
                    self.invoke(*args)
                    row, = json.loads(self.output.read_bytes())
                    self.assertEqual(row["service"], "inventory")

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_permissions_and_other_hard_links(self):
        backup = self.data / "backup.json"
        for mode in MODES:
            with self.subTest(mode=mode[0]):
                self.output.unlink(missing_ok=True)
                self.invoke(*mode, self.output)
                self.assertEqual(self.output.stat().st_mode & 0o077, 0)
                self.output.write_bytes(PREVIOUS)
                self.output.chmod(0o640)
                os.link(self.output, backup)
                with self.output.open("rb") as reader:
                    self.invoke(*mode, self.output)
                    self.assertEqual(reader.read(), PREVIOUS)
                self.assertEqual(self.output.stat().st_mode & 0o777, 0o640)
                self.assertEqual(backup.read_bytes(), PREVIOUS)
                backup.unlink()

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires named pipes")
    def test_pipe_keeps_streaming(self):
        os.mkfifo(self.output)
        for mode in MODES:
            with self.subTest(mode=mode[0]):
                reader = os.open(self.output, os.O_RDONLY | os.O_NONBLOCK)
                try:
                    self.invoke(*mode, self.output)
                    self.assertEqual(json.loads(os.read(reader, 4096)), [])
                    self.assertTrue(self.output.is_fifo())
                finally:
                    os.close(reader)

    def test_bad_store_preserves_previous_export(self):
        self.create_store()
        (self.data / "shard_001.db").write_bytes(b"broken database")
        for mode in MODES:
            for existing in (False, True):
                with self.subTest(mode=mode[0], existing=existing):
                    self.output.unlink(missing_ok=True)
                    if existing:
                        self.output.write_bytes(PREVIOUS)
                    result = self.invoke(*mode, self.output, success=False)
                    self.assertNotIn(b"result(s) from", result.stdout + result.stderr)
                    self.assertIn(b"ERROR", result.stderr)
                    if existing:
                        self.assertEqual(self.output.read_bytes(), PREVIOUS)
                        self.output.unlink()
                    else:
                        self.assertFalse(self.output.exists())

    @unittest.skipUnless(Path("/dev/full").exists(), "requires /dev/full")
    def test_failed_stdout_never_announces_success(self):
        # A count fits in the stdio buffer. Only the final flush may reveal
        # that the output could not be written.
        self.create_store()
        for mode in (("--net-query",), ("--net-query", "--nq-count"), ("--search", "inventory")):
            prefix = "--search" if mode[0] == "--search" else "--nq"
            for fmt in ("text", "json"):
                for output in ((), (prefix + "-output", "-")):
                    with self.subTest(mode=mode, fmt=fmt, output=output), open("/dev/full", "wb") as full:
                        result = self.invoke(*mode, prefix + "-format", fmt, *output,
                                             stdout=full, success=False)
                        self.assertIn(b"write", result.stderr.lower())
                        self.assertNotIn(b"result(s) from", result.stderr)
                        self.assertFalse((self.data / "-").exists())

    @unittest.skipIf(os.name == "nt", "requires RLIMIT_FSIZE")
    def test_failed_flush_preserves_previous_export(self):
        import resource
        import signal

        def limit_file():
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (1, 1))

        for mode in MODES:
            with self.subTest(mode=mode[0]):
                self.output.write_bytes(PREVIOUS)
                result = self.invoke(*mode, self.output, success=False, preexec_fn=limit_file)
                self.assertIn(b"write", result.stderr)
                self.assertNotIn(b"result(s) from", result.stdout + result.stderr)
                self.assertEqual(self.output.read_bytes(), PREVIOUS)

    def test_successful_replacement(self):
        self.create_store()
        for mode in MODES:
            with self.subTest(mode=mode[0]):
                self.output.write_bytes(PREVIOUS * 1000)
                self.output.chmod(0o600)
                self.invoke(*mode, self.output)
                rows = json.loads(self.output.read_bytes())
                self.assertEqual([r["service"] for r in rows], ["inventory"])
                if os.name != "nt":
                    self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)

    def test_search_empty_directory(self):
        for term in ("", " \t ", '"', "one OR"):
            with self.subTest(term=term):
                self.output.write_bytes(PREVIOUS)
                result = self.invoke("--search", term, "--search-output", self.output, success=False)
                self.assertIn(b"--help-data", result.stderr)
                self.assertEqual(self.output.read_bytes(), PREVIOUS)
        self.invoke(*MODES[1], self.output)
        self.assertEqual(json.loads(self.output.read_bytes()), [])
        self.assertEqual(list(self.data.iterdir()), [self.output])

    def test_json_layout(self):
        write_store(self.store, [("192.0.2.1", 100, "inventory", 200),
                                 ("192.0.2.2", 101, "", 200)])
        self.invoke("--net-query", "--nq-count", "--nq-format", "json")  # apply migrations
        version = 'Café "保存"\\x\n\x00'
        with closing(sqlite3.connect(self.store)) as db:
            db.execute("UPDATE hosts SET asn=4200000000, version=?, web_title=?, cves=? WHERE port=100",
                       (version, "abc\txyz", json.dumps(CVES)))
            db.execute("UPDATE hosts SET proto=NULL, cves='[' WHERE port=101")
            db.commit()
        self.invoke(*MODES[0], self.output)
        expected = [
            dict(ip="192.0.2.1", port=100, proto="tcp", service="inventory", version=version,
                 asn=4200000000, web_title="abc\txyz", tags=["vuln"],
                 cves=[dict(sorted(item.items())) for item in CVES]),
            dict(ip="192.0.2.2", port=101, cves="["),
        ]
        self.assertEqual(self.output.read_text(encoding="utf-8"),
                         json.dumps(expected, ensure_ascii=False, separators=(",", ":")) + "\n")

    def test_text_layout(self):
        write_store(self.store, [("192.0.2.1", 100, "inventory", 200),
                                 ("192.0.2.15", 101, "", 200),
                                 ("192.0.2.22", 100, "inventory", 200)])
        with closing(sqlite3.connect(self.store)) as db:
            db.execute("UPDATE hosts SET version=?, cves=? WHERE ip='192.0.2.1'",
                       ("Café", json.dumps(CVES)))
            db.execute("UPDATE hosts SET proto='example-long' WHERE ip='192.0.2.22'")
            db.commit()
        self.invoke("--net-query", "--nq-output", self.output)
        self.assertEqual(self.output.read_text(encoding="utf-8"), (
            "192.0.2.1:100/tcp       inventory  Café  CVE-2000-0001 (CVSS:7.5)  [vuln]\n"
            "192.0.2.15:101/tcp      unknown\n"
            "192.0.2.22:100/example-long  inventory\n"
        ))

    def test_saved_text(self):
        service = "inventory\nsecond\trow\x1b[31m"
        version = "Café\r\nβ\x00end\u0085next\u2028line\u2029paragraph"
        write_store(self.store, [("192.0.2.9", 100, service, 200)])
        with closing(sqlite3.connect(self.store)) as db:
            db.execute("UPDATE hosts SET version = ?", (version,))
            db.commit()
        for mode in MODES:
            with self.subTest(mode=mode[0], output="json"):
                self.invoke(*mode, self.output)
                row, = json.loads(self.output.read_bytes())
                self.assertEqual(row["version"], version)
                self.assertEqual(row["service"], service)
            with self.subTest(mode=mode[0], output="text"):
                self.invoke(*mode[:-3], mode[-1], self.output)
                lines = self.output.read_text(encoding="utf-8").splitlines()
                self.assertEqual(len(lines), 2 if mode[0] == "--search" else 1)
                self.assertIn("inventory second row [31m", lines[-1])
                self.assertIn("Café β end next line paragraph", lines[-1])
        with closing(sqlite3.connect(self.store)) as db:
            self.assertEqual(db.execute("SELECT service, version FROM hosts").fetchone(),
                             (service, version))

    def test_conflicting_or_empty_options(self):
        for options in (
            ("--search", "inventory", "--nq-count"),
            ("--net-query", "--topo-export", "other.json"),
            ("--search", "inventory", "--topo-export", "other.json"),
            ("--net-query", "--search-limit", "5"),
            ("--net-query", "--nq-output", ""),
            ("--search", "inventory", "--search-output", ""),
            ("--net-query", "--data-dir", ""),
            ("--search", "inventory", "extra"),
            ("--net-query", "extra"),
        ):
            with self.subTest(options=options):
                result = self.invoke(*options, success=False)
                self.assertIn(b"--help-data", result.stderr)

    def test_option_like_filenames(self):
        self.create_store()
        for mode in MODES:
            for value in ("--nq-count", "--help-data", "--", "-h", "-nq-count", "--nq-format=json"):
                with self.subTest(mode=mode[0], value=value):
                    path = self.data / value
                    path.write_bytes(PREVIOUS)
                    result = self.invoke(*mode, value, success=False)
                    self.assertIn(mode[-1].encode(), result.stderr)
                    self.assertIn(b"--help-data", result.stderr)
                    self.assertFalse(result.stdout)
                    self.assertEqual(path.read_bytes(), PREVIOUS)
            # An explicit assignment or a relative path is unambiguous.
            for args in ((mode[-1] + "=--help-data",), (mode[-1], "./--help-data")):
                with self.subTest(mode=mode[0], args=args):
                    self.invoke(*mode[:-1], *args)
                    row, = json.loads((self.data / "--help-data").read_bytes())
                    self.assertEqual(row["service"], "inventory")

    def test_ambiguous_values_fail_before_export(self):
        self.create_store()
        self.output.write_bytes(PREVIOUS)
        for option in ("--nq-service", "--nq-cve", "--nq-country", "--nq-tag",
                       "--nq-ip-range", "--nq-web-title", "--nq-web-server", "--nq-device",
                       "--data-dir", "--search"):
            mode = MODES[1] if option == "--search" else MODES[0]
            for value in ("", "--nq-count"):
                with self.subTest(option=option, value=value):
                    result = self.invoke(*mode, self.output, option, value, success=False)
                    self.assertIn(option.encode(), result.stderr)
                    self.assertIn(b"--help-data", result.stderr)
                    self.assertFalse(result.stdout)
                    self.assertEqual(self.output.read_bytes(), PREVIOUS)
        # A leading dash remains usable in an explicit value.
        result = self.invoke("--net-query", "--nq-format=json", "--nq-service=--help-data")
        self.assertEqual(json.loads(result.stdout), [])

    def test_reject_scan_outputs_before_open(self):
        # Scan logs used to open before selecting a saved-data command.
        files = [self.data / ("existing" + ext) for ext in ("", ".xml", ".kmap", ".gkmap")]
        for path in files:
            path.write_bytes(PREVIOUS)
        for mode in MODES:
            for option in ("-oN", "-oS", "-oG", "-oX", "-oJ", "-oA", "--report", "--append-output"):
                with self.subTest(mode=mode[0], option=option):
                    args = (option,) if option == "--append-output" else (option, "existing")
                    result = self.invoke(*args, *mode, self.output, success=False)
                    self.assertIn(mode[-1].encode(), result.stderr)
                    self.assertIn(b"--help-data", result.stderr)
                    self.assertFalse(result.stdout)
                    self.assertFalse(self.output.exists())
                    for path in files:
                        self.assertEqual(path.read_bytes(), PREVIOUS)
        self.invoke("--net-query", "--nq-count", "-oX", "existing", success=False)
        self.assertEqual(files[1].read_bytes(), PREVIOUS)

    def test_empty_text_report_has_separate_summary(self):
        result = self.invoke("--net-query")
        self.assertEqual(result.stdout.splitlines(), [b"No matching results found."])
        self.assertIn(b"net-query: 0 result(s) from ", result.stderr)

    def test_stream_and_file_match(self):
        self.create_store()
        dash = self.data / "-"
        for mode in MODES:
            for format_name in ("json", "text"):
                for extra in ((), ("--nq-count",)) if mode == MODES[0] else ((),):
                    with self.subTest(mode=mode[0], format=format_name, extra=extra):
                        args = (*mode[:-2], format_name, *extra)
                        self.invoke(*args, mode[-1], self.output)
                        expected = self.output.read_bytes()
                        dash.write_bytes(PREVIOUS)
                        for destination in ((), (mode[-1], "-"), (mode[-1] + "=-",)):
                            result = self.invoke(*args, *destination)
                            self.assertEqual(result.stdout, expected)
                            self.assertEqual(dash.read_bytes(), PREVIOUS)
                        self.invoke(*args, mode[-1], "./-")
                        self.assertEqual(dash.read_bytes(), expected)

    def test_repeated_log_names_on_rejected_commands(self):
        # Every option before a rejected command is still parsed. The leak
        # check must cover replaced names as well as date-expanded prefixes.
        for flags in (("-oA", "log-%Y", "-oA", "next"),
                      ("-oN", "first", "-oA", "other", "-oG", "last"),
                      ("-oS", "a", "-oS", "b", "-oX", "c", "-oX", "d"),
                      ("-oJ", "a", "-oJ", "b", "--report", "c", "--report", "d")):
            with self.subTest(flags=flags):
                result = self.invoke("--net-query", *flags, success=False)
                self.assertIn(b"--nq-output", result.stderr)
                self.assertFalse(result.stdout)
                self.assertEqual(list(self.data.iterdir()), [])

    def test_repeated_options_use_last_value(self):
        self.create_store()
        for mode in MODES:
            with self.subTest(mode=mode[0]):
                flags = ("--nq-service", "paper") if mode == MODES[0] else ("--search", "paper")
                last = ("--nq-service", "inventory") if mode == MODES[0] else ("--search", "inventory")
                self.output.write_bytes(PREVIOUS)
                args = (*flags, mode[-3], "text", mode[-1], self.output)
                result = self.invoke(*(args * 20), *last, mode[-3], "json", mode[-1], "-")
                row, = json.loads(result.stdout)
                self.assertEqual(row["service"], "inventory")
                self.assertEqual(self.output.read_bytes(), PREVIOUS)
                self.assertFalse((self.data / "-").exists())

    def test_json_diagnostics(self):
        for options in (
            ("--net-query", "--nq-format", "json", "--nq-country", "12"),
            ("--net-query", "--nq-format", "json", "--nq-ip-range", "invalid"),
            ("--search", "one OR", "--search-format", "json"),
        ):
            with self.subTest(options=options):
                result = self.invoke(*options, success=False)
                self.assertEqual(result.stdout, b"")
                self.assertIn(b"error", result.stderr.lower())

    def test_portable_catalog_names(self):
        # An uppercase report copied to FAT or a case-insensitive home
        # directory can otherwise become a database or its journal.
        other = self.data / "reports"
        other.mkdir()
        for name in ("WATCHLIST.DB", "WatchList.DB-WaL", "SHARD_024.DB", "TOPO.DB-JOURNAL"):
            for mode in MODES:
                with self.subTest(name=name, mode=mode[0]):
                    result = self.invoke(*mode, name, success=False)
                    self.assertIn(b"aliases a store file", result.stderr)
                    self.assertFalse((self.data / name).exists())
        # Reserve the names only in the selected catalog.
        self.invoke(*MODES[0], other / "WATCHLIST.DB")
        self.assertEqual(json.loads((other / "WATCHLIST.DB").read_bytes()), [])

    @unittest.skipUnless(os.name == "nt", "Win32 filename aliases")
    def test_windows_aliases(self):
        for name in ("watchlist.db.", "watchlist.db ", "watchlist.db::$DATA"):
            for mode in MODES:
                with self.subTest(name=name, mode=mode[0]):
                    result = self.invoke(*mode, name, success=False)
                    self.assertIn(b"aliases a store file", result.stderr)
                    self.assertFalse(self.store.exists())

    def test_benchmark_timeout(self):
        # A blocked, owned interpreter has no SQLite or network dependencies.
        driver = Driver(Namespace(binary=Path(sys.executable), artifacts=self.data / "timeout",
                                  phase="benchmark", budget_seconds=1))
        with self.assertRaisesRegex(TimeoutError, "child exceeded deadline"):
            driver.run("blocked", ["-c", "import threading; threading.Event().wait(15)"])

    def test_benchmark_rejects_stale_exports(self):
        for workload in ("export", "text-export"):
            with self.subTest(workload=workload):
                params = dict(binary=BINARY, artifacts=self.data / workload,
                              sizes=[4], repeats=1, budget_seconds=30)
                Driver(Namespace(phase="prepare", **params)).prepare()
                driver = Driver(Namespace(phase="benchmark", **params))
                run = driver.run
                stale = f"4-{workload}-1"

                def skip_one_write(name, flags, data):
                    # Exit successfully without updating the warm-up report.
                    if name == stale:
                        return run(name, ["--version"])
                    return run(name, flags, data)

                with patch.object(driver, "run", side_effect=skip_one_write):
                    self.assertEqual(driver.benchmark(), 1)
                last = driver.records[-1]
                self.assertEqual(last["name"], stale)
                self.assertEqual(last["returncode"], 0)
                self.assertIn("did not replace", last["failure"])

    def test_data_help(self):
        self.assertIn(b"--help-data", self.invoke("--help").stdout)
        result = self.invoke("--help-data")
        for option in (b"--data-dir", b"--search", b"--net-query", b"--nq-count", b"--search-output"):
            self.assertIn(option, result.stdout)
        self.assertFalse(list(self.data.iterdir()))

    def test_data_examples(self):
        catalog = self.data / "kmap-data"
        write_store(catalog / "watchlist.db", [("192.0.2.9", 100, "inventory", 200)])
        examples = (
            ("--data-dir", "kmap-data", "--search", '"inventory"'),
            ("--data-dir", "kmap-data", "--net-query", "--nq-count", "--nq-format", "json"),
        )
        help_text = self.invoke("--help-data").stdout
        guide = (ROOT / "docs" / "querying.md").read_bytes()
        for example in examples:
            line = ("kmap " + " ".join(example)).encode()
            self.assertIn(line, help_text)
            self.assertIn(line, guide)
        found = self.invoke(*examples[0][:-1], "inventory")
        self.assertIn(b"1 match(es)", found.stdout)
        count = self.invoke(*examples[1])
        self.assertEqual(json.loads(count.stdout), {"count": 1})


if __name__ == "__main__":
    if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        BINARY = Path(sys.argv.pop(1)).resolve()
    unittest.main()
