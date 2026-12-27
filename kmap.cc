/***************************************************************************
 * kmap.cc -- Currently handles some of Kmap's port scanning features as   *
 * well as the command line user interface.  Note that the actual main()   *
 * function is in main.cc                                                  *
 *                                                                         *
 ***********************IMPORTANT KMAP LICENSE TERMS************************
 *
 * The Kmap Security Scanner is (C) 1996-2026 Kmap Software LLC ("The Kmap
 * Project"). Kmap is also a registered trademark of the Kmap Project.
 *
 * This program is distributed under the terms of the Kmap Public Source
 * License (NPSL). The exact license text applying to a particular Kmap
 * release or source code control revision is contained in the LICENSE
 * file distributed with that version of Kmap or source code control
 * revision. More Kmap copyright/legal information is available from
 * https://github.com/YurilLAB/Kmap/blob/master/LICENSE, and further information on the
 * NPSL license itself can be found at https://github.com/YurilLAB/Kmap/blob/master/LICENSE . This
 * header summarizes some key points from the Kmap license, but is no
 * substitute for the actual license text.
 *
 * Kmap is generally free for end users to download and use themselves,
 * including commercial use. It is available from https://github.com/YurilLAB/Kmap.
 *
 * The Kmap license generally prohibits companies from using and
 * redistributing Kmap in commercial products, but we sell a special Kmap
 * OEM Edition with a more permissive license and special features for
 * this purpose. See https://github.com/YurilLAB/Kmap
 *
 * If you have received a written Kmap license agreement or contract
 * stating terms other than these (such as an Kmap OEM license), you may
 * choose to use and redistribute Kmap under those terms instead.
 *
 * The official Kmap Windows builds include the Npcap software
 * (https://npcap.com) for packet capture and transmission. It is under
 * separate license terms which forbid redistribution without special
 * permission. So the official Kmap Windows builds may not be redistributed
 * without special permission (such as an Kmap OEM license).
 *
 * Source is provided to this software because we believe users have a
 * right to know exactly what a program is going to do before they run it.
 * This also allows you to audit the software for security holes.
 *
 * Source code also allows you to port Kmap to new platforms, fix bugs, and
 * add new features. You are highly encouraged to submit your changes as a
 * Github PR at https://github.com/YurilLAB/Kmap for possible incorporation
 * into the main distribution. Unless you specify otherwise, it
 * is understood that you are offering us very broad rights to use your
 * submissions as described in the Kmap Public Source License Contributor
 * Agreement. This is important because we fund the project by selling licenses
 * with various terms, and also because the inability to relicense code has
 * caused devastating problems for other Free Software projects (such as KDE
 * and NASM).
 *
 * The free version of Kmap is distributed in the hope that it will be
 * useful, but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. Warranties,
 * indemnification and commercial support are all available through the
 * Kmap project -- see https://github.com/YurilLAB/Kmap
 *
 ***************************************************************************/

/* $Id$ */

#ifdef WIN32
/* kmap_winconfig.h MUST be the first include on Windows: it sets
 * NOMINMAX before winfix.h pulls in <windows.h> (otherwise windef.h's
 * min/max macros wreck std::min / std::max), and it pre-parses the
 * C++ stream headers before <nbase.h>'s close->closesocket macro can
 * leak into them and trip C4003 at <fstream> line ~1166. */
#include "kmap_winconfig.h"
#include "winfix.h"
/* This name collides in the following include. */
#undef PS_NONE
#include <shlobj.h>
#endif

#include "kmap.h"
#include "osscan.h"
#include "scan_engine.h"
#include "FPEngine.h"
#include "idle_scan.h"
#include "KmapOps.h"
#include "MACLookup.h"
#include "traceroute.h"
#include "kmap_tty.h"
#include "kmap_ftp.h"
#include "services.h"
#include "targets.h"
#include "tcpip.h"
#include "NewTargets.h"
#include "Target.h"
#include "service_scan.h"
#include "charpool.h"
#include "kmap_error.h"
#include "utils.h"
#include "xml.h"
#include "scan_lists.h"
#include "payload.h"

#ifndef NOLUA
#include "nse_main.h"
#endif

#ifdef HAVE_SIGNAL
#include <signal.h>
#endif

#include <fcntl.h>
#include <climits>
#include <cmath>
#include <cerrno>   /* errno / ERANGE for the strtol/strtoll range checks */

#ifdef HAVE_PWD_H
#include <pwd.h>
#endif

#ifndef IPPROTO_SCTP
#include "libnetutil/netutil.h"
#endif

#if HAVE_OPENSSL
#include <openssl/opensslv.h>
#include <openssl/crypto.h>
#endif

#if HAVE_LIBSSH2
#include <libssh2.h>
#endif

#if HAVE_LIBZ
#include <zlib.h>
#endif

/* To get the version number only. */
#ifdef WIN32
#include "libdnet-stripped/include/dnet_winconfig.h"
#else
#include "libdnet-stripped/include/config.h"
#endif
#define DNET_VERSION VERSION

#ifdef LINUX
/* Check for Windows Subsystem for Linux (WSL) */
#include <sys/utsname.h>
#endif

#include <memory>
#include <string>
#include <sstream>
#include <vector>
#include "color.h"
#include "output_json.h"
#include "yuril_export.h"
#include "default_creds.h"
#include "web_recon.h"
#include "cve_map.h"
#include "net_scan.h"
#include "net_db.h"  /* ip_to_u32 for --topo-around */
#include "tracemap.h"
#include "os_profile.h"
#include "sys_resources.h"

/* global options */
extern char *optarg;
extern int optind;
extern KmapOps o;  /* option structure */

static void display_kmap_version();

/* Parse an integer argument with bounds. Aborts on invalid input. */
static int parse_int_arg(const char *name, const char *arg, int lo, int hi) {
  if (!arg || !*arg) fatal("--%s requires a numeric argument", name);
  char *end = nullptr;
  errno = 0;
  long v = strtol(arg, &end, 10);
  if (end == arg || *end != '\0')
    fatal("--%s: '%s' is not a valid integer", name, arg);
  /* strtol saturates to LONG_MIN/LONG_MAX and sets ERANGE on overflow. On
     LLP64 Windows long is 32-bit, so a value like 99999999999999 saturates to
     LONG_MAX and, without this check, passed the [lo,hi] test whenever hi was
     INT_MAX. Treat saturation as out of range. */
  if (errno == ERANGE)
    fatal("--%s: value '%s' is out of range [%d..%d]", name, arg, lo, hi);
  if (v < lo || v > hi)
    fatal("--%s: value %ld out of range [%d..%d]", name, v, lo, hi);
  return (int)v;
}

/* ASNs cover the unsigned 32-bit range, including values above INT_MAX. */
static int64_t parse_asn_arg(const char *name, const char *arg) {
  if (!arg || !*arg) fatal("--%s requires a numeric argument", name);
  for (const char *p = arg; *p; ++p)
    if (*p < '0' || *p > '9') fatal("--%s: '%s' is not a valid integer", name, arg);
  char *end = nullptr;
  errno = 0;
  const unsigned long long value = strtoull(arg, &end, 10);
  if (errno == ERANGE || *end || value < 1 || value > UINT32_MAX)
    fatal("--%s: value '%s' out of range [1..4294967295]", name, arg);
  return static_cast<int64_t>(value);
}

/* Parse a float argument with bounds. Aborts on invalid input. */
static double parse_float_arg(const char *name, const char *arg,
                              double lo, double hi) {
  if (!arg || !*arg) fatal("--%s requires a numeric argument", name);
  char *end = nullptr;
  double v = strtod(arg, &end);
  if (end == arg || *end != '\0')
    fatal("--%s: '%s' is not a valid number", name, arg);
  if (!std::isfinite(v) || v < lo || v > hi)
    fatal("--%s: value %g out of range [%g..%g]", name, v, lo, hi);
  return v;
}

static void auto_enable_sv(const char *reason) {
  if (!o.servicescan) {
    o.servicescan = true;
    log_write(LOG_STDOUT,
      "Auto-enabling service/version detection (-sV) for %s.\n", reason);
  }
}

// KmapOps owns these strings and frees them on cleanup. Repeated flags
// replace the previous value even if the command is later rejected.
static void replace_option_value(char *&field, const char *value) {
  char *next = value ? mkstr(value, value + strlen(value)) : nullptr;
  free(field);
  field = next;
}

/* Parse Kmap-specific long options (--default-creds, --net-scan, etc.).
 * Extracted into a separate function to avoid hitting MSVC's
 * "blocks nested too deeply" (C1061) limit in the main option parser.
 * Returns true if the option was handled, false otherwise. */
static bool parse_kmap_option(const char *name, const char *arg, bool separate_arg) {
  // getopt consumes the next token even if it looks like an option. An
  // incomplete export must never replace a file named e.g. "--nq-count".
  // --option=-value and ./-filename remain unambiguous.
  auto save_catalog_arg = [&](char *&field, bool output = false) {
    if (!arg || !*arg)
      fatal("--%s requires a nonempty value. See --help-data.", name);
    if (separate_arg && arg[0] == '-' && arg[1] != '\0')
      fatal("--%s needs a value. For a value beginning with '-' use --%s=VALUE. See --help-data.",
            name, name);
    replace_option_value(field, output && strcmp(arg, "-") == 0 ? nullptr : arg);
  };
  /* --default-creds / --web-recon / --cve-map */
  if (strcmp(name, "default-creds") == 0) {
    o.default_creds = true; auto_enable_sv("--default-creds"); return true;
  } else if (strcmp(name, "creds-file") == 0) {
    o.creds_file = strdup(arg); return true;
  } else if (strcmp(name, "creds-timeout") == 0) {
    o.creds_timeout_ms = parse_int_arg("creds-timeout", arg, 1, 3600) * 1000;
    return true;
  } else if (strcmp(name, "web-recon") == 0) {
    o.web_recon = true; auto_enable_sv("--web-recon"); return true;
  } else if (strcmp(name, "web-paths") == 0) {
    o.web_paths_file = strdup(arg); return true;
  } else if (strcmp(name, "cve-map") == 0) {
    o.cve_map = true; auto_enable_sv("--cve-map"); return true;
  } else if (strcmp(name, "cve-min-score") == 0) {
    o.cve_min_score = static_cast<float>(
        parse_float_arg("cve-min-score", arg, 0.0, 10.0));
    return true;
  } else if (strcmp(name, "import-cves") == 0) {
    o.import_cves_file = strdup(arg); return true;
  } else if (strcmp(name, "import-cves-db") == 0) {
    o.import_cves_db = strdup(arg); return true;
  } else if (strcmp(name, "report") == 0) {
    replace_option_value(o.report_file, arg); return true;
  } else if (strcmp(name, "screenshot") == 0) {
    o.screenshot = true; o.web_recon = true;
    auto_enable_sv("--screenshot");
    return true;
  } else if (strcmp(name, "screenshot-dir") == 0) {
    o.screenshot_dir = strdup(arg); return true;
  } else if (strcmp(name, "yuril-export") == 0) {
    /* Validate: reject empty and obvious path-traversal patterns.
       Deeper validation (exists/writable) happens at write time. */
    if (arg == nullptr || arg[0] == '\0')
      fatal("--yuril-export requires a non-empty directory path");
    if (strstr(arg, "..") != nullptr)
      fatal("--yuril-export path must not contain '..' segments");
    o.yuril_export_dir = strdup(arg);
    return true;
  /* --net-scan options */
  } else if (strcmp(name, "net-scan") == 0) {
    o.net_scan = true; return true;
  } else if (strcmp(name, "discover-only") == 0) {
    if (o.net_enrich_only || o.net_report_only)
      fatal("--discover-only, --enrich-only, and --report-only are mutually exclusive");
    o.net_scan = true; o.net_discover_only = true; return true;
  } else if (strcmp(name, "enrich-only") == 0) {
    if (o.net_discover_only || o.net_report_only)
      fatal("--discover-only, --enrich-only, and --report-only are mutually exclusive");
    o.net_scan = true; o.net_enrich_only = true; return true;
  } else if (strcmp(name, "report-only") == 0) {
    if (o.net_discover_only || o.net_enrich_only)
      fatal("--discover-only, --enrich-only, and --report-only are mutually exclusive");
    o.net_scan = true; o.net_report_only = true; return true;
  } else if (strcmp(name, "net-resume") == 0) {
    o.net_scan = true; o.net_resume = true; return true;
  } else if (strcmp(name, "rate") == 0) {
    /* 0 means "no send-rate cap" -- the default. A positive value re-enables
       the token bucket; the upper bound is effectively "your hardware/link",
       not an artificial Kmap ceiling (1e9 pps fits in int and keeps the
       token-bucket math in range). On the connect() path a high --rate only
       changes real throughput once KMAP_NETSCAN_CONCURRENCY is high enough
       that the probe rate would otherwise exceed it; the raw-SYN path sends
       at the requested rate directly (see docs/performance-roadmap.md). */
    o.net_rate = parse_int_arg("rate", arg, 0, 1000000000);
    return true;
  } else if (strcmp(name, "net-max-ips") == 0) {
    char *end = nullptr;
    errno = 0;
    long long v = strtoll(arg, &end, 10);
    /* Validate the whole token: without checking end, "1e6" parsed as 1 and
       silently capped a mass sweep at a single IP, and trailing garbage like
       "100abc" became 100. ERANGE catches an overflowing magnitude. */
    if (end == arg || *end != '\0')
      fatal("--net-max-ips: '%s' is not a valid integer", arg);
    if (errno == ERANGE)
      fatal("--net-max-ips: value '%s' is out of range", arg);
    if (v < 1) fatal("--net-max-ips must be >= 1");
    o.net_max_ips = static_cast<uint64_t>(v);
    o.net_scan = true;
    return true;
  } else if (strcmp(name, "exclude-file") == 0) {
    o.net_exclude_file = strdup(arg); return true;
  } else if (strcmp(name, "no-builtin-excludes") == 0) {
    o.net_no_builtin_excludes = true; return true;
  } else if (strcmp(name, "data-dir") == 0) {
    save_catalog_arg(o.net_data_dir); return true;
  } else if (strcmp(name, "findings-dir") == 0) {
    o.net_findings_dir = strdup(arg); return true;
  } else if (strcmp(name, "watchlist") == 0) {
    o.net_scan = true; o.net_watchlist = strdup(arg); return true;
  /* --net-query options */
  } else if (strcmp(name, "net-query") == 0) {
    o.net_query = true; return true;
  } else if (strcmp(name, "nq-port") == 0) {
    o.net_query = true;
    o.nq_port = parse_int_arg("nq-port", arg, 1, 65535);
    return true;
  } else if (strcmp(name, "nq-service") == 0) {
    o.net_query = true; save_catalog_arg(o.nq_service); return true;
  } else if (strcmp(name, "nq-cve") == 0) {
    o.net_query = true; save_catalog_arg(o.nq_cve); return true;
  } else if (strcmp(name, "nq-min-cvss") == 0) {
    o.net_query = true;
    o.nq_min_cvss = static_cast<float>(
        parse_float_arg("nq-min-cvss", arg, 0.0, 10.0));
    return true;
  } else if (strcmp(name, "nq-kev") == 0) {
    o.net_query = true; o.nq_kev = true; return true;
  } else if (strcmp(name, "nq-min-epss") == 0) {
    o.net_query = true;
    o.nq_min_epss = static_cast<float>(
        parse_float_arg("nq-min-epss", arg, 0.0, 1.0));
    return true;
  } else if (strcmp(name, "nq-web-title") == 0) {
    o.net_query = true; save_catalog_arg(o.nq_web_title); return true;
  } else if (strcmp(name, "nq-web-server") == 0) {
    o.net_query = true; save_catalog_arg(o.nq_web_server); return true;
  } else if (strcmp(name, "nq-ip-range") == 0) {
    o.net_query = true; save_catalog_arg(o.nq_ip_range); return true;
  } else if (strcmp(name, "nq-output") == 0) {
    o.net_query = true; save_catalog_arg(o.nq_output, true); return true;
  } else if (strcmp(name, "nq-count") == 0) {
    o.net_query = true; o.nq_count = true; return true;
  } else if (strcmp(name, "nq-asn") == 0) {
    o.net_query = true;
    o.nq_asn = parse_asn_arg("nq-asn", arg);
    return true;
  } else if (strcmp(name, "nq-country") == 0) {
    o.net_query = true; save_catalog_arg(o.nq_country); return true;
  } else if (strcmp(name, "nq-device") == 0) {
    o.net_query = true; save_catalog_arg(o.nq_device); return true;
  } else if (strcmp(name, "nq-tag") == 0) {
    o.net_query = true; save_catalog_arg(o.nq_tag); return true;
  } else if (strcmp(name, "nq-format") == 0) {
    if (strcmp(arg, "text") != 0 && strcmp(arg, "json") != 0)
      fatal("--nq-format must be one of: text, json");
    o.net_query = true; save_catalog_arg(o.nq_format); return true;
  /* --net-cluster options */
  } else if (strcmp(name, "net-cluster") == 0) {
    o.net_cluster = true; o.nc_ip = strdup(arg); return true;
  } else if (strcmp(name, "nc-min-shared") == 0) {
    o.net_cluster = true;
    o.nc_min_shared = parse_int_arg("nc-min-shared", arg, 1, 100);
    return true;
  } else if (strcmp(name, "nc-output") == 0) {
    o.net_cluster = true; o.nc_output = strdup(arg); return true;
  } else if (strcmp(name, "nc-format") == 0) {
    if (strcmp(arg, "text") != 0 && strcmp(arg, "dot") != 0 &&
        strcmp(arg, "json") != 0)
      fatal("--nc-format must be one of: text, dot, json");
    o.net_cluster = true; o.nc_format = strdup(arg); return true;
  /* --entity-graph options */
  } else if (strcmp(name, "entity-graph") == 0) {
    o.entity_graph = true; o.eg_seed = strdup(arg); return true;
  } else if (strcmp(name, "eg-output") == 0) {
    o.entity_graph = true; o.eg_output = strdup(arg); return true;
  } else if (strcmp(name, "eg-depth") == 0) {
    o.entity_graph = true;
    o.eg_depth = parse_int_arg("eg-depth", arg, 0, 3);
    return true;
  } else if (strcmp(name, "eg-format") == 0) {
    if (strcmp(arg, "text") != 0 && strcmp(arg, "dot") != 0 &&
        strcmp(arg, "json") != 0)
      fatal("--eg-format must be one of: text, dot, json");
    o.entity_graph = true; o.eg_format = strdup(arg); return true;
  /* --search options (FTS5 full-text / faceted search) */
  } else if (strcmp(name, "search") == 0) {
    o.do_search = true; save_catalog_arg(o.search_query); return true;
  } else if (strcmp(name, "search-output") == 0) {
    o.do_search = true; save_catalog_arg(o.search_output, true); return true;
  } else if (strcmp(name, "search-limit") == 0) {
    o.do_search = true;
    o.search_limit = parse_int_arg("search-limit", arg, 1, 1000000);
    return true;
  } else if (strcmp(name, "search-format") == 0) {
    if (strcmp(arg, "text") != 0 && strcmp(arg, "json") != 0)
      fatal("--search-format must be one of: text, json");
    o.do_search = true; save_catalog_arg(o.search_format); return true;
  /* --tracemap options */
  } else if (strcmp(name, "tracemap") == 0) {
    o.tracemap_targets = strdup(arg); return true;
  } else if (strcmp(name, "tm-output") == 0) {
    o.tm_output = strdup(arg); return true;
  } else if (strcmp(name, "tm-format") == 0) {
    o.tm_format = strdup(arg); return true;
  } else if (strcmp(name, "tm-max-hops") == 0) {
    o.tm_max_hops = parse_int_arg("tm-max-hops", arg, 1, 255);
    return true;
  } else if (strcmp(name, "tm-no-persist") == 0) {
    o.tm_no_persist = true; return true;
  /* --topo-export options */
  } else if (strcmp(name, "topo-export") == 0) {
    o.topo_export = true; o.topo_export_file = strdup(arg); return true;
  } else if (strcmp(name, "topo-format") == 0) {
    if (strcmp(arg, "dot") != 0 && strcmp(arg, "json") != 0)
      fatal("--topo-format must be one of: dot, json");
    o.topo_export = true; o.topo_format = strdup(arg); return true;
  } else if (strcmp(name, "topo-around") == 0) {
    o.topo_export = true;
    o.topo_around_ip = ip_to_u32(arg);
    if (o.topo_around_ip == 0)
      fatal("--topo-around: cannot parse IP '%s'", arg);
    return true;
  } else if (strcmp(name, "topo-around-depth") == 0) {
    o.topo_export = true;
    o.topo_around_depth = parse_int_arg("topo-around-depth", arg, 1, 6);
    return true;
  } else if (strcmp(name, "topo-asn") == 0) {
    o.topo_export = true;
    o.topo_asn_filter = parse_asn_arg("topo-asn", arg);
    return true;
  } else if (strcmp(name, "spoof-os") == 0) {
    /* Validate against the os_profile preset list at parse time so a typo
       fails the scan immediately instead of silently falling back to
       no-spoofing inside each probe path. */
    if (arg == nullptr || arg[0] == '\0')
      fatal("--spoof-os requires a profile name (one of: %s)",
            os_profile_names());
    if (!os_profile_is_valid(arg))
      fatal("--spoof-os: unknown profile '%s' (valid: %s)",
            arg, os_profile_names());
    o.spoof_os = strdup(arg);
    return true;
  /* --efficient / --fast resource-aware performance modes */
  } else if (strcmp(name, "efficient") == 0) {
    if (o.perf_mode == 2 /* KMAP_PERF_FAST */)
      fatal("--efficient and --fast are mutually exclusive");
    o.perf_mode = 1; /* KMAP_PERF_EFFICIENT */
    return true;
  } else if (strcmp(name, "fast") == 0) {
    if (o.perf_mode == 1 /* KMAP_PERF_EFFICIENT */)
      fatal("--efficient and --fast are mutually exclusive");
    o.perf_mode = 2; /* KMAP_PERF_FAST */
    return true;
  } else if (strcmp(name, "fast-cpu-percent") == 0 ||
             strcmp(name, "fast-mem-percent") == 0) {
    /* Either share implies --fast, so it conflicts with --efficient in any
       order (the efficient profile would silently ignore the share). */
    if (o.perf_mode == 1 /* KMAP_PERF_EFFICIENT */)
      fatal("--%s implies --fast; --efficient and --fast are mutually exclusive", name);
    if (strcmp(name, "fast-cpu-percent") == 0)
      o.fast_cpu_percent = parse_float_arg(name, arg, 1.0, 100.0);
    else
      o.fast_mem_percent = parse_float_arg(name, arg, 1.0, 100.0);
    o.perf_mode = 2; /* KMAP_PERF_FAST */
    return true;
  }
  return false;
}

/* A mechanism to save argv[0] for code that requires that. */
static const char *program_name = NULL;

void set_program_name(const char *name) {
  program_name = name;
}

static const char *get_program_name(void) {
  return program_name;
}

/* parse the --scanflags argument.  It can be a number >=0 or a string consisting of TCP flag names like "URGPSHFIN".  Returns -1 if the argument is invalid. */
static int parse_scanflags(char *arg) {
  int flagval = 0;
  char *end = NULL;

  if (isdigit((int) (unsigned char) arg[0])) {
    flagval = strtol(arg, &end, 0);
    if (*end || flagval < 0 || flagval > 255)
      return -1;
  } else {
    if (strcasestr(arg, "FIN"))
      flagval |= TH_FIN;
    if (strcasestr(arg, "SYN"))
      flagval |= TH_SYN;
    if (strcasestr(arg, "RST") || strcasestr(arg, "RESET"))
      flagval |= TH_RST;
    if (strcasestr(arg, "PSH") || strcasestr(arg, "PUSH"))
      flagval |= TH_PUSH;
    if (strcasestr(arg, "ACK"))
      flagval |= TH_ACK;
    if (strcasestr(arg, "URG"))
      flagval |= TH_URG;
    if (strcasestr(arg, "ECE"))
      flagval |= TH_ECE;
    if (strcasestr(arg, "CWR"))
      flagval |= TH_CWR;
    if (strcasestr(arg, "ALL"))
      flagval = 255;
    if (strcasestr(arg, "NONE"))
      flagval = 0;
  }
  return flagval;
}

// Help and version exit before the normal output cleanup. A previous write
// may have failed even if this final flush has no buffered data left.
static int info_output_status(FILE *stream, const char *name) {
  if (fflush(stream) != 0 || ferror(stream)) {
    fprintf(stderr, "Failed to write %s output to stdout.\n", name);
    return EXIT_FAILURE;
  }
  return EXIT_SUCCESS;
}

static void print_data_help() {
  fputs(
    "Kmap saved data\n"
    "Choose one command to work with an existing local catalog.\n"
    "  --data-dir DIR       Catalog directory (default: kmap-data)\n"
    "  --datadir DIR        Kmap program resources, separate from saved data\n"
    "\n"
    "Search saved text\n"
    "  kmap --data-dir kmap-data --search \"inventory\"\n"
    "  --search QUERY       One FTS5 expression. Quote it in the shell if it contains spaces.\n"
    "  --search-limit N     Maximum rows (default: 100, range: 1 to 1000000)\n"
    "  --search-format FMT  text (default) or json\n"
    "  --search-output FILE Write to FILE or use - for stdout\n"
    "\n"
    "List or count records\n"
    "  kmap --data-dir kmap-data --net-query --nq-count --nq-format json\n"
    "  --net-query          List saved records. See --help for filters.\n"
    "  --nq-count           Return the count only\n"
    "  --nq-format FMT      text (default) or json\n"
    "  --nq-output FILE     Write to FILE or use - for stdout\n"
    "\n"
    "Omit the output option or use - for stdout. Diagnostics go to stderr.\n"
    "Use ./- for a file named - and --option=VALUE for values starting with a dash.\n"
    "Use a separate filename for exports. A successful export replaces the file.\n"
    "Scan output flags and --append-output cannot be combined with these commands.\n"
    "Check the exit status before using the result. No matches is a successful result.\n",
    stdout);
}

static void printusage() {

  printf("%s %s ( %s )\n"
         "Usage: kmap [Scan Type(s)] [Options] {target specification}\n"
         "TARGET SPECIFICATION:\n"
         "  Can pass hostnames, IP addresses, networks, etc.\n"
         "  Ex: scanme.nmap.org, microsoft.com/24, 192.168.0.1; 10.0.0-255.1-254\n"
         "  -iL <inputfilename>: Input from list of hosts/networks\n"
         "  -iR <num hosts>: Choose random targets\n"
         "  --exclude <host1[,host2][,host3],...>: Exclude hosts/networks\n"
         "  --excludefile <exclude_file>: Exclude list from file\n"
         "HOST DISCOVERY:\n"
         "  -sL: List Scan - simply list targets to scan\n"
         "  -sn: Ping Scan - disable port scan\n"
         "  -Pn: Treat all hosts as online -- skip host discovery\n"
         "  -PS/PA/PU/PY[portlist]: TCP SYN, TCP ACK, UDP or SCTP discovery to given ports\n"
         "  -PE/PP/PM: ICMP echo, timestamp, and netmask request discovery probes\n"
         "  -PO[protocol list]: IP Protocol Ping\n"
         "  -n/-R: Never do DNS resolution/Always resolve [default: sometimes]\n"
         "  --dns-servers <serv1[,serv2],...>: Specify custom DNS servers\n"
         "  --system-dns: Use OS's DNS resolver\n"
         "  --traceroute: Trace hop path to each host\n"
         "SCAN TECHNIQUES:\n"
         "  -sS/sT/sA/sW/sM: TCP SYN/Connect()/ACK/Window/Maimon scans\n"
         "  -sU: UDP Scan\n"
         "  -sN/sF/sX: TCP Null, FIN, and Xmas scans\n"
         "  --scanflags <flags>: Customize TCP scan flags\n"
         "  -sI <zombie host[:probeport]>: Idle scan\n"
         "  -sY/sZ: SCTP INIT/COOKIE-ECHO scans\n"
         "  -sO: IP protocol scan\n"
         "  -b <FTP relay host>: FTP bounce scan\n"
         "PORT SPECIFICATION AND SCAN ORDER:\n"
         "  -p <port ranges>: Only scan specified ports\n"
         "    Ex: -p22; -p1-65535; -p U:53,111,137,T:21-25,80,139,8080,S:9\n"
         "  --exclude-ports <port ranges>: Exclude the specified ports from scanning\n"
         "  -F: Fast mode - Scan fewer ports than the default scan\n"
         "  -r: Scan ports sequentially - don't randomize\n"
         "  --top-ports <number>: Scan <number> most common ports\n"
         "  --port-ratio <ratio>: Scan ports more common than <ratio>\n"
         "SERVICE/VERSION DETECTION:\n"
         "  -sV: Probe open ports to determine service/version info\n"
         "  --version-intensity <level>: Set from 0 (light) to 9 (try all probes)\n"
         "  --version-light: Limit to most likely probes (intensity 2)\n"
         "  --version-all: Try every single probe (intensity 9)\n"
         "  --version-trace: Show detailed version scan activity (for debugging)\n"
#ifndef NOLUA
         "SCRIPT SCAN:\n"
         "  -sC: equivalent to --script=default\n"
         "  --script=<Lua scripts>: <Lua scripts> is a comma separated list of\n"
         "           directories, script-files or script-categories\n"
         "  --script-args=<n1=v1,[n2=v2,...]>: provide arguments to scripts\n"
         "  --script-args-file=filename: provide NSE script args in a file\n"
         "  --script-trace: Show all data sent and received\n"
         "  --script-updatedb: Update the script database.\n"
         "  --script-help=<Lua scripts>: Show help about scripts.\n"
         "           <Lua scripts> is a comma-separated list of script-files or\n"
         "           script-categories.\n"
#endif
         "OS DETECTION:\n"
         "  -O: Enable OS detection\n"
         "  --osscan-limit: Limit OS detection to promising targets\n"
         "  --osscan-guess: Guess OS more aggressively\n"
         "TIMING AND PERFORMANCE:\n"
         "  Options which take <time> are in seconds, or append 'ms' (milliseconds),\n"
         "  's' (seconds), 'm' (minutes), or 'h' (hours) to the value (e.g. 30m).\n"
         "  -T<0-5>: Set timing template (higher is faster)\n"
         "  --min-hostgroup/max-hostgroup <size>: Parallel host scan group sizes\n"
         "  --min-parallelism/max-parallelism <numprobes>: Probe parallelization\n"
         "  --min-rtt-timeout/max-rtt-timeout/initial-rtt-timeout <time>: Specifies\n"
         "      probe round trip time.\n"
         "  --max-retries <tries>: Caps number of port scan probe retransmissions.\n"
         "  --host-timeout <time>: Give up on target after this long\n"
         "  --scan-delay/--max-scan-delay <time>: Adjust delay between probes\n"
         "  --min-rate <number>: Send packets no slower than <number> per second\n"
         "  --max-rate <number>: Send packets no faster than <number> per second\n"
         "  --efficient: Low-footprint mode -- small worker pools, gentle on the\n"
         "      host and network (good for background/shared machines)\n"
         "  --fast: Resource-aware speed-up -- auto-scales worker pools to the\n"
         "      detected CPU/RAM, capped at a share of the machine (default ~50%%\n"
         "      CPU, ~25%% RAM) so it never starves the box\n"
         "  --fast-cpu-percent <1-100>: CPU share --fast may use (default 50)\n"
         "  --fast-mem-percent <1-100>: RAM share --fast may use (default 25)\n"
         "FIREWALL/IDS EVASION AND SPOOFING:\n"
         "  -f; --mtu <val>: fragment packets (optionally w/given MTU)\n"
         "  -D <decoy1,decoy2[,ME],...>: Cloak a scan with decoys\n"
         "  -S <IP_Address>: Spoof source address\n"
         "  -e <iface>: Use specified interface\n"
         "  -g/--source-port <portnum>: Use given port number\n"
         "  --proxies <url1,[url2],...>: Relay connections through HTTP/SOCKS4 proxies\n"
         "  --data <hex string>: Append a custom payload to sent packets\n"
         "  --data-string <string>: Append a custom ASCII string to sent packets\n"
         "  --data-length <num>: Append random data to sent packets\n"
         "  --ip-options <options>: Send packets with specified ip options\n"
         "  --ttl <val>: Set IP time-to-live field\n"
         "  --spoof-mac <mac address/prefix/vendor name>: Spoof your MAC address\n"
         "  --badsum: Send packets with a bogus TCP/UDP/SCTP checksum\n"
         "OUTPUT:\n"
         "  -oN/-oX/-oS/-oG <file>: Output scan in normal, XML, s|<rIpt kIddi3,\n"
         "     and Grepable format, respectively, to the given filename.\n"
         "  -oJ <file>: Output scan in JSON format to the given filename.\n"
         "  -oA <basename>: Output in the three major formats at once\n"
         "  --color=<always|never|auto>: Control terminal color output (default: auto)\n"
         "KMAP FEATURES:\n"
         "  --default-creds: Probe open services for default credentials (auto-enables -sV)\n"
         "  --creds-file <file>: Custom credential wordlist (overrides built-in)\n"
         "  --creds-timeout <sec>: Per-attempt timeout for cred checks (default: 3)\n"
         "  --web-recon: HTTP/S recon on detected web ports (title, headers, paths)\n"
         "  --web-paths <file>: Additional paths to probe during --web-recon\n"
         "  --cve-map: Cross-reference detected services with CVE database (auto-enables -sV)\n"
         "  --cve-min-score <score>: Minimum CVSS score to report (default: 7.0)\n"
         "  --import-cves <file>: Import CVEs from file into database (txt/csv/md/db)\n"
         "  --import-cves-db <path>: Custom target database path (default: kmap-cve.db)\n"
         "  --report <file>: Generate scan report (.txt or .md format)\n"
         "  --screenshot: Capture screenshots of discovered web ports\n"
         "  --screenshot-dir <dir>: Output directory for screenshots (default: kmap-screenshots)\n"
         "  --yuril-export <dir>: Emit Yuril Security Suite export bundle (JSON + integrity meta)\n"
         "  --net-scan: Internet-scale scanning pipeline (discover + enrich + report)\n"
         "  --discover-only: Only run the discovery (SYN scan) phase\n"
         "  --enrich-only: Only run the enrichment phase on existing data\n"
         "  --report-only: Only generate findings reports from enriched data\n"
         "  --net-resume: Resume an interrupted net-scan\n"
         "  --rate <pps>: Packets per second send cap for discovery (default: unlimited; 0 = unlimited; max: 1000000000)\n"
         "  --net-max-ips <N>: Cap discovery at N IPs (sample scan, default: unlimited)\n"
         "  --exclude-file <file>: Additional IP ranges to exclude\n"
         "  --no-builtin-excludes: Disable the built-in reserved/private/DoD\n"
         "                          exclusions (opt-in; use only with authorization)\n"
         "  --data-dir <dir>: Shard database directory (default: kmap-data)\n"
         "  --findings-dir <dir>: Findings output directory (default: Findings)\n"
         "  --watchlist <file>: Scan targets from file and generate diff report\n"
         "  --tracemap <targets>: Map network topology to targets (IPs, CIDRs, file)\n"
         "  --tm-output <file>: Tracemap output file (default: stdout)\n"
         "  --tm-format <fmt>: Tracemap output format: txt, dot, json (default: txt)\n"
         "  --tm-max-hops <n>: Maximum TTL hops for tracemap (default: 30, range: 1-255)\n"
         "  --tm-no-persist: Do not write the topology graph to <data-dir>/topo.db\n"
         "  --topo-export <file>: Export the persisted topology graph (run --tracemap first)\n"
         "  --topo-format <fmt>: Topo export format: dot or json (default: json)\n"
         "  --topo-around <ip>: Limit export to the neighborhood around an IP\n"
         "  --topo-around-depth <n>: BFS depth for --topo-around (default: 1, range: 1-6)\n"
         "  --topo-asn <number>: Limit export to nodes in a single ASN\n"
         "  --net-cluster <ip>: List IPs sharing TLS/host fingerprints with an IP\n"
         "  --nc-min-shared <n>: Min shared fingerprints to include (default: 1, range: 1-100)\n"
         "  --nc-format <fmt>: net-cluster format: text, dot, json (default: text)\n"
         "  --nc-output <file>: Write net-cluster results to file (default: stdout)\n"
         "  --entity-graph <ip>: Build the asset graph (IP->Domain->Cert->Org->ASN->Country) around an IP\n"
         "  --eg-depth <n>: entity-graph cohort-expansion depth: 0=seed only, 1=+cohort (default: 1, range: 0-3)\n"
         "  --eg-format <fmt>: entity-graph format: text, dot, json (default: text)\n"
         "  --eg-output <file>: Write entity-graph to file (default: stdout)\n"
         "  --help-data: Show saved-data commands, examples and export behavior\n"
         "  --search <query>: Search saved text using one FTS5 expression\n"
         "  --search-format <fmt>: search output format: text, json (default: text)\n"
         "  --search-limit <n>: Max search results (default: 100)\n"
         "  --search-output <file>: Write search results to file (default: stdout)\n"
         "  --spoof-os <profile>: Spoof OS fingerprint for net-scan probes\n"
         "                         (linux, win10, win11, macos, freebsd,\n"
         "                          openbsd, android, ios, random)\n"
         "  --net-query: Search collected scan data\n"
         "  --nq-port <port>: Filter query by port number\n"
         "  --nq-service <name>: Filter query by service name\n"
         "  --nq-cve <id>: Filter query by CVE ID\n"
         "  --nq-min-cvss <score>: Filter query by minimum CVSS score\n"
         "  --nq-kev: Only hosts with a CISA Known-Exploited (KEV) CVE\n"
         "  --nq-min-epss <0..1>: Filter by minimum EPSS exploit probability\n"
         "  --nq-web-title <text>: Filter query by web page title\n"
         "  --nq-web-server <text>: Filter query by Server header\n"
         "  --nq-ip-range <cidr>: Restrict query to an IP range\n"
         "  --nq-asn <number>: Filter query by ASN\n"
         "  --nq-country <CC>: Filter query by ISO country code\n"
         "  --nq-device <tag>: Filter by device class (web, ssh, ftp, telnet, smtp,\n"
         "                     mail, dns, db, rdp, vnc, snmp, smb, iot, router)\n"
         "  --nq-tag <tag>: Filter by derived tag (self-signed, cloud, database,\n"
         "                  vuln, kev, ransomware,\n                  eol-product, cdn, ics)\n"
         "  --nq-format <fmt>: Output format: text (default) or json\n"
         "  --nq-output <file>: Export query results to file\n"
         "  --nq-count: Show count instead of listing results\n"
         "  -v: Increase verbosity level (use -vv or more for greater effect)\n"
         "  -d: Increase debugging level (use -dd or more for greater effect)\n"
         "  --reason: Display the reason a port is in a particular state\n"
         "  --open: Only show open (or possibly open) ports\n"
         "  --packet-trace: Show all packets sent and received\n"
         "  --iflist: Print host interfaces and routes (for debugging)\n"
         "  --append-output: Append to rather than clobber specified output files\n"
         "  --resume <filename>: Resume an aborted scan\n"
         "  --noninteractive: Disable runtime interactions via keyboard\n"
         "  --stylesheet <path/URL>: XSL stylesheet to transform XML output to HTML\n"
         "  --webxml: Reference stylesheet from Kmap.Org for more portable XML\n"
         "  --no-stylesheet: Prevent associating of XSL stylesheet w/XML output\n"
         "MISC:\n"
         "  -6: Enable IPv6 scanning\n"
         "  -A: Enable OS detection, version detection, script scanning, and traceroute\n"
         "  --datadir <dirname>: Specify custom Kmap data file location\n"
         "  --send-eth/--send-ip: Send using raw ethernet frames or IP packets\n"
         "  --privileged: Assume that the user is fully privileged\n"
         "  --unprivileged: Assume the user lacks raw socket privileges\n"
         "  -V: Print version number\n"
         "  -h: Print this help summary page.\n"
         "EXAMPLES:\n"
         "  kmap -v -A scanme.nmap.org\n"
         "  kmap -v -sn 192.168.0.0/16 10.0.0.0/8\n"
         "  kmap -v -iR 10000 -Pn -p 80\n"
         "SEE THE MAN PAGE (https://github.com/YurilLAB/Kmap) FOR MORE OPTIONS AND EXAMPLES\n", KMAP_NAME, KMAP_VERSION, KMAP_URL);
}

#ifdef WIN32
static void check_setugid(void) {
}
#else
/* Show a warning when running setuid or setgid, as this allows code execution
   (for example NSE scripts) as the owner/group. */
static void check_setugid(void) {
  if (getuid() != geteuid())
    error("WARNING: Running Kmap setuid, as you are doing, is a major security risk.\n");
  if (getgid() != getegid())
    error("WARNING: Running Kmap setgid, as you are doing, is a major security risk.\n");
}
#endif

static void insert_port_into_merge_list(unsigned short *mlist,
                                        int *merged_port_count,
                                        unsigned short p) {
  int i;
  // make sure the port isn't already in the list
  for (i = 0; i < *merged_port_count; i++) {
    if (mlist[i] == p) {
      return;
    }
  }
  mlist[*merged_port_count] = p;
  (*merged_port_count)++;
}

static unsigned short *merge_port_lists(unsigned short *port_list1, int count1,
                                        unsigned short *port_list2, int count2,
                                        int *merged_port_count) {
  int i;
  unsigned short *merged_port_list = NULL;

  *merged_port_count = 0;

  merged_port_list =
    (unsigned short *) safe_zalloc((count1 + count2) * sizeof(unsigned short));

  for (i = 0; i < count1; i++) {
    insert_port_into_merge_list(merged_port_list,
                                merged_port_count,
                                port_list1[i]);
  }
  for (i = 0; i < count2; i++) {
    insert_port_into_merge_list(merged_port_list,
                                merged_port_count,
                                port_list2[i]);
  }

  // if there were duplicate ports then we can save some memory
  if (*merged_port_count < (count1 + count2)) {
    merged_port_list = (unsigned short*)
                       safe_realloc(merged_port_list,
                                    (*merged_port_count) * sizeof(unsigned short));
  }

  return merged_port_list;
}

void validate_scan_lists(scan_lists &vports, KmapOps &vo) {
  if (vo.pingtype == PINGTYPE_UNKNOWN) {
    if (vo.isr00t) {
      if (vo.pf() == PF_INET) {
        vo.pingtype = DEFAULT_IPV4_PING_TYPES;
      } else {
        vo.pingtype = DEFAULT_IPV6_PING_TYPES;
      }
      getpts_simple(DEFAULT_PING_ACK_PORT_SPEC, SCAN_TCP_PORT,
                    &vports.ack_ping_ports, &vports.ack_ping_count);
      getpts_simple(DEFAULT_PING_SYN_PORT_SPEC, SCAN_TCP_PORT,
                    &vports.syn_ping_ports, &vports.syn_ping_count);
    } else {
      vo.pingtype = PINGTYPE_TCP; // if nonr00t
      getpts_simple(DEFAULT_PING_CONNECT_PORT_SPEC, SCAN_TCP_PORT,
                    &vports.syn_ping_ports, &vports.syn_ping_count);
    }
  }

  if (!vo.isr00t) {
    if (vo.pingtype & (PINGTYPE_ICMP_PING | PINGTYPE_ICMP_MASK | PINGTYPE_ICMP_TS)) {
#ifdef WIN32
      error("Warning:  Npcap not detected -- using TCP pingscan rather than ICMP");
#else
      error("Warning:  You are not root -- using TCP pingscan rather than ICMP");
#endif
      vo.pingtype &= ~(PINGTYPE_ICMP_PING | PINGTYPE_ICMP_MASK | PINGTYPE_ICMP_TS);
      vo.pingtype |= PINGTYPE_TCP;
      if (vports.syn_ping_count == 0) {
        getpts_simple(DEFAULT_TCP_PROBE_PORT_SPEC, SCAN_TCP_PORT, &vports.syn_ping_ports, &vports.syn_ping_count);
        assert(vports.syn_ping_count > 0);
      }
    }
  }

  if ((vo.pingtype & PINGTYPE_TCP) && (!vo.isr00t)) {
    // We will have to do a connect() style ping
    // Pretend we wanted SYN probes all along.
    if (vports.ack_ping_count > 0) {
      // Combine the ACK and SYN ping port lists since they both reduce to
      // SYN probes in this case
      unsigned short *merged_port_list;
      int merged_port_count;

      merged_port_list = merge_port_lists(
                           vports.syn_ping_ports, vports.syn_ping_count,
                           vports.ack_ping_ports, vports.ack_ping_count,
                           &merged_port_count);

      // clean up a bit
      free(vports.syn_ping_ports);
      free(vports.ack_ping_ports);

      vports.syn_ping_count = merged_port_count;
      vports.syn_ping_ports = merged_port_list;
      vports.ack_ping_count = 0;
      vports.ack_ping_ports = NULL;
    }
    vo.pingtype &= ~PINGTYPE_TCP_USE_ACK;
    vo.pingtype |= PINGTYPE_TCP_USE_SYN;
  }

}

struct ftpinfo ftp = get_default_ftpinfo();

/* A list of targets to be displayed by the --route-dst debugging option. */
static std::vector<std::string> route_dst_hosts;

struct scan_lists ports = { 0 };

/* This struct is used is a temporary storage place that holds options that
   can't be correctly parsed and interpreted before the entire command line has
   been read. Examples are -6 and -S. Trying to set the source address without
   knowing the address family first could result in a failure if you pass an
   IPv6 address and the address family is still IPv4. */
static struct delayed_options {
public:
  delayed_options() {
    this->pre_max_parallelism   = -1;
    this->pre_scan_delay        = -1;
    this->pre_max_scan_delay    = -1;
    this->pre_init_rtt_timeout  = -1;
    this->pre_min_rtt_timeout   = -1;
    this->pre_max_rtt_timeout   = -1;
    this->pre_max_retries       = -1;
    this->pre_host_timeout      = -1;
#ifndef NOLUA
    this->pre_scripttimeout     = -1;
#endif
    this->iflist                = false;
    this->advanced              = false;
    this->af                    = AF_UNSPEC;
    this->decoys                = false;
    this->raw_scan_options      = false;
  }

  // Pre-specified timing parameters.
  // These are stored here during the parsing of the arguments so that we can
  // set the defaults specified by any timing template options (-T2, etc) BEFORE
  // any of these. In other words, these always take precedence over the templates.
  int   pre_max_parallelism, pre_scan_delay, pre_max_scan_delay;
  int   pre_init_rtt_timeout, pre_min_rtt_timeout, pre_max_rtt_timeout;
  int   pre_max_retries;
  long  pre_host_timeout;
#ifndef NOLUA
  double pre_scripttimeout;
#endif
  // logfilename returns malloc-owned memory. Keep ownership until the name
  // is replaced, consumed by a log, or transferred to the JSON writer.
  struct FreeName {
    void operator()(char *p) const { free(p); }
  };
  using Filename = std::unique_ptr<char, FreeName>;
  Filename machinefilename, kiddiefilename, normalfilename, xmlfilename, jsonfilename;
  bool  iflist, decoys, advanced, raw_scan_options;
  char  *exclude_spec, *exclude_file;
  char  *spoofSource, *decoy_arguments;
  const char *spoofmac;
  int af;
  std::vector<std::string> verbose_out;

  void warn_deprecated (const char *given, const char *replacement) {
    std::ostringstream os;
    os << "Warning: The -" << given << " option is deprecated. Please use -" << replacement;
    this->verbose_out.push_back(os.str());
  }

} delayed_options;

struct tm local_time;

static void test_file_name(const char *filename, const char *option) {
  if (filename[0] == '-' && filename[1] != '\0') {
    fatal("Output filename begins with '-'. Try '-%s ./%s' if you really want it to be named as such.", option, filename);
  } else if (strcmp(option, "o") == 0 && strchr("NAXGS", filename[0])) {
    fatal("You are using a deprecated option in a dangerous way. Did you mean: -o%c %s", filename[0], filename + 1);
  } else if (filename[0] == '-' && strcmp(option,"oA") == 0) {
    fatal("Cannot display multiple output types to stdout.");
  }
}

#ifdef WORDS_BIGENDIAN
static int k[]={2037345391,1935892846,0,1279608146,1331241034,1162758985,1314070817,554303488,1869291630,1768383852};
#else
static int k[]={1869377401,1851876211,0,1380271436,1243633999,1229672005,555832142,2593,1847618415,1818584937};
#endif

static const char *kmap_short_options = "46Ab:D:d::e:Ffg:hIi:M:m:nO::o:P::p:qRrS:s::T:Vv::";
static struct option long_options[] = {
    {"version", no_argument, 0, 'V'},
    {"verbose", no_argument, 0, 'v'},
    {"datadir", required_argument, 0, 0},
    {"servicedb", required_argument, 0, 0},
    {"versiondb", required_argument, 0, 0},
    {"debug", optional_argument, 0, 'd'},
    {"help", no_argument, 0, 'h'},
    {"help-data", no_argument, 0, 0},
    {"iflist", no_argument, 0, 0},
    {"release-memory", no_argument, 0, 0},
    {"nogcc", no_argument, 0, 0},
    {"max-os-tries", required_argument, 0, 0},
    {"max-parallelism", required_argument, 0, 'M'},
    {"min-parallelism", required_argument, 0, 0},
    {"timing", required_argument, 0, 'T'},
    {"max-rtt-timeout", required_argument, 0, 0},
    {"min-rtt-timeout", required_argument, 0, 0},
    {"initial-rtt-timeout", required_argument, 0, 0},
    {"excludefile", required_argument, 0, 0},
    {"exclude", required_argument, 0, 0},
    {"max-hostgroup", required_argument, 0, 0},
    {"min-hostgroup", required_argument, 0, 0},
    {"open", no_argument, 0, 0},
    {"scanflags", required_argument, 0, 0},
    {"defeat-rst-ratelimit", no_argument, 0, 0},
    {"defeat-icmp-ratelimit", no_argument, 0, 0},
    {"host-timeout", required_argument, 0, 0},
    {"scan-delay", required_argument, 0, 0},
    {"max-scan-delay", required_argument, 0, 0},
    {"max-retries", required_argument, 0, 0},
    {"oA", required_argument, 0, 0},
    {"oN", required_argument, 0, 0},
    {"oM", required_argument, 0, 0},
    {"oG", required_argument, 0, 0},
    {"oS", required_argument, 0, 0},
    {"oH", required_argument, 0, 0},
    {"oX", required_argument, 0, 0},
    {"oJ", required_argument, 0, 0},
    {"iL", required_argument, 0, 0},
    {"iR", required_argument, 0, 0},
    {"sI", required_argument, 0, 0},
    {"source-port", required_argument, 0, 'g'},
    {"randomize-hosts", no_argument, 0, 0},
    {"nsock-engine", required_argument, 0, 0},
    {"proxies", required_argument, 0, 0},
    {"proxy", required_argument, 0, 0},
    {"discovery-ignore-rst", no_argument, 0, 0},
    {"osscan-limit", no_argument, 0, 0}, /* skip OSScan if no open ports */
    {"osscan-guess", no_argument, 0, 0}, /* More guessing flexibility */
    {"fuzzy", no_argument, 0, 0}, /* Alias for osscan_guess */
    {"packet-trace", no_argument, 0, 0}, /* Display all packets sent/rcv */
    {"version-trace", no_argument, 0, 0}, /* Display -sV related activity */
    {"data", required_argument, 0, 0},
    {"data-string", required_argument, 0, 0},
    {"data-length", required_argument, 0, 0},
    {"send-eth", no_argument, 0, 0},
    {"send-ip", no_argument, 0, 0},
    {"stylesheet", required_argument, 0, 0},
    {"no-stylesheet", no_argument, 0, 0},
    {"webxml", no_argument, 0, 0},
    {"rH", no_argument, 0, 0},
    {"vv", no_argument, 0, 0},
    {"ff", no_argument, 0, 0},
    {"privileged", no_argument, 0, 0},
    {"unprivileged", no_argument, 0, 0},
    {"mtu", required_argument, 0, 0},
    {"append-output", no_argument, 0, 0},
    {"noninteractive", no_argument, 0, 0},
    {"spoof-mac", required_argument, 0, 0},
    {"thc", no_argument, 0, 0},
    {"badsum", no_argument, 0, 0},
    {"ttl", required_argument, 0, 0}, /* Time to live */
    {"traceroute", no_argument, 0, 0},
    {"reason", no_argument, 0, 0},
    {"allports", no_argument, 0, 0},
    {"version-intensity", required_argument, 0, 0},
    {"version-light", no_argument, 0, 0},
    {"version-all", no_argument, 0, 0},
    {"system-dns", no_argument, 0, 0},
    {"resolve-all", no_argument, 0, 0},
    {"unique", no_argument, 0, 0},
    {"log-errors", no_argument, 0, 0},
    {"deprecated-xml-osclass", no_argument, 0, 0},
    {(char*)k, no_argument, 0, 0},
    {"dns-servers", required_argument, 0, 0},
    {"port-ratio", required_argument, 0, 0},
    {"exclude-ports", required_argument, 0, 0},
    {"top-ports", required_argument, 0, 0},
#ifndef NOLUA
    {"script", required_argument, 0, 0},
    {"script-trace", no_argument, 0, 0},
    {"script-updatedb", no_argument, 0, 0},
    {"script-args", required_argument, 0, 0},
    {"script-args-file", required_argument, 0, 0},
    {"script-help", required_argument, 0, 0},
    {"script-timeout", required_argument, 0, 0},
#endif
    {"ip-options", required_argument, 0, 0},
    {"min-rate", required_argument, 0, 0},
    {"max-rate", required_argument, 0, 0},
    {"adler32", no_argument, 0, 0},
    {"stats-every", required_argument, 0, 0},
    {"disable-arp-ping", no_argument, 0, 0},
    {"route-dst", required_argument, 0, 0},
    {"resume", required_argument, 0, 0},
    {"color", required_argument, 0, 0},
    {"default-creds", no_argument, 0, 0},
    {"creds-file", required_argument, 0, 0},
    {"creds-timeout", required_argument, 0, 0},
    {"web-recon", no_argument, 0, 0},
    {"web-paths", required_argument, 0, 0},
    {"cve-map", no_argument, 0, 0},
    {"cve-min-score", required_argument, 0, 0},
    {"import-cves", required_argument, 0, 0},
    {"import-cves-db", required_argument, 0, 0},
    {"report", required_argument, 0, 0},
    {"screenshot", no_argument, 0, 0},
    {"screenshot-dir", required_argument, 0, 0},
    {"yuril-export", required_argument, 0, 0},
    {"net-scan", no_argument, 0, 0},
    {"discover-only", no_argument, 0, 0},
    {"enrich-only", no_argument, 0, 0},
    {"report-only", no_argument, 0, 0},
    {"net-resume", no_argument, 0, 0},
    {"net-max-ips", required_argument, 0, 0},
    {"rate", required_argument, 0, 0},
    {"exclude-file", required_argument, 0, 0},
    {"no-builtin-excludes", no_argument, 0, 0},
    {"data-dir", required_argument, 0, 0},
    {"findings-dir", required_argument, 0, 0},
    {"watchlist", required_argument, 0, 0},
    {"net-query", no_argument, 0, 0},
    {"nq-port", required_argument, 0, 0},
    {"nq-service", required_argument, 0, 0},
    {"nq-cve", required_argument, 0, 0},
    {"nq-min-cvss", required_argument, 0, 0},
    {"nq-kev", no_argument, 0, 0},
    {"nq-min-epss", required_argument, 0, 0},
    {"nq-web-title", required_argument, 0, 0},
    {"nq-web-server", required_argument, 0, 0},
    {"nq-ip-range", required_argument, 0, 0},
    {"nq-output", required_argument, 0, 0},
    {"nq-count", no_argument, 0, 0},
    {"nq-asn", required_argument, 0, 0},
    {"nq-country", required_argument, 0, 0},
    {"nq-device", required_argument, 0, 0},
    {"nq-tag", required_argument, 0, 0},
    {"nq-format", required_argument, 0, 0},
    /* --net-cluster: relationship-cohort lookup */
    {"net-cluster", required_argument, 0, 0},
    {"nc-min-shared", required_argument, 0, 0},
    {"nc-output", required_argument, 0, 0},
    {"nc-format", required_argument, 0, 0},
    {"entity-graph", required_argument, 0, 0},
    {"eg-output", required_argument, 0, 0},
    {"eg-depth", required_argument, 0, 0},
    {"eg-format", required_argument, 0, 0},
    {"search", required_argument, 0, 0},
    {"search-output", required_argument, 0, 0},
    {"search-limit", required_argument, 0, 0},
    {"search-format", required_argument, 0, 0},
    /* --tracemap options */
    {"tracemap", required_argument, 0, 0},
    {"tm-output", required_argument, 0, 0},
    {"tm-format", required_argument, 0, 0},
    {"tm-max-hops", required_argument, 0, 0},
    {"tm-no-persist", no_argument, 0, 0},
    /* --topo-export: read the persisted graph */
    {"topo-export", required_argument, 0, 0},
    {"topo-format", required_argument, 0, 0},
    {"topo-around", required_argument, 0, 0},
    {"topo-around-depth", required_argument, 0, 0},
    {"topo-asn", required_argument, 0, 0},
    /* --spoof-os: net-scan OS fingerprint spoofing profile */
    {"spoof-os", required_argument, 0, 0},
    /* --efficient / --fast: resource-aware performance modes */
    {"efficient", no_argument, 0, 0},
    {"fast", no_argument, 0, 0},
    {"fast-cpu-percent", required_argument, 0, 0},
    {"fast-mem-percent", required_argument, 0, 0},
    {0, 0, 0, 0}
  };

// Use the real option grammar: an option value or a single-dash long option
// must not be mistaken for -sn/-sL. Parse a copy because getopt permutes argv.
struct ResumptionOptions { bool noports = false; int af = AF_INET; };

static ResumptionOptions resumption_options(int argc, char **argv) {
  std::vector<char *> arguments(argv, argv + argc);
  arguments.push_back(NULL);
  const int saved_optind = optind, saved_opterr = opterr, saved_optopt = optopt;
  char *saved_optarg = optarg;
  optind = 1;
  opterr = 0;
  ResumptionOptions options;
  int option_index, arg;
  while ((arg = getopt_long_only(argc, arguments.data(), kmap_short_options,
                                long_options, &option_index)) != EOF) {
    // The bundled getopt has private cursor state after an error. Do not
    // restart parsing malformed arguments or silently skip a short option.
    if (arg == '?' || arg == ':') {
      error("Invalid option in saved scan arguments");
      exit(-1);
    }
    if (arg == 's' && optarg && strpbrk(optarg, "nPL")) options.noports = true;
    if (arg == '4') options.af = AF_INET;
    if (arg == '6') options.af = AF_INET6;
  }
  optind = saved_optind;
  opterr = saved_opterr;
  optopt = saved_optopt;
  optarg = saved_optarg;
  return options;
}

void parse_options(int argc, char **argv) {
  char *p;
  int arg;
  long l;
  double d;
  char *endptr = NULL;
  char errstr[256];
  int option_index;

  /* Users have trouble with editors munging ascii hyphens into any of various
   * dashes. We'll check that none of these is in the command-line first: */
  for (arg=1; arg < argc; arg++) {
    // Just look at the first character of each.
    switch(argv[arg][0]) {
      case '\xe2': // UTF-8, have to look farther
        // U+2010 through U+2015 are the most likely
        if (argv[arg][1] != '\x80'
            || argv[arg][2] < '\x90'
            || argv[arg][2] > '\x95')
          break;
      case '\x96': // Windows 12** en dash
      case '\x97': // Windows 12** em dash
        fatal("Unparseable option (dash, not '-') in argument %d", arg);
      default:
        break;
    }
  }

  /* OK, lets parse these args! */
  optind = 1; /* so it can be called multiple times */
  while ((arg = getopt_long_only(argc, argv, kmap_short_options, long_options, &option_index)) != EOF) {
    switch (arg) {
    case 0:
      if (strcmp(long_options[option_index].name, "help-data") == 0) {
        print_data_help();
        exit(info_output_status(stdout, "help"));
      }
#ifndef NOLUA
      if (strcmp(long_options[option_index].name, "script") == 0) {
        o.script = true;
        o.chooseScripts(optarg);
      } else if (strcmp(long_options[option_index].name, "script-args") == 0) {
        o.scriptargs = strdup(optarg);
      } else if (strcmp(long_options[option_index].name, "script-args-file") == 0) {
        o.scriptargsfile = strdup(optarg);
      } else if (strcmp(long_options[option_index].name, "script-trace") == 0) {
        o.scripttrace = true;
      } else if (strcmp(long_options[option_index].name, "script-updatedb") == 0) {
        o.scriptupdatedb = true;
      } else if (strcmp(long_options[option_index].name, "script-help") == 0) {
        o.scripthelp = true;
        o.chooseScripts(optarg);
      } else if (strcmp(long_options[option_index].name, "script-timeout") == 0) {
        d = tval2secs(optarg);
        if (d < 0 || d > LONG_MAX)
          fatal("Bogus --script-timeout argument specified");
        delayed_options.pre_scripttimeout = d;
      } else
#endif
        if (strcmp(long_options[option_index].name, "max-os-tries") == 0) {
          l = atoi(optarg);
          if (l < 1 || l > 50)
            fatal("Bogus --max-os-tries argument specified, must be between 1 and 50 (inclusive)");
          o.setMaxOSTries(l);
        } else if (strcmp(long_options[option_index].name, "max-rtt-timeout") == 0) {
          l = tval2msecs(optarg);
          if (l < 5)
            fatal("Bogus --max-rtt-timeout argument specified, must be at least 5ms");
          if (l >= 50 * 1000 && tval_unit(optarg) == NULL)
            fatal("Since April 2010, the default unit for --max-rtt-timeout is seconds, so your time of \"%s\" is %g seconds. Use \"%sms\" for %g milliseconds.", optarg, l / 1000.0, optarg, l / 1000.0);
          if (l < 20)
            error("WARNING: You specified a round-trip time timeout (%ld ms) that is EXTRAORDINARILY SMALL.  Accuracy may suffer.", l);
          delayed_options.pre_max_rtt_timeout = l;
        } else if (strcmp(long_options[option_index].name, "min-rtt-timeout") == 0) {
          l = tval2msecs(optarg);
          if (l < 0)
            fatal("Bogus --min-rtt-timeout argument specified");
          if (l >= 50 * 1000 && tval_unit(optarg) == NULL)
            fatal("Since April 2010, the default unit for --min-rtt-timeout is seconds, so your time of \"%s\" is %g seconds. Use \"%sms\" for %g milliseconds.", optarg, l / 1000.0, optarg, l / 1000.0);
          delayed_options.pre_min_rtt_timeout = l;
        } else if (strcmp(long_options[option_index].name, "initial-rtt-timeout") == 0) {
          l = tval2msecs(optarg);
          if (l <= 0)
            fatal("Bogus --initial-rtt-timeout argument specified.  Must be positive");
          if (l >= 50 * 1000 && tval_unit(optarg) == NULL)
            fatal("Since April 2010, the default unit for --initial-rtt-timeout is seconds, so your time of \"%s\" is %g seconds. Use \"%sms\" for %g milliseconds.", optarg, l / 1000.0, optarg, l / 1000.0);
          delayed_options.pre_init_rtt_timeout = l;
        } else if (strcmp(long_options[option_index].name, "excludefile") == 0) {
          delayed_options.exclude_file = strdup(optarg);
        } else if (strcmp(long_options[option_index].name, "exclude") == 0) {
          delayed_options.exclude_spec = strdup(optarg);
        } else if (strcmp(long_options[option_index].name, "max-hostgroup") == 0) {
          o.setMaxHostGroupSz(atoi(optarg));
        } else if (strcmp(long_options[option_index].name, "min-hostgroup") == 0) {
          o.setMinHostGroupSz(atoi(optarg));
          if (atoi(optarg) > 100)
            error("Warning: You specified a highly aggressive --min-hostgroup.");
        } else if (strcmp(long_options[option_index].name, "open") == 0) {
          o.setOpenOnly(true);
          // If they only want open, don't spend extra time (potentially) distinguishing closed from filtered.
          o.defeat_rst_ratelimit = true;
        } else if (strcmp(long_options[option_index].name, "scanflags") == 0) {
          delayed_options.raw_scan_options = true;
          o.scanflags = parse_scanflags(optarg);
          if (o.scanflags < 0) {
            fatal("--scanflags option must be a number between 0 and 255 (inclusive) or a string like \"URGPSHFIN\".");
          }
        } else if (strcmp(long_options[option_index].name, "iflist") == 0) {
          delayed_options.iflist = true;
        } else if (strcmp(long_options[option_index].name, "nogcc") == 0) {
          o.nogcc = true;
        } else if (strcmp(long_options[option_index].name, "release-memory") == 0) {
          o.release_memory = true;
        } else if (strcmp(long_options[option_index].name, "min-parallelism") == 0) {
          o.min_parallelism = atoi(optarg);
          if (o.min_parallelism < 1)
            fatal("Argument to --min-parallelism must be at least 1!");
          if (o.min_parallelism > 100) {
            error("Warning: Your --min-parallelism option is pretty high!  This can hurt reliability.");
          }
        } else if (strcmp(long_options[option_index].name, "host-timeout") == 0) {
          l = tval2msecs(optarg);
          if (l < 0)
            fatal("Bogus --host-timeout argument specified");
          // if (l == 0) this is the default "no timeout" value, overriding timing template
          if (l >= 10000 * 1000 && tval_unit(optarg) == NULL)
            fatal("Since April 2010, the default unit for --host-timeout is seconds, so your time of \"%s\" is %.1f hours. If this is what you want, use \"%ss\".", optarg, l / 1000.0 / 60 / 60, optarg);
          delayed_options.pre_host_timeout = l;
        } else if (strcmp(long_options[option_index].name, "ttl") == 0) {
          delayed_options.raw_scan_options = true;
          o.ttl = atoi(optarg);
          if (o.ttl < 0 || o.ttl > 255) {
            fatal("ttl option must be a number between 0 and 255 (inclusive)");
          }
        } else if (strcmp(long_options[option_index].name, "datadir") == 0) {
          o.datadir = strdup(optarg);
        } else if (strcmp(long_options[option_index].name, "servicedb") == 0) {
          o.requested_data_files["kmap-services"] = optarg;
          o.fastscan = true;
        } else if (strcmp(long_options[option_index].name, "versiondb") == 0) {
          o.requested_data_files["kmap-service-probes"] = optarg;
        } else if (strcmp(long_options[option_index].name, "append-output") == 0) {
          o.append_output = true;
        } else if (strcmp(long_options[option_index].name, "noninteractive") == 0) {
          o.noninteractive = true;
        } else if (strcmp(long_options[option_index].name, "spoof-mac") == 0) {
          /* I need to deal with this later, once I'm sure that I have output
             files set up, --datadir, etc. */
          delayed_options.spoofmac = optarg;
          delayed_options.raw_scan_options = true;
        } else if (strcmp(long_options[option_index].name, "allports") == 0) {
          o.override_excludeports = true;
        } else if (strcmp(long_options[option_index].name, "version-intensity") == 0) {
          o.version_intensity = atoi(optarg);
          if (o.version_intensity < 0 || o.version_intensity > 9)
            fatal("version-intensity must be between 0 and 9");
        } else if (strcmp(long_options[option_index].name, "version-light") == 0) {
          o.version_intensity = 2;
        } else if (strcmp(long_options[option_index].name, "version-all") == 0) {
          o.version_intensity = 9;
        } else if (strcmp(long_options[option_index].name, "scan-delay") == 0) {
          l = tval2msecs(optarg);
          if (l < 0)
            fatal("Bogus --scan-delay argument specified.");
          // if (l == 0) this is the default "no delay" value, overriding timing template
          if (l >= 100 * 1000 && tval_unit(optarg) == NULL)
            fatal("Since April 2010, the default unit for --scan-delay is seconds, so your time of \"%s\" is %.1f minutes. Use \"%sms\" for %g milliseconds.", optarg, l / 1000.0 / 60, optarg, l / 1000.0);
          delayed_options.pre_scan_delay = l;
        } else if (strcmp(long_options[option_index].name, "defeat-rst-ratelimit") == 0) {
          o.defeat_rst_ratelimit = true;
        } else if (strcmp(long_options[option_index].name, "defeat-icmp-ratelimit") == 0) {
          o.defeat_icmp_ratelimit = true;
        } else if (strcmp(long_options[option_index].name, "max-scan-delay") == 0) {
          l = tval2msecs(optarg);
          if (l < 0)
            fatal("Bogus --max-scan-delay argument specified.");
          if (l >= 100 * 1000 && tval_unit(optarg) == NULL)
            fatal("Since April 2010, the default unit for --max-scan-delay is seconds, so your time of \"%s\" is %.1f minutes. If this is what you want, use \"%ss\".", optarg, l / 1000.0 / 60, optarg);
          delayed_options.pre_max_scan_delay = l;
        } else if (strcmp(long_options[option_index].name, "max-retries") == 0) {
          delayed_options.pre_max_retries = atoi(optarg);
          if (delayed_options.pre_max_retries < 0)
            fatal("max-retries must be positive");
        } else if (strcmp(long_options[option_index].name, "randomize-hosts") == 0
                   || strcmp(long_options[option_index].name, "rH") == 0) {
          o.randomize_hosts = true;
          o.ping_group_sz = PING_GROUP_SZ * 4;
        } else if (strcmp(long_options[option_index].name, "nsock-engine") == 0) {
          if (nsock_set_default_engine(optarg) < 0)
            fatal("Unknown or non-available engine: %s", optarg);
        } else if ((strcmp(long_options[option_index].name, "proxies") == 0) || (strcmp(long_options[option_index].name, "proxy") == 0)) {
          if (nsock_proxychain_new(optarg, &o.proxy_chain, NULL) < 0)
            fatal("Invalid proxy chain specification");
        } else if (strcmp(long_options[option_index].name, "discovery-ignore-rst") == 0) {
            o.discovery_ignore_rst = true;
        } else if (strcmp(long_options[option_index].name, "osscan-limit")  == 0) {
          o.osscan_limit = true;
        } else if (strcmp(long_options[option_index].name, "osscan-guess")  == 0
                   || strcmp(long_options[option_index].name, "fuzzy") == 0) {
          o.osscan_guess = true;
        } else if (strcmp(long_options[option_index].name, "packet-trace") == 0) {
          o.setPacketTrace(true);
#ifndef NOLUA
          o.scripttrace = true;
#endif
        } else if (strcmp(long_options[option_index].name, "version-trace") == 0) {
          o.setVersionTrace(true);
          o.debugging++;
        } else if (strcmp(long_options[option_index].name, "data") == 0) {
          delayed_options.raw_scan_options = true;
          if (o.extra_payload)
            fatal("Can't use the --data option(s) multiple times, or together.");
          u8 *tempbuff=NULL;
          size_t len=0;
          if( (tempbuff=parse_hex_string(optarg, &len))==NULL)
            fatal("Invalid hex string specified");
          else {
            o.extra_payload_length = len;
            o.extra_payload = (char *) safe_malloc(o.extra_payload_length);
            memcpy(o.extra_payload, tempbuff, len);
          }
          if (o.extra_payload_length > 1400) /* 1500 - IP with opts - TCP with opts. */
            error("WARNING: Payloads bigger than 1400 bytes may not be sent successfully.");
        } else if (strcmp(long_options[option_index].name, "data-string") == 0) {
          delayed_options.raw_scan_options = true;
          if (o.extra_payload)
            fatal("Can't use the --data option(s) multiple times, or together.");
          o.extra_payload_length = strlen(optarg);
          if (o.extra_payload_length < 0 || o.extra_payload_length > MAX_PAYLOAD_ALLOWED)
            fatal("string length must be between 0 and %d", MAX_PAYLOAD_ALLOWED);
          if (o.extra_payload_length > 1400) /* 1500 - IP with opts - TCP with opts. */
            error("WARNING: Payloads bigger than 1400 bytes may not be sent successfully.");
          o.extra_payload = strdup(optarg);
        } else if (strcmp(long_options[option_index].name, "data-length") == 0) {
          delayed_options.raw_scan_options = true;
          if (o.extra_payload)
            fatal("Can't use the --data option(s) multiple times, or together.");
          o.extra_payload_length = (int)strtol(optarg, NULL, 10);
          if (o.extra_payload_length < 0 || o.extra_payload_length > MAX_PAYLOAD_ALLOWED)
            fatal("data-length must be between 0 and %d", MAX_PAYLOAD_ALLOWED);
          if (o.extra_payload_length > 1400) /* 1500 - IP with opts - TCP with opts. */
            error("WARNING: Payloads bigger than 1400 bytes may not be sent successfully.");
          o.extra_payload = (char *) safe_malloc(MAX(o.extra_payload_length, 1));
          get_random_bytes(o.extra_payload, o.extra_payload_length);
        } else if (strcmp(long_options[option_index].name, "send-eth") == 0) {
          o.sendpref = PACKET_SEND_ETH_STRONG;
        } else if (strcmp(long_options[option_index].name, "send-ip") == 0) {
          o.sendpref = PACKET_SEND_IP_STRONG;
        } else if (strcmp(long_options[option_index].name, "stylesheet") == 0) {
          o.setXSLStyleSheet(optarg);
        } else if (strcmp(long_options[option_index].name, "no-stylesheet") == 0) {
          o.setXSLStyleSheet(NULL);
        } else if (strcmp(long_options[option_index].name, "system-dns") == 0) {
          o.mass_dns = false;
        } else if (strcmp(long_options[option_index].name, "dns-servers") == 0) {
          o.dns_servers = strdup(optarg);
        } else if (strcmp(long_options[option_index].name, "resolve-all") == 0) {
          o.resolve_all = true;
        } else if (strcmp(long_options[option_index].name, "unique") == 0) {
          o.unique = true;
        } else if (strcmp(long_options[option_index].name, "log-errors") == 0) {
          /*Kmap Log errors is deprecated and is now always enabled by default.
          This option is left in so as to not break anybody's scanning scripts.
          However it does nothing*/
        } else if (strcmp(long_options[option_index].name, "deprecated-xml-osclass") == 0) {
          o.deprecated_xml_osclass = true;
        } else if (strcmp(long_options[option_index].name, (char*)k) == 0) {
          log_write(LOG_STDOUT, "%s", (char*)(k+3));
          delayed_options.advanced = true;
        } else if (strcmp(long_options[option_index].name, "webxml") == 0) {
          o.setXSLStyleSheet("https://github.com/YurilLAB/Kmap/docs/kmap.xsl");
        } else if (strcmp(long_options[option_index].name, "oN") == 0) {
          test_file_name(optarg, long_options[option_index].name);
          delayed_options.normalfilename.reset(logfilename(optarg, &local_time));
        } else if (strcmp(long_options[option_index].name, "oG") == 0
                   || strcmp(long_options[option_index].name, "oM") == 0) {
          test_file_name(optarg, long_options[option_index].name);
          delayed_options.machinefilename.reset(logfilename(optarg, &local_time));
          if (long_options[option_index].name[1] == 'M')
            delayed_options.warn_deprecated("oM", "oG");
        } else if (strcmp(long_options[option_index].name, "oS") == 0) {
          test_file_name(optarg, long_options[option_index].name);
          delayed_options.kiddiefilename.reset(logfilename(optarg, &local_time));
        } else if (strcmp(long_options[option_index].name, "oH") == 0) {
          fatal("HTML output is not directly supported, though Kmap includes an XSL for transforming XML output into HTML.  See the man page.");
        } else if (strcmp(long_options[option_index].name, "oX") == 0) {
          test_file_name(optarg, long_options[option_index].name);
          delayed_options.xmlfilename.reset(logfilename(optarg, &local_time));
        } else if (strcmp(long_options[option_index].name, "oJ") == 0) {
          test_file_name(optarg, long_options[option_index].name);
          delayed_options.jsonfilename.reset(logfilename(optarg, &local_time));
        } else if (strcmp(long_options[option_index].name, "oA") == 0) {
          test_file_name(optarg, long_options[option_index].name);
          delayed_options::Filename base(logfilename(optarg, &local_time));
          auto with_suffix = [&](const char *suffix) {
            const std::string path = std::string(base.get()) + suffix;
            return mkstr(path.data(), path.data() + path.size());
          };
          delayed_options.normalfilename.reset(with_suffix(".kmap"));
          delayed_options.machinefilename.reset(with_suffix(".gkmap"));
          delayed_options.xmlfilename.reset(with_suffix(".xml"));
        } else if (strcmp(long_options[option_index].name, "color") == 0) {
          Color::Mode cmode;
          if (!Color::parse_mode(optarg, cmode))
            fatal("Invalid --color value '%s'. Use: always, never, or auto", optarg);
          Color::set_mode(cmode);
        } else if (parse_kmap_option(long_options[option_index].name, optarg,
                                     optind > 0 && optarg == argv[optind - 1])) {
          /* Handled by parse_kmap_option() -- Kmap-specific options
             extracted to avoid MSVC C1061 "blocks nested too deeply" */
        } else if (strcmp(long_options[option_index].name, "thc") == 0) {
          log_write(LOG_STDOUT, "!!Greets to Van Hauser, Plasmoid, Skyper and the rest of THC!!\n");
          exit(0);
        } else if (strcmp(long_options[option_index].name, "badsum") == 0) {
          delayed_options.raw_scan_options = true;
          o.badsum = true;
        } else if (strcmp(long_options[option_index].name, "iL") == 0) {
          if (o.inputfd) {
            fatal("Only one input filename allowed");
          }
          if (!strcmp(optarg, "-")) {
            o.inputfd = stdin;
          } else {
            o.inputfd = fopen(optarg, "r");
            if (!o.inputfd) {
              pfatal("Failed to open input file %s for reading", optarg);
            }
          }
        } else if (strcmp(long_options[option_index].name, "iR") == 0) {
          o.generate_random_ips = true;
          o.max_ips_to_scan = strtoul(optarg, &endptr, 10);
          if (*endptr != '\0') {
            fatal("ERROR: -iR argument must be the maximum number of random IPs you wish to scan (use 0 for unlimited)");
          }
        } else if (strcmp(long_options[option_index].name, "sI") == 0) {
          o.idlescan = 1;
          o.idleProxy = strdup(optarg);
          if (strlen(o.idleProxy) > FQDN_LEN) {
            fatal("ERROR: -sI argument must be less than %d characters", FQDN_LEN);
          }
        } else if (strcmp(long_options[option_index].name, "vv") == 0) {
          /* Compatibility hack ... ugly */
          o.verbose += 2;
          if (o.verbose > 10) o.verbose = 10;
        } else if (strcmp(long_options[option_index].name, "ff") == 0) {
          delayed_options.raw_scan_options = true;
          o.fragscan += 16;
        } else if (strcmp(long_options[option_index].name, "privileged") == 0) {
          o.isr00t = 1;
        } else if (strcmp(long_options[option_index].name, "unprivileged") == 0) {
          o.isr00t = 0;
        } else if (strcmp(long_options[option_index].name, "mtu") == 0) {
          delayed_options.raw_scan_options = true;
          o.fragscan = atoi(optarg);
          if (o.fragscan <= 0 || o.fragscan % 8 != 0)
            fatal("Data payload MTU must be >0 and multiple of 8");
        } else if (strcmp(long_options[option_index].name, "port-ratio") == 0) {
          char *ptr;
          o.topportlevel = strtod(optarg, &ptr);
          if (!ptr || o.topportlevel < 0 || o.topportlevel >= 1)
            fatal("--port-ratio should be between [0 and 1)");
        } else if (strcmp(long_options[option_index].name, "exclude-ports") == 0) {
          if (o.exclude_portlist)
            fatal("Only 1 --exclude-ports option allowed, separate multiple ranges with commas.");
          o.exclude_portlist = strdup(optarg);
        } else if (strcmp(long_options[option_index].name, "top-ports") == 0) {
          char *ptr;
          o.topportlevel = strtod(optarg, &ptr);
          if (!ptr || o.topportlevel < 1 || ((double)((int)o.topportlevel)) != o.topportlevel)
            fatal("--top-ports should be an integer 1 or greater");
        } else if (strcmp(long_options[option_index].name, "ip-options") == 0) {
          delayed_options.raw_scan_options = true;
          o.ipoptions    = (u8*) safe_malloc(4 * 10 + 1);
          if ((o.ipoptionslen = parse_ip_options(optarg, o.ipoptions, 4 * 10 + 1, &o.ipopt_firsthop, &o.ipopt_lasthop, errstr, sizeof(errstr))) == OP_FAILURE)
            fatal("%s", errstr);
          if (o.ipoptionslen > 4 * 10)
            fatal("Ip options can't be more than 40 bytes long");
          if (o.ipoptionslen % 4 != 0)
            fatal("Ip options must be multiple of 4 (read length is %i bytes)", o.ipoptionslen);
        } else if (strcmp(long_options[option_index].name, "traceroute") == 0) {
          o.traceroute = true;
        } else if (strcmp(long_options[option_index].name, "reason") == 0) {
          o.reason = true;
        } else if (strcmp(long_options[option_index].name, "min-rate") == 0) {
          if (sscanf(optarg, "%f", &o.min_packet_send_rate) != 1 || o.min_packet_send_rate <= 0.0)
            fatal("Argument to --min-rate must be a positive floating-point number");
        } else if (strcmp(long_options[option_index].name, "max-rate") == 0) {
          if (sscanf(optarg, "%f", &o.max_packet_send_rate) != 1 || o.max_packet_send_rate <= 0.0)
            fatal("Argument to --max-rate must be a positive floating-point number");
        } else if (strcmp(long_options[option_index].name, "adler32") == 0) {
          o.adler32 = true;
        } else if (strcmp(long_options[option_index].name, "stats-every") == 0) {
          d = tval2secs(optarg);
          if (d < 0 || d > LONG_MAX)
            fatal("Bogus --stats-every argument specified");
          o.stats_interval = d;
        } else if (strcmp(long_options[option_index].name, "disable-arp-ping") == 0) {
          o.implicitARPPing = false;
        } else if (strcmp(long_options[option_index].name, "route-dst") == 0) {
          /* The --route-dst debugging option: push these on a list to be
             resolved later after options like -6 and -S have been parsed. */
          route_dst_hosts.push_back(optarg);
        } else if (strcmp(long_options[option_index].name, "resume") == 0) {
          fatal("Cannot use --resume with other options. Usage: kmap --resume <filename>");
        } else {
          fatal("Unknown long option (%s) given@#!$#$", long_options[option_index].name);
        }
      break;
    case '4':
      /* This is basically useless for now, but serves as a placeholder to
       * ensure that -4 is a valid option */
      if (delayed_options.af == AF_INET6) {
        fatal("Cannot use both -4 and -6 in one scan.");
      }
      delayed_options.af = AF_INET;
      break;
    case '6':
#if !HAVE_IPV6
      fatal("I am afraid IPv6 is not available because your host doesn't support it or you chose to compile Kmap w/o IPv6 support.");
#else
      if (delayed_options.af == AF_INET) {
        fatal("Cannot use both -4 and -6 in one scan.");
      }
      delayed_options.af = AF_INET6;
#endif /* !HAVE_IPV6 */
      break;
    case 'A':
      delayed_options.advanced = true;
      break;
    case 'b':
      o.bouncescan++;
      if (parse_bounce_argument(&ftp, optarg) < 0) {
        fatal("Your argument to -b is b0rked. Use the normal url style:  user:pass@server:port or just use server and use default anon login\n  Use -h for help");
      }
      break;
    case 'D':
      delayed_options.raw_scan_options = true;
      delayed_options.decoy_arguments = optarg;
      break;
    case 'd':
      if (optarg && isdigit(optarg[0])) {
        int i = atoi(optarg);
        o.debugging = o.verbose = box(0, 10, i);
      } else {
        const char *p;
        if (o.debugging < 10) o.debugging++;
        if (o.verbose < 10) o.verbose++;
        for (p = optarg != NULL ? optarg : ""; *p == 'd'; p++) {
          if (o.debugging < 10) o.debugging++;
          if (o.verbose < 10) o.verbose++;
        }
        if (*p != '\0')
          fatal("Invalid argument to -d: \"%s\".", optarg);
      }
      o.reason = true;
      break;
    case 'e':
      Strncpy(o.device, optarg, sizeof(o.device));
      break;
    case 'F':
      o.fastscan = true;
      break;
    case 'f':
      delayed_options.raw_scan_options = true;
      o.fragscan += 8;
      break;
    case 'g':
      delayed_options.raw_scan_options = true;
      o.magic_port = atoi(optarg);
      o.magic_port_set = true;
      if (o.magic_port == 0)
        error("WARNING: a source port of zero may not work on all systems.");
      break;
    case 'h':
      printusage();
      exit(info_output_status(stdout, "help"));
      break;
    case '?':
      error("See the output of kmap -h for a summary of options.");
      exit(-1);
      break;
    case 'I':
      error("WARNING: identscan (-I) no longer supported.  Ignoring -I");
      break;
      // o.identscan++; break;
    case 'i':
      delayed_options.warn_deprecated("i", "iL");
      if (o.inputfd) {
        fatal("Only one input filename allowed");
      }
      if (!strcmp(optarg, "-")) {
        o.inputfd = stdin;
      } else {
        o.inputfd = fopen(optarg, "r");
        if (!o.inputfd) {
          pfatal("Failed to open input file %s for reading", optarg);
        }
      }
      break;
    case 'M':
      delayed_options.pre_max_parallelism = atoi(optarg);
      if (delayed_options.pre_max_parallelism < 1)
        fatal("Argument to -M must be at least 1!");
      if (delayed_options.pre_max_parallelism > 900)
        error("Warning: Your max-parallelism (-M) option is extraordinarily high, which can hurt reliability");
      break;
    case 'm':
      delayed_options.warn_deprecated("m", "oG");
      test_file_name(optarg, "oG");
      delayed_options.machinefilename.reset(logfilename(optarg, &local_time));
      break;
    case 'n':
      o.noresolve = true;
      break;
    case 'O':
      if (!optarg || *optarg == '2')
        o.osscan = true;
      else if (*optarg == '1')
        fatal("First-generation OS detection (-O1) is no longer supported. Use -O instead.");
      else
        fatal("Unknown argument to -O.");
      break;
    case 'o':
      delayed_options.warn_deprecated("o", "oN");
      test_file_name(optarg, "o");
      delayed_options.normalfilename.reset(logfilename(optarg, &local_time));
      break;
    case 'P':
      if (!optarg || *optarg == '\0') {
          delayed_options.warn_deprecated("P", "PE");
          o.pingtype |= PINGTYPE_ICMP_PING;
      }
      else {
        char buf[4] = "P\0";
        buf[1] = *optarg;
        if (*(optarg + 1) != '\0' && NULL == strchr("STAUYBO", *optarg)) {
          fatal("Unknown -P option -P%s.", optarg);
        }
        switch (*optarg) {
          case 'I':
            delayed_options.warn_deprecated(buf, "PE");
          case 'E':
            o.pingtype |= PINGTYPE_ICMP_PING;
            break;

          case 'M':
            o.pingtype |= PINGTYPE_ICMP_MASK;
            break;
          case 'P':
            o.pingtype |= PINGTYPE_ICMP_TS;
            break;

          case '0':
          case 'N':
          case 'D':
            delayed_options.warn_deprecated(buf, "Pn");
          case 'n':
            if (o.verbose > 0)
              error("Host discovery disabled (-Pn). All addresses will be marked 'up' and scan times may be slower.");
            o.pingtype |= PINGTYPE_NONE;
            break;

          case 'R':
            if (o.verbose > 0)
              error("The -PR option is deprecated. ARP scan is always done when possible.");
            break;
          case 'S':
            if (ports.syn_ping_count > 0)
              fatal("Only one -PS option is allowed. Combine port ranges with commas.");
            o.pingtype |= (PINGTYPE_TCP | PINGTYPE_TCP_USE_SYN);
            if (*(optarg + 1) != '\0') {
              getpts_simple(optarg + 1, SCAN_TCP_PORT, &ports.syn_ping_ports, &ports.syn_ping_count);
              if (ports.syn_ping_count <= 0)
                fatal("Bogus argument to -PS: %s", optarg + 1);
            } else {
              getpts_simple(DEFAULT_TCP_PROBE_PORT_SPEC, SCAN_TCP_PORT, &ports.syn_ping_ports, &ports.syn_ping_count);
              assert(ports.syn_ping_count > 0);
            }
            break;

          case 'T':
            delayed_options.warn_deprecated(buf, "PA");
          case 'A':
            if (ports.ack_ping_count > 0)
              fatal("Only one -PA or -PB option is allowed. Combine port ranges with commas.");
            /* validate_scan_lists takes case of changing this to
               to SYN if not root or if IPv6. */
            o.pingtype |= (PINGTYPE_TCP | PINGTYPE_TCP_USE_ACK);
            if (*(optarg + 1) != '\0') {
              getpts_simple(optarg + 1, SCAN_TCP_PORT, &ports.ack_ping_ports, &ports.ack_ping_count);
              if (ports.ack_ping_count <= 0)
                fatal("Bogus argument to -PA: %s", optarg + 1);
            } else {
              getpts_simple(DEFAULT_TCP_PROBE_PORT_SPEC, SCAN_TCP_PORT, &ports.ack_ping_ports, &ports.ack_ping_count);
              assert(ports.ack_ping_count > 0);
            }
            break;
          case 'U':
            if (ports.udp_ping_count > 0)
              fatal("Only one -PU option is allowed. Combine port ranges with commas.");
            o.pingtype |= (PINGTYPE_UDP);
            if (*(optarg + 1) != '\0') {
              getpts_simple(optarg + 1, SCAN_UDP_PORT, &ports.udp_ping_ports, &ports.udp_ping_count);
              if (ports.udp_ping_count <= 0)
                fatal("Bogus argument to -PU: %s", optarg + 1);
            } else {
              getpts_simple(DEFAULT_UDP_PROBE_PORT_SPEC, SCAN_UDP_PORT, &ports.udp_ping_ports, &ports.udp_ping_count);
              assert(ports.udp_ping_count > 0);
            }
            break;
          case 'Y':
            if (ports.sctp_ping_count > 0)
              fatal("Only one -PY option is allowed. Combine port ranges with commas.");
            o.pingtype |= (PINGTYPE_SCTP_INIT);
            if (*(optarg + 1) != '\0') {
              getpts_simple(optarg + 1, SCAN_SCTP_PORT, &ports.sctp_ping_ports, &ports.sctp_ping_count);
              if (ports.sctp_ping_count <= 0)
                fatal("Bogus argument to -PY: %s", optarg + 1);
            } else {
              getpts_simple(DEFAULT_SCTP_PROBE_PORT_SPEC, SCAN_SCTP_PORT, &ports.sctp_ping_ports, &ports.sctp_ping_count);
              assert(ports.sctp_ping_count > 0);
            }
            break;
          case 'B':
            if (ports.ack_ping_count > 0)
              fatal("Only one -PA or -PB option is allowed. Combine port ranges with commas.");
            o.pingtype = DEFAULT_IPV4_PING_TYPES;
            if (*(optarg + 1) != '\0') {
              getpts_simple(optarg + 1, SCAN_TCP_PORT, &ports.ack_ping_ports, &ports.ack_ping_count);
              if (ports.ack_ping_count <= 0)
                fatal("Bogus argument to -PB: %s", optarg + 1);
            } else {
              getpts_simple(DEFAULT_TCP_PROBE_PORT_SPEC, SCAN_TCP_PORT, &ports.ack_ping_ports, &ports.ack_ping_count);
              assert(ports.ack_ping_count > 0);
            }
            break;
          case 'O':
            if (ports.proto_ping_count > 0)
              fatal("Only one -PO option is allowed. Combine protocol ranges with commas.");
            o.pingtype |= PINGTYPE_PROTO;
            if (*(optarg + 1) != '\0') {
              getpts_simple(optarg + 1, SCAN_PROTOCOLS, &ports.proto_ping_ports, &ports.proto_ping_count);
              if (ports.proto_ping_count <= 0)
                fatal("Bogus argument to -PO: %s", optarg + 1);
            } else {
              getpts_simple(DEFAULT_PROTO_PROBE_PORT_SPEC, SCAN_PROTOCOLS, &ports.proto_ping_ports, &ports.proto_ping_count);
              assert(ports.proto_ping_count > 0);
            }
            break;
          default:
            fatal("Illegal Argument to -P, use -Pn, -PE, -PS, -PA, -PP, -PM, -PU, -PY, or -PO");
            break;
        }
      }
      break;
    case 'p':
      if (o.portlist)
        fatal("Only 1 -p option allowed, separate multiple ranges with commas.");
      o.portlist = strdup(optarg);
      break;
    case 'R':
      o.always_resolve = true;
      break;
    case 'r':
      o.randomize_ports = false;
      break;
    case 'S':
      if (o.spoofsource)
        fatal("You can only use the source option once!  Use -D <decoy1> -D <decoy2> etc. for decoys\n");
      delayed_options.spoofSource = strdup(optarg);
      delayed_options.raw_scan_options = true;
      o.spoofsource = true;
      break;
    case 's':
      if (!optarg || !*optarg) {
        printusage();
        error("An option is required for -s, most common are -sT (tcp scan), -sS (SYN scan), -sF (FIN scan), -sU (UDP scan) and -sn (Ping scan)");
        exit(-1);
      }
      p = optarg;
      while (*p) {
        switch (*p) {
        case 'P':
          delayed_options.warn_deprecated("sP", "sn");
        case 'n':
          o.noportscan = true;
          break;
        case 'A':
          o.ackscan = true;
          break;
        case 'B':
          fatal("No scan type 'B', did you mean bounce scan (-b)?");
          break;
#ifndef NOLUA
        case 'C':
          o.script = true;
          break;
#endif
        case 'F':
          o.finscan = 1;
          break;
        case 'L':
          o.listscan = true;
          o.noportscan = true;
          o.pingtype |= PINGTYPE_NONE;
          break;
        case 'M':
          o.maimonscan = 1;
          break;
        case 'N':
          o.nullscan = 1;
          break;
        case 'O':
          o.ipprotscan = 1;
          break;
          /* Alias for -sV since March 2011. */
        case 'R':
          o.servicescan = true;
          delayed_options.warn_deprecated("sR", "sV");
          error("WARNING: -sR is now an alias for -sV and activates version detection as well as RPC scan.");
          break;
        case 'S':
          o.synscan = 1;
          break;
        case 'T':
          o.connectscan = 1;
          break;
        case 'U':
          o.udpscan++;
          break;
        case 'V':
          o.servicescan = true;
          break;
        case 'W':
          o.windowscan = 1;
          break;
        case 'X':
          o.xmasscan++;
          break;
        case 'Y':
          o.sctpinitscan = 1;
          break;
        case 'Z':
          o.sctpcookieechoscan = 1;
          break;
        default:
          printusage();
          error("Scantype %c not supported\n", *p);
          exit(-1);
          break;
        }
        p++;
      }
      break;
    case 'T':
      p=optarg+1;*p=*p>'5'?*p:*(p-1)!=*p?'\0':*(p-1)='\0'==(*p-'1')?(error("%s",(char*)(k+8)),'5'):*p;
      if (*optarg == '0' || (strcasecmp(optarg, "Paranoid") == 0)) {
        o.timing_level = 0;
        o.max_parallelism = 1;
        o.scan_delay = 300000; // 5 minutes
        o.setInitialRttTimeout(300000); // 5 minutes, also sets max-rtt-timeout
      } else if (*optarg == '1' || (strcasecmp(optarg, "Sneaky") == 0)) {
        o.timing_level = 1;
        o.max_parallelism = 1;
        o.scan_delay = 15000; // 15 seconds
        o.setInitialRttTimeout(15000); // 15 seconds, also sets max-rtt-timeout
      } else if (*optarg == '2' || (strcasecmp(optarg, "Polite") == 0)) {
        o.timing_level = 2;
        o.max_parallelism = 1;
        o.scan_delay = 400;
      } else if (*optarg == '3' || (strcasecmp(optarg, "Normal") == 0)) {
        // Default timing, see KmapOps.cc
      } else if (*optarg == '4' || (strcasecmp(optarg, "Aggressive") == 0)) {
        o.timing_level = 4;
        o.setMinRttTimeout(100);
        o.setMaxRttTimeout(1250);
        o.setInitialRttTimeout(500);
        o.setMaxTCPScanDelay(10);
        o.setMaxSCTPScanDelay(10);
        // No call to setMaxUDPScanDelay because of rate-limiting and unreliability
        o.setMaxRetransmissions(6);
      } else if (*optarg == '5' || (strcasecmp(optarg, "Insane") == 0)) {
        o.timing_level = 5;
        o.setMinRttTimeout(50);
        o.setMaxRttTimeout(300);
        o.setInitialRttTimeout(250);
        o.host_timeout = 900000; // 15 minutes
        o.setMaxTCPScanDelay(5);
        o.setMaxSCTPScanDelay(5);
        // No call to setMaxUDPScanDelay because of rate-limiting and unreliability
        o.setMaxRetransmissions(2);
#ifndef NOLUA
        o.scripttimeout = 600; // 10 minutes
#endif
      } else {
        fatal("Unknown timing mode (-T argument).  Use either \"Paranoid\", \"Sneaky\", \"Polite\", \"Normal\", \"Aggressive\", \"Insane\" or a number from 0 (Paranoid) to 5 (Insane)");
      }
      break;
    case 'V':
#ifdef WIN32
      /* For pcap_get_version, since we need to get the correct Npcap
       * DLL loaded */
      win_init();
#endif
      display_kmap_version();
      exit(info_output_status(o.kmap_stdout, "version"));
      break;
    case 'v':
      if (optarg && isdigit(optarg[0])) {
        int i = atoi(optarg);
        o.verbose = box(0, 10, i);
        if (o.verbose == 0) {
          o.kmap_stdout = fopen(DEVNULL, "w");
          if (!o.kmap_stdout)
            pfatal("Could not assign %s to stdout for writing", DEVNULL);
        }
      } else {
        const char *p;
        if (o.verbose < 10) o.verbose++;
        for (p = optarg != NULL ? optarg : ""; *p == 'v'; p++)
          if (o.verbose < 10) o.verbose++;
        if (*p != '\0')
          fatal("Invalid argument to -v: \"%s\".", optarg);
      }
      break;
    }
  }

}

void  apply_delayed_options() {
  int i;
  char tbuf[128];
  struct sockaddr_storage ss;
  size_t sslen;

  // Default IPv4
  o.setaf(delayed_options.af == AF_UNSPEC ? AF_INET : delayed_options.af);

  /* Resource-aware performance modes (--efficient / --fast): fold the
   * detected-hardware tuning into the regular per-host scan knobs (only
   * where the operator did not set them explicitly), then announce the
   * resolved profile. The custom net-scan/watchlist/enrichment pools read
   * the same profile directly at their worker-count sites. */
  if (o.perf_mode != KMAP_PERF_NORMAL) {
    kmap_perf_apply_to_scan();
    char perfbuf[256];
    kmap_perf_describe(perfbuf, sizeof(perfbuf));
    log_write(LOG_STDOUT, "Kmap %s\n", perfbuf);
  }

  if (o.verbose > 0) {
    for (std::vector<std::string>::iterator it = delayed_options.verbose_out.begin(); it != delayed_options.verbose_out.end(); ++it) {
      error("%s", it->c_str());
    }
  }
  delayed_options.verbose_out.clear();

  if (delayed_options.advanced) {
    o.servicescan = true;
#ifndef NOLUA
    o.script = true;
#endif
    if (o.isr00t) {
      o.osscan = true;
      o.traceroute = true;
    }
  }
  if (o.spoofsource) {
    int rc = resolve(delayed_options.spoofSource, 0, &ss, &sslen, o.af());
    if (rc != 0) {
      fatal("Failed to resolve/decode supposed %s source address \"%s\": %s",
        (o.af() == AF_INET) ? "IPv4" : "IPv6", delayed_options.spoofSource,
        gai_strerror(rc));
    }
    o.setSourceSockAddr(&ss, sslen);
  }
  // After the arguments are fully processed we now make any of the timing
  // tweaks the user might've specified:
  if (delayed_options.pre_max_parallelism != -1)
    o.max_parallelism = delayed_options.pre_max_parallelism;
  if (delayed_options.pre_scan_delay != -1) {
    o.scan_delay = delayed_options.pre_scan_delay;
    if (o.scan_delay > o.maxTCPScanDelay())
      o.setMaxTCPScanDelay(o.scan_delay);
    if (o.scan_delay > o.maxUDPScanDelay())
      o.setMaxUDPScanDelay(o.scan_delay);
    if (o.scan_delay > o.maxSCTPScanDelay())
      o.setMaxSCTPScanDelay(o.scan_delay);
    if (delayed_options.pre_max_parallelism != -1 || o.min_parallelism != 0)
      error("Warning: --min-parallelism and --max-parallelism are ignored with --scan-delay.");
  }
  if (delayed_options.pre_max_scan_delay != -1) {
    o.setMaxTCPScanDelay(delayed_options.pre_max_scan_delay);
    o.setMaxUDPScanDelay(delayed_options.pre_max_scan_delay);
    o.setMaxSCTPScanDelay(delayed_options.pre_max_scan_delay);
  }
  if (delayed_options.pre_init_rtt_timeout != -1)
    o.setInitialRttTimeout(delayed_options.pre_init_rtt_timeout);
  if (delayed_options.pre_min_rtt_timeout != -1)
    o.setMinRttTimeout(delayed_options.pre_min_rtt_timeout);
  if (delayed_options.pre_max_rtt_timeout != -1)
    o.setMaxRttTimeout(delayed_options.pre_max_rtt_timeout);
  if (delayed_options.pre_max_retries != -1)
    o.setMaxRetransmissions(delayed_options.pre_max_retries);
  if (delayed_options.pre_host_timeout != -1)
    o.host_timeout = delayed_options.pre_host_timeout;
#ifndef NOLUA
  if (delayed_options.pre_scripttimeout != -1)
    o.scripttimeout = delayed_options.pre_scripttimeout;
#endif


  if (o.osscan) {
    if (o.af() == AF_INET)
        o.reference_FPs = parse_fingerprint_reference_file("kmap-os-db");
    else if (o.af() == AF_INET6)
        o.os_labels_ipv6 = load_fp_matches();
  }

  // Must check and change this before validate_scan_lists
  if (o.pingtype & PINGTYPE_NONE)
    o.pingtype = PINGTYPE_NONE;

  validate_scan_lists(ports, o);
  // JSON and reports are finalized from in-memory records. They cannot
  // restore earlier hosts on resume or safely append to an existing file.
  // Reject before any output file opens, including the legacy log files.
  if (o.append_output && (delayed_options.jsonfilename || o.report_file))
    fatal("--append-output and --resume are not supported with -oJ or --report; "
          "refusing to overwrite JSON/report history. Use a fresh scan with new output paths.");
  o.ValidateOptions();

  // print ip options
  if ((o.debugging || o.packetTrace()) && o.ipoptionslen) {
    char buf[256]; // 256 > 5*40
    bintohexstr(buf, sizeof(buf), (char*) o.ipoptions, o.ipoptionslen);
    if (o.ipoptionslen >= 8)       // at least one ip address
      log_write(LOG_STDOUT, "Binary ip options to be send:\n%s", buf);
    log_write(LOG_STDOUT, "Parsed ip options to be send:\n%s\n",
              format_ip_options(o.ipoptions, o.ipoptionslen));
  }

  /* Open the log files, now that we know whether the user wants them appended
     or overwritten */
  if (delayed_options.normalfilename) {
    log_open(LOG_NORMAL, o.append_output, delayed_options.normalfilename.get());
    delayed_options.normalfilename.reset();
  }
  if (delayed_options.machinefilename) {
    log_open(LOG_MACHINE, o.append_output, delayed_options.machinefilename.get());
    delayed_options.machinefilename.reset();
  }
  if (delayed_options.kiddiefilename) {
    log_open(LOG_SKID, o.append_output, delayed_options.kiddiefilename.get());
    delayed_options.kiddiefilename.reset();
  }
  if (delayed_options.xmlfilename) {
    log_open(LOG_XML, o.append_output, delayed_options.xmlfilename.get());
    delayed_options.xmlfilename.reset();
  }
  if (delayed_options.jsonfilename) {
    o.json_output_file = delayed_options.jsonfilename.release();
    json_initialize(o.json_output_file);
  }
  if (o.yuril_export_dir) {
    yuril_export_initialize(o.yuril_export_dir);
  }
  if (o.report_file)
    report_initialize(o.report_file);

  if (o.verbose > 1)
    o.reason = true;

  // ISO 8601 date/time -- http://www.cl.cam.ac.uk/~mgk25/iso-time.html
  if (strftime(tbuf, sizeof(tbuf), "%Y-%m-%d %H:%M %z", &local_time) <= 0)
    fatal("Unable to properly format time");
  /* Keep saved report data separate from the startup banner in every format. */
  const bool catalog_stdout = (o.net_query && !o.nq_output) || (o.do_search && !o.search_output);
  const bool graph_stdout =
      (o.net_cluster && (!o.nc_output || !o.nc_output[0])) ||
      (o.entity_graph && (!o.eg_output || !o.eg_output[0]));
  const int startup_log = catalog_stdout || graph_stdout
      ? LOG_STDERR : (LOG_STDOUT | LOG_SKID);
  log_write(startup_log, "Starting %s %s ( %s ) at %s\n", KMAP_NAME, KMAP_VERSION, KMAP_URL, tbuf);
  if (o.verbose) {
    if (local_time.tm_mon == 8 && local_time.tm_mday == 1) {
      unsigned int a = (local_time.tm_year - 97)%100;
      log_write(startup_log, "Happy %d%s Birthday to Kmap, may it live to be %d!\n", local_time.tm_year - 97,(a>=11&&a<=13?"th":(a%10==1?"st":(a%10==2?"nd":(a%10==3?"rd":"th")))), local_time.tm_year + 3);
    } else if (local_time.tm_mon == 11 && local_time.tm_mday == 25) {
      log_write(startup_log, "Kmap wishes you a merry Christmas! Specify -sX for Xmas Scan (https://github.com/YurilLAB/Kmap/book/man-port-scanning-techniques.html).\n");
    }
  }

#ifndef NOLUA
  if (o.scripthelp) {
    /* Special-case open_nse for --script-help only. */
    open_nse();
    exit(0);
  }
#endif

  if (o.traceroute && !o.isr00t) {
#ifdef WIN32
    fatal("Traceroute requires Npcap, which was not detected.");
#else
    fatal("Traceroute has to be run as root");
#endif
  }
  if (o.traceroute && o.idlescan)
    fatal("Traceroute does not support idle scan");

  if ((o.noportscan) && (o.portlist || o.fastscan))
    fatal("You cannot use -F (fast scan) or -p (explicit port selection) when not doing a port scan");

  if (o.portlist && o.fastscan)
    fatal("You cannot use -F (fast scan) with -p (explicit port selection) but see --top-ports and --port-ratio to fast scan a range of ports");

  if (o.ipprotscan) {
    if (o.portlist)
      getpts(o.portlist, &ports);
    else
      getpts((char *) (o.fastscan ? "[P:0-]" : "0-"), &ports);  // Default protocols to scan
  } else if (!o.noportscan) {
    if (o.portlist) {
      for (const char *p=o.portlist; *p != '\0'; p++) {
        if (*(p+1) == ':') {
          switch(*p) {
            case 'T':
              if (!o.TCPScan()) {
                error("WARNING: Your ports include \"T:\" but you haven't specified any TCP scan type.");
              }
              break;
            case 'U':
              if (!o.UDPScan()) {
                error("WARNING: Your ports include \"U:\" but you haven't specified UDP scan with -sU.");
              }
              break;
            case 'S':
              if (!o.SCTPScan()) {
                error("WARNING: Your ports include \"S:\" but you haven't specified any SCTP scan type.");
              }
              break;
            case 'P':
              if (!o.ipprotscan) {
                error("WARNING: Your ports include \"P:\" but you haven't specified IP Protocol scan with -sO.");
              }
              break;
            default:
              break;
          }
        }
      }
    }
    gettoppts(o.topportlevel, o.portlist, &ports, o.exclude_portlist);
  }

  // Uncomment the following line to use the common lisp port spec test suite
  //printf("port spec: (%d %d %d %d)\n", ports.tcp_count, ports.udp_count, ports.sctp_count, ports.prot_count); exit(0);

#ifdef WIN32
  if (o.sendpref & PACKET_SEND_IP) {
    error("WARNING: raw IP (rather than raw ethernet) packet sending attempted on Windows. This probably won't work.  Consider --send-eth next time.");
  }
#endif
  if (delayed_options.spoofmac) {
    u8 mac_data[6];
    int pos = 0; /* Next index of mac_data to fill in */
    char tmphex[3];
    /* A zero means set it all randomly.  Anything that is all digits
       or colons is treated as a prefix, with remaining characters for
       the 6-byte MAC (if any) chosen randomly.  Otherwise, it is
       treated as a vendor string for lookup in kmap-mac-prefixes */
    if (strcmp(delayed_options.spoofmac, "0") == 0) {
      pos = 0;
    } else {
      const char *p = delayed_options.spoofmac;
      while (*p) {
        if (*p == ':')
          p++;
        if (isxdigit((int) (unsigned char) *p) && isxdigit((int) (unsigned char) * (p + 1))) {
          if (pos >= 6)
            fatal("Bogus --spoof-mac value encountered (%s) -- only up to 6 bytes permitted", delayed_options.spoofmac);
          tmphex[0] = *p;
          tmphex[1] = *(p + 1);
          tmphex[2] = '\0';
          mac_data[pos] = (u8) strtol(tmphex, NULL, 16);
          pos++;
          p += 2;
        } else break;
      }
      if (*p) {
        /* Failed to parse it as a MAC prefix -- treating as a vendor substring instead */
        if (!(pos = MACCorp2Prefix(delayed_options.spoofmac, mac_data)))
          fatal("Could not parse as a prefix nor find as a vendor substring the given --spoof-mac argument: %s.  If you are giving hex digits, there must be an even number of them.", delayed_options.spoofmac);
        /* pos is number of nibbles; convert to bytes */
        pos = (pos + 1) / 2;
      }
    }
    if (pos < 6) {
      get_random_bytes(mac_data + pos, 6 - pos);
    }
    /* Got the new MAC! */
    const char *vend = MACPrefix2Corp(mac_data);
    log_write(LOG_PLAIN,
              "Spoofing MAC address %02X:%02X:%02X:%02X:%02X:%02X (%s)\n",
              mac_data[0], mac_data[1], mac_data[2], mac_data[3], mac_data[4],
              mac_data[5], vend ? vend : "No registered vendor");
    o.setSpoofMACAddress(mac_data);

    /* If they want to spoof the MAC address, we should at least make
       some effort to actually send raw ethernet frames rather than IP
       packets (which would use the real IP */
    if (o.sendpref != PACKET_SEND_IP_STRONG)
      o.sendpref = PACKET_SEND_ETH_STRONG;
  }

  /* Warn if setuid/setgid. */
  check_setugid();

  /* Remove any ports that are in the exclusion list */
  removepts(o.exclude_portlist, &ports);

  /* Remove IPv6 extension header values, which are not protocols and cannot be scanned */
  if (o.ipprotscan && o.af() == AF_INET6) {
    int nprots = ports.prot_count;
    // https://www.iana.org/assignments/ipv6-parameters/ipv6-parameters.xhtml#extension-header
    removepts("P:0,43,44,50,51,60,135,139,140,253,254", &ports);
    nprots -= ports.prot_count;
    if (nprots > 0) {
      error("WARNING: removed %d IPv6 extension header values from protocols list.", nprots);
    }
  }

  /* By now, we've got our port lists.  Give the user a warning if no
   * ports are specified for the type of scan being requested.  Other things
   * (such as OS ident scan) might break cause no ports were specified,  but
   * we've given our warning...
   */
  if ((o.TCPScan()) && ports.tcp_count == 0)
    error("WARNING: a TCP scan type was requested, but no tcp ports were specified.  Skipping this scan type.");
  if (o.SCTPScan() && ports.sctp_count == 0)
    error("WARNING: a SCTP scan type was requested, but no sctp ports were specified.  Skipping this scan type.");
  if (o.UDPScan() && ports.udp_count == 0)
    error("WARNING: UDP scan was requested, but no udp ports were specified.  Skipping this scan type.");
  if (o.ipprotscan && ports.prot_count == 0)
    error("WARNING: protocol scan was requested, but no protocols were specified to be scanned.  Skipping this scan type.");

  if (o.pingtype & PINGTYPE_TCP && ports.syn_ping_count+ports.ack_ping_count == 0)
    error("WARNING: a TCP ping scan was requested, but after excluding requested TCP ports, none remain. Skipping this scan type.");
  if (o.pingtype & PINGTYPE_UDP && ports.udp_ping_count == 0)
    error("WARNING: a UDP ping scan was requested, but after excluding requested UDP ports, none remain. Skipping this scan type.");
  if (o.pingtype & PINGTYPE_SCTP_INIT && ports.sctp_ping_count == 0)
    error("WARNING: a SCTP ping scan was requested, but after excluding requested SCTP ports, none remain. Skipping this scan type.");
  if (o.pingtype & PINGTYPE_PROTO && ports.proto_ping_count == 0)
    error("WARNING: a IP Protocol ping scan was requested, but after excluding requested protocols, none remain. Skipping this scan type.");


  /* We need to find what interface to route through if:
   * --None have been specified AND
   * --We are root and doing tcp ping OR
   * --We are doing a raw sock scan and NOT pinging anyone */
  if (o.SourceSockAddr() && !*o.device) {
    if (ipaddr2devname(o.device, o.SourceSockAddr()) != 0) {
      fatal("Could not figure out what device to send the packet out on with the source address you gave me!  If you are trying to sp00f your scan, this is normal, just give the -e eth0 or -e ppp0 or whatever.  Otherwise you can still use -e, but I find it kind of fishy.");
    }
  }

  if (*o.device && !o.SourceSockAddr()) {
    struct sockaddr_storage tmpsock;
    memset(&tmpsock, 0, sizeof(tmpsock));
    if (devname2ipaddr(o.device, o.af(), &tmpsock) == -1) {
      fatal("I cannot figure out what source address to use for device %s, does it even exist?", o.device);
    }
    o.setSourceSockAddr(&tmpsock, sizeof(tmpsock));
  }

  if (delayed_options.exclude_file) {
    o.excludefd = fopen(delayed_options.exclude_file, "r");
    if (!o.excludefd)
      pfatal("Failed to open exclude file %s for reading", delayed_options.exclude_file);
    free(delayed_options.exclude_file);
  }
  o.exclude_spec = delayed_options.exclude_spec;

  if (delayed_options.decoy_arguments) {
    char *p = delayed_options.decoy_arguments, *q;
    do {
      q = strchr(p, ',');
      if (q)
        *q = '\0';
      if (!strcasecmp(p, "me")) {
        if (o.decoyturn != -1)
          fatal("Can only use 'ME' as a decoy once.\n");
        o.decoyturn = o.numdecoys++;
      } else if (!strcasecmp(p, "rnd") || !strncasecmp(p, "rnd:", 4)) {
        if (delayed_options.af == AF_INET6)
          fatal("Random decoys can only be used with IPv4");
        int i = 1;

        /* 'rnd:' is allowed and just gives them one */
        if (strlen(p) > 4)
          i = atoi(&p[4]);

        if (i < 1)
          fatal("Bad 'rnd' decoy \"%s\"", p);

        if (o.numdecoys + i >= MAX_DECOYS - 1)
          fatal("You are only allowed %d decoys (if you need more redefine MAX_DECOYS in kmap.h)", MAX_DECOYS);

        while (i--) {
          sockaddr_storage *ss = &o.decoys[o.numdecoys];
          memset(ss, 0, sizeof(sockaddr_storage));
          ss->ss_family = AF_INET;
          do {
            ((struct sockaddr_in *)ss)->sin_addr.s_addr = get_random_u32();
          } while (ip_is_reserved(ss));
          o.numdecoys++;
        }
      } else {
        if (o.numdecoys >= MAX_DECOYS - 1)
          fatal("You are only allowed %d decoys (if you need more redefine MAX_DECOYS in kmap.h)", MAX_DECOYS);

        /* Try to resolve it */
        sockaddr_storage *ss = &o.decoys[o.numdecoys];
        size_t sslen = sizeof(sockaddr_storage);
        int rc = resolve(p, 0, ss, &sslen, o.af());
        if (rc != 0)
          fatal("Failed to resolve decoy host \"%s\": %s", p, gai_strerror(rc));
        o.numdecoys++;
      }
      if (q) {
        *q = ',';
        p = q + 1;
      }
    } while (q);
  }
  /* Set up host address also in array of decoys! */
  if (o.decoyturn == -1) {
    o.decoyturn = (o.numdecoys == 0) ?  0 : get_random_uint() % o.numdecoys;
    o.numdecoys++;
    for (i = o.numdecoys - 1; i > o.decoyturn; i--)
      o.decoys[i] = o.decoys[i - 1];
  }

  if (delayed_options.raw_scan_options && (!o.isr00t || o.connectscan)) {
    error("You have specified some options that require raw socket access.\n"
          "These options will not be honored %s.",
          o.isr00t ? "for TCP Connect scan" :
#ifdef WIN32
          "since Npcap was not detected"
#else
          "without the necessary privileges"
#endif
          );
  }
}

// Free some global memory allocations.
// This is used for detecting memory leaks.
void kmap_free_mem() {
  NewTargets::free_new_targets();
  PortList::freePortMap();
  cp_free();
  free_services();
  freeinterfaces();
  AllProbes::service_scan_free();
  traceroute_hop_cache_clear();
  nsock_set_default_engine(NULL);
  close_nse();
}

int kmap_main(int argc, char *argv[]) {
  int i;
  std::vector<Target *> Targets;
  time_t now;
  time_t timep;
  char mytime[128];
  struct addrset *exclude_group;
#ifndef NOLUA
  /* Pre-Scan and Post-Scan script results datastructure */
  ScriptResults *script_scan_results = NULL;
#endif
  unsigned int ideal_scan_group_sz = 0;
  Target *currenths;
  char myname[FQDN_LEN + 1];
  int sourceaddrwarning = 0; /* Have we warned them yet about unguessable
                                source addresses? */
  unsigned int targetno;
  char hostname[FQDN_LEN + 1] = "";
  struct sockaddr_storage ss;
  size_t sslen;
  int err;

#ifdef LINUX
  /* Check for WSL and warn that things may not go well. */
  struct utsname uts;
  if (!uname(&uts)) {
    if (strstr(uts.release, "Microsoft") != NULL) {
      error("Warning: %s may not work correctly on Windows Subsystem for Linux.\n"
          "For best performance and accuracy, use the native Windows build from %s/download.html#windows.",
          KMAP_NAME, KMAP_URL);
    }
  }
#endif

  tzset();
  now = time(NULL);
  err = n_localtime(&now, &local_time);
  if (err) {
    fatal("n_localtime failed: %s", strerror(err));
  }

  if (argc < 2){
    printusage();
    exit(-1);
  }

  Targets.reserve(100);
#ifdef WIN32
  win_pre_init();
#endif

  parse_options(argc, argv);

  if (o.do_search || o.net_query) {
    if (o.do_search && o.net_query)
      fatal("Use --search with --search-* options or --net-query with --nq-* options, separately. See --help-data.");
    if (o.net_scan || o.import_cves_file || o.net_cluster || o.entity_graph || o.topo_export)
      fatal("Run saved-data queries separately from other commands. See --help-data.");
    if (optind < argc)
      fatal("Unexpected argument. Quote multiword searches as one argument. See --help-data.");
    // apply_delayed_options opens scan logs before dispatching the command.
    // Reject these combinations here, while any previous report is intact.
    if (delayed_options.normalfilename || delayed_options.machinefilename ||
        delayed_options.kiddiefilename || delayed_options.xmlfilename ||
        delayed_options.jsonfilename || o.report_file || o.append_output)
      fatal("Scan output options and --append-output cannot be used with saved data. "
            "Use --%s-output FILE to replace a report. See --help-data.",
            o.do_search ? "search" : "nq");
    if (o.do_search && (!o.search_query || !o.search_query[strspn(o.search_query, " \t\n\r\f\v")]))
      fatal("--search requires a nonempty query. See --help-data.");
  }

  if (o.debugging)
    nbase_set_log(fatal, error);
  else
    nbase_set_log(fatal, NULL);


  tty_init(); // Put the keyboard in raw mode

#ifdef WIN32
  // Must come after parse_options because of --unprivileged
  // Must come before apply_delayed_options because it sets o.isr00t
  win_init();
#endif

  apply_delayed_options();

  for (unsigned int i = 0; i < route_dst_hosts.size(); i++) {
    const char *dst;
    struct sockaddr_storage ss;
    struct route_nfo rnfo;
    size_t sslen;
    int rc;

    dst = route_dst_hosts[i].c_str();
    rc = resolve(dst, 0, &ss, &sslen, o.af());
    if (rc != 0)
      fatal("Can't resolve %s: %s.", dst, gai_strerror(rc));

    printf("%s\n", inet_ntop_ez(&ss, sslen));

    if (!route_dst(&ss, &rnfo, o.device, o.SourceSockAddr())) {
      printf("Can't route %s (%s).", dst, inet_ntop_ez(&ss, sslen));
    } else {
      printf("%s %s", rnfo.ii.devname, rnfo.ii.devfullname);
      printf(" srcaddr %s", inet_ntop_ez(&rnfo.srcaddr, sizeof(rnfo.srcaddr)));
      if (rnfo.direct_connect)
        printf(" direct");
      else
        printf(" nexthop %s", inet_ntop_ez(&rnfo.nexthop, sizeof(rnfo.nexthop)));
    }
    printf("\n");
  }
  route_dst_hosts.clear();

  if (delayed_options.iflist) {
    print_iflist();
    exit(0);
  }

  /* If he wants to bounce off of an FTP site, that site better damn well be reachable! */
  if (o.bouncescan) {
    int rc = resolve(ftp.server_name, 0, &ss, &sslen, AF_INET);
    if (rc != 0)
        fatal("Failed to resolve FTP bounce proxy hostname/IP: %s",
              ftp.server_name);
    memcpy(&ftp.server, &((sockaddr_in *)&ss)->sin_addr, 4);
    if (o.verbose) {
      log_write(LOG_STDOUT, "Resolved FTP bounce attack proxy to %s (%s).\n",
                ftp.server_name, inet_ntoa(ftp.server));
    }
  }
  fflush(stdout);
  fflush(stderr);

  timep = time(NULL);
  err = n_ctime(mytime, sizeof(mytime), &timep);
  if (err) {
    fatal("n_ctime failed: %s", strerror(err));
  }
  chomp(mytime);

  /* --import-cves: run import and exit before any scanning */
  if (o.import_cves_file) {
    int rc = import_cves(o.import_cves_file, o.import_cves_db);
    exit(rc);
  }

  /* --net-scan: run the scan pipeline and exit.  If the user gave a positional
     target (e.g. "kmap --net-scan 192.168.1.0/24"), bound the sweep to it --
     previously the target was silently ignored and the scan always swept the
     ENTIRE IPv4 space, a serious footgun (especially with --no-builtin-excludes).
     With no target it still does the full-internet sweep (the headline mode). */
  if (o.net_scan) {
    if (!o.net_scan_target && !o.net_watchlist && optind < argc && argv[optind])
      o.net_scan_target = strdup(argv[optind]);
    int rc = run_net_scan();
    exit(rc);
  }

  /* --net-query: search collected scan data and exit */
  if (o.net_query) {
    int rc = run_net_query_cli();
    exit(rc);
  }

  /* --net-cluster: enumerate the relationship cohort for a single IP
     by walking the per-shard fingerprints tables and exit. */
  if (o.net_cluster) {
    int rc = run_net_cluster_cli();
    exit(rc);
  }

  /* --entity-graph: build the asset-attribution graph around a seed IP and exit. */
  if (o.entity_graph) {
    int rc = run_entity_graph_cli();
    exit(rc);
  }

  /* --search: FTS5 full-text / faceted search across the catalog and exit. */
  if (o.do_search) {
    int rc = run_search_cli();
    exit(rc);
  }

  /* --topo-export: dump the persisted topology graph to a file and exit. */
  if (o.topo_export) {
    int rc = run_topo_export_cli();
    exit(rc);
  }

  /* --tracemap: map network topology and exit */
  if (o.tracemap_targets) {
    int rc = run_tracemap(o.tracemap_targets, o.tm_output,
                          o.tm_format ? o.tm_format : "txt",
                          o.tm_max_hops, 2000);
    exit(rc);
  }

  if (!o.resuming) {
    /* Brief info in case they forget what was scanned */
    char *xslfname = o.XSLStyleSheet();
    xml_start_document("kmaprun");
    if (xslfname) {
      xml_open_pi("xml-stylesheet");
      xml_attribute("href", "%s", xslfname);
      xml_attribute("type", "text/xsl");
      xml_close_pi();
      xml_newline();
    }

    xml_start_comment();
    xml_write_escaped(" %s %s scan initiated %s as: %s ", KMAP_NAME, KMAP_VERSION, mytime, join_quoted(argv, argc).c_str());
    xml_end_comment();
    xml_newline();

    xml_open_start_tag("kmaprun");
    xml_attribute("scanner", "kmap");
    xml_attribute("args", "%s", join_quoted(argv, argc).c_str());
    xml_attribute("start", "%lu", (unsigned long) timep);
    xml_attribute("startstr", "%s", mytime);
    xml_attribute("version", "%s", KMAP_VERSION);
    xml_attribute("xmloutputversion", KMAP_XMLOUTPUTVERSION);
    xml_close_start_tag();
    xml_newline();

    output_xml_scaninfo_records(&ports);

    xml_open_start_tag("verbose");
    xml_attribute("level", "%d", o.verbose);
    xml_close_empty_tag();
    xml_newline();
    xml_open_start_tag("debugging");
    xml_attribute("level", "%d", o.debugging);
    xml_close_empty_tag();
    xml_newline();
  } else {
    xml_start_tag("kmaprun", false);
  }

  log_write(LOG_NORMAL | LOG_MACHINE, "# ");
  log_write(LOG_NORMAL | LOG_MACHINE, "%s %s scan initiated %s as: %s", KMAP_NAME, KMAP_VERSION, mytime, join_quoted(argv, argc).c_str());
  log_write(LOG_NORMAL | LOG_MACHINE, "\n");
  if (o.json_output_file)
    json_write_scaninfo(KMAP_VERSION, join_quoted(argv, argc).c_str(), (long long) timep);
  if (o.yuril_export_dir)
    yuril_export_write_scaninfo(KMAP_VERSION, join_quoted(argv, argc).c_str(), (long long) timep);

  /* Before we randomize the ports scanned, lets output them to machine
     parseable output */
  if (o.verbose)
    output_ports_to_machine_parseable_output(&ports);

#if defined(HAVE_SIGNAL) && defined(SIGPIPE)
  signal(SIGPIPE, SIG_IGN); /* ignore SIGPIPE so our program doesn't crash because
                               of it, but we really shouldn't get an unexpected
                               SIGPIPE */
#endif

  if (o.max_parallelism && (i = max_sd()) > 0 && i < o.max_parallelism) {
    error("WARNING: max_parallelism is %d, but your system says it might only give us %d sockets.  Trying anyway", o.max_parallelism, i);
  }

  if (o.debugging > 1)
    log_write(LOG_STDOUT, "The max # of sockets we are using is: %d\n", o.max_parallelism);

  // At this point we should fully know our timing parameters
  if (o.debugging) {
    log_write(LOG_PLAIN, "--------------- Timing report ---------------\n");
    log_write(LOG_PLAIN, "  hostgroups: min %d, max %d\n", o.minHostGroupSz(), o.maxHostGroupSz());
    log_write(LOG_PLAIN, "  rtt-timeouts: init %d, min %d, max %d\n", o.initialRttTimeout(), o.minRttTimeout(), o.maxRttTimeout());
    log_write(LOG_PLAIN, "  max-scan-delay: TCP %d, UDP %d, SCTP %d\n", o.maxTCPScanDelay(), o.maxUDPScanDelay(), o.maxSCTPScanDelay());
    log_write(LOG_PLAIN, "  parallelism: min %d, max %d\n", o.min_parallelism, o.max_parallelism);
    log_write(LOG_PLAIN, "  max-retries: %d, host-timeout: %ld\n", o.getMaxRetransmissions(), o.host_timeout);
    log_write(LOG_PLAIN, "  min-rate: %g, max-rate: %g\n", o.min_packet_send_rate, o.max_packet_send_rate);
    log_write(LOG_PLAIN, "---------------------------------------------\n");
  }

  /* Before we randomize the ports scanned, we must initialize PortList class. */
  if (o.ipprotscan)
    PortList::initializePortMap(IPPROTO_IP,  ports.prots, ports.prot_count);
  if (o.TCPScan())
    PortList::initializePortMap(IPPROTO_TCP, ports.tcp_ports, ports.tcp_count);
  if (o.UDPScan())
    PortList::initializePortMap(IPPROTO_UDP, ports.udp_ports, ports.udp_count);
  if (o.SCTPScan())
    PortList::initializePortMap(IPPROTO_SCTP, ports.sctp_ports, ports.sctp_count);

  if (o.randomize_ports) {
    if (ports.tcp_count) {
      shortfry(ports.tcp_ports, ports.tcp_count);
      // move a few more common ports closer to the beginning to speed scan
      random_port_cheat(ports.tcp_ports, ports.tcp_count);
    }
    if (ports.udp_count)
      shortfry(ports.udp_ports, ports.udp_count);
    if (ports.sctp_count)
      shortfry(ports.sctp_ports, ports.sctp_count);
    if (ports.prot_count)
      shortfry(ports.prots, ports.prot_count);
  }

  exclude_group = addrset_new();

  /* lets load our exclude list */
  if (o.excludefd != NULL) {
    load_exclude_file(exclude_group, o.excludefd);
    fclose(o.excludefd);
  }
  if (o.exclude_spec != NULL) {
    load_exclude_string(exclude_group, o.exclude_spec);
  }

  if (o.debugging > 3)
    dumpExclude(exclude_group);

#ifndef NOLUA
  if (o.scriptupdatedb) {
    o.max_ips_to_scan = o.numhosts_scanned; // disable warnings?
  }
  if (o.servicescan)
    o.scriptversion = true;
  if (o.scriptversion || o.script || o.scriptupdatedb)
    open_nse();

  /* Run the script pre-scanning phase */
  if (o.script) {
    script_scan_results = get_script_scan_results_obj();
    script_scan(Targets, SCRIPT_PRE_SCAN);
    printscriptresults(script_scan_results, SCRIPT_PRE_SCAN);
    for (ScriptResults::iterator it = script_scan_results->begin();
        it != script_scan_results->end(); it++) {
      delete (*it);
    }
    script_scan_results->clear();
  }
#endif

  if (o.ping_group_sz < o.minHostGroupSz())
    o.ping_group_sz = o.minHostGroupSz();
  HostGroupState hstate(o.ping_group_sz, o.randomize_hosts,
      o.generate_random_ips, o.max_ips_to_scan, argc, (const char **) argv);

  auto write_additional_host_outputs = [](const Target *host) {
    if (o.json_output_file) json_write_host(host);
    if (o.yuril_export_dir) yuril_export_write_host(host);
    if (o.report_file) report_write_host(host);
  };

  do {
    ideal_scan_group_sz = determineScanGroupSize(o.numhosts_scanned, &ports);

    while (Targets.size() < ideal_scan_group_sz) {
      o.current_scantype = HOST_DISCOVERY;
      currenths = nexthost(&hstate, exclude_group, &ports, o.pingtype);
      if (!currenths)
        break;

      if (currenths->flags & HOST_UP && !o.listscan)
        o.numhosts_up++;

      if ((o.noportscan && !o.traceroute
#ifndef NOLUA
           && !o.script
#endif
          ) || o.listscan) {
        /* We're done with the hosts */
        if (currenths->flags & HOST_UP || (o.verbose && !o.openOnly())) {
          xml_start_tag("host");
          write_host_header(currenths);
          printmacinfo(currenths);
          //  if (currenths->flags & HOST_UP)
          //  log_write(LOG_PLAIN,"\n");
          printtimes(currenths);
          xml_end_tag();
          xml_newline();
          write_additional_host_outputs(currenths);
          log_flush_all();
        }
        delete currenths;
        o.numhosts_scanned++;
        if (!o.max_ips_to_scan || o.max_ips_to_scan > o.numhosts_scanned + Targets.size())
          continue;
        else
          break;
      }

      if (o.spoofsource) {
        o.SourceSockAddr(&ss, &sslen);
        currenths->setSourceSockAddr(&ss, sslen);
      }

      /* I used to check that !currenths->weird_responses, but in some
         rare cases, such IPs CAN be port successfully scanned and even
         connected to */
      if (!(currenths->flags & HOST_UP)) {
        if (o.verbose && (!o.openOnly() || currenths->ports.hasOpenPorts())) {
          xml_start_tag("host");
          write_host_header(currenths);
          xml_end_tag();
          xml_newline();
          write_additional_host_outputs(currenths);
        }
        delete currenths;
        o.numhosts_scanned++;
        if (!o.max_ips_to_scan || o.max_ips_to_scan > o.numhosts_scanned + Targets.size())
          continue;
        else
          break;
      }

      if (o.RawScan()) {
        if (currenths->SourceSockAddr(NULL, NULL) != 0) {
          if (o.SourceSockAddr(&ss, &sslen) == 0) {
            currenths->setSourceSockAddr(&ss, sslen);
          } else {
            if (gethostname(myname, FQDN_LEN) ||
                resolve(myname, 0, &ss, &sslen, o.af()) != 0)
              fatal("Cannot get hostname!  Try using -S <my_IP_address> or -e <interface to scan through>\n");

            o.setSourceSockAddr(&ss, sslen);
            currenths->setSourceSockAddr(&ss, sslen);
            if (! sourceaddrwarning) {
              error("WARNING: We could not determine for sure which interface to use, so we are guessing %s .  If this is wrong, use -S <my_IP_address>.",
                    inet_socktop(&ss));
              sourceaddrwarning = 1;
            }
          }
        }

        if (!currenths->deviceName())
          fatal("Do not have appropriate device name for target");

        /* Hosts in a group need to be somewhat homogeneous. Put this host in
           the next group if necessary. See target_needs_new_hostgroup for the
           details of when we need to split. */
        if (Targets.size() && target_needs_new_hostgroup(&Targets[0], Targets.size(), currenths)) {
          returnhost(&hstate);
          o.numhosts_up--;
          break;
        }
        o.decoys[o.decoyturn] = currenths->source();
      }
      Targets.push_back(currenths);
    }

    if (Targets.size() == 0)
      break; /* Couldn't find any more targets */

    // Set the variable for status printing
    o.numhosts_scanning = Targets.size();

    // Our source must be set in decoy list because nexthost() call can
    // change it (that issue really should be fixed when possible)
    if (o.RawScan())
      o.decoys[o.decoyturn] = Targets[0]->source();

    /* I now have the group for scanning in the Targets vector */

    if (!o.noportscan) {
      // Ultra_scan sets o.scantype for us so we don't have to worry
      if (o.synscan)
        ultra_scan(Targets, &ports, SYN_SCAN);

      if (o.ackscan)
        ultra_scan(Targets, &ports, ACK_SCAN);

      if (o.windowscan)
        ultra_scan(Targets, &ports, WINDOW_SCAN);

      if (o.finscan)
        ultra_scan(Targets, &ports, FIN_SCAN);

      if (o.xmasscan)
        ultra_scan(Targets, &ports, XMAS_SCAN);

      if (o.nullscan)
        ultra_scan(Targets, &ports, NULL_SCAN);

      if (o.maimonscan)
        ultra_scan(Targets, &ports, MAIMON_SCAN);

      if (o.udpscan)
        ultra_scan(Targets, &ports, UDP_SCAN);

      if (o.connectscan)
        ultra_scan(Targets, &ports, CONNECT_SCAN);

      if (o.sctpinitscan)
        ultra_scan(Targets, &ports, SCTP_INIT_SCAN);

      if (o.sctpcookieechoscan)
        ultra_scan(Targets, &ports, SCTP_COOKIE_ECHO_SCAN);

      if (o.ipprotscan)
        ultra_scan(Targets, &ports, IPPROT_SCAN);

      /* These lame functions can only handle one target at a time */
      if (o.idlescan) {
        for (targetno = 0; targetno < Targets.size(); targetno++) {
          o.current_scantype = IDLE_SCAN;
          keyWasPressed(); // Check if a status message should be printed
          idle_scan(Targets[targetno], ports.tcp_ports,
                    ports.tcp_count, o.idleProxy, &ports);
        }
      }
      if (o.bouncescan) {
        for (targetno = 0; targetno < Targets.size(); targetno++) {
          o.current_scantype = BOUNCE_SCAN;
          keyWasPressed(); // Check if a status message should be printed
          if (ftp.sd <= 0)
            ftp_anon_connect(&ftp);
          if (ftp.sd > 0)
            bounce_scan(Targets[targetno], ports.tcp_ports, ports.tcp_count, &ftp);
        }
      }

      if (o.servicescan) {
        o.current_scantype = SERVICE_SCAN;
        service_scan(Targets);
      }
    }

    if (o.osscan) {
      OSScan os_engine;
      os_engine.os_scan(Targets);
    }

    if (o.traceroute)
      traceroute(Targets);

#ifndef NOLUA
    if (o.script || o.scriptversion) {
      script_scan(Targets, SCRIPT_SCAN);
    }
#endif

    /* Kmap post-scan feature phases */
    if (o.default_creds)
      run_default_creds(Targets, o.creds_file, o.creds_timeout_ms);
    if (o.web_recon)
      run_web_recon(Targets, o.web_paths_file);
    if (o.screenshot)
      run_screenshot_capture(Targets, o.screenshot_dir);
    if (o.cve_map)
      run_cve_map(Targets, o.cve_min_score);

    for (targetno = 0; targetno < Targets.size(); targetno++) {
      currenths = Targets[targetno];
      /* Now I can do the output and such for each host */
      if (currenths->timedOut(NULL)) {
        xml_open_start_tag("host");
        xml_attribute("starttime", "%lu", (unsigned long) currenths->StartTime());
        xml_attribute("endtime", "%lu", (unsigned long) currenths->EndTime());
        xml_attribute("timedout", "true");
        xml_close_start_tag();
        write_host_header(currenths);
        printtimes(currenths);
        xml_end_tag(); /* host */
        xml_newline();
        log_write(LOG_PLAIN, "Skipping host %s due to host timeout\n",
                  currenths->NameIP(hostname, sizeof(hostname)));
        log_write(LOG_MACHINE, "Host: %s (%s)\tStatus: Timeout\n",
                  currenths->targetipstr(), currenths->HostName());
        write_additional_host_outputs(currenths);
      } else {
        /* --open means don't show any hosts without open ports. */
        if (o.openOnly() && !currenths->ports.hasOpenPorts())
          continue;

        xml_open_start_tag("host");
        xml_attribute("starttime", "%lu", (unsigned long) currenths->StartTime());
        xml_attribute("endtime", "%lu", (unsigned long) currenths->EndTime());
        xml_close_start_tag();
        write_host_header(currenths);
        printportoutput(currenths, &currenths->ports);
        if (o.default_creds) print_default_creds_output(currenths);
        if (o.web_recon)     print_web_recon_output(currenths);
        if (o.cve_map)       print_cve_map_output(currenths);
        printmacinfo(currenths);
        printosscanoutput(currenths);
        printserviceinfooutput(currenths);
#ifndef NOLUA
        printhostscriptresults(currenths);
#endif
        if (o.traceroute)
          printtraceroute(currenths);
        printtimes(currenths);
        log_write(LOG_PLAIN | LOG_MACHINE, "\n");
        xml_end_tag(); /* host */
        xml_newline();
        write_additional_host_outputs(currenths);
      }
    }
    log_flush_all();

    o.numhosts_scanned += Targets.size();

    /* Free all of the Targets */
    while (!Targets.empty()) {
      currenths = Targets.back();
      delete currenths;
      Targets.pop_back();
    }
    o.numhosts_scanning = 0;
  } while (!o.max_ips_to_scan || o.max_ips_to_scan > o.numhosts_scanned);

#ifndef NOLUA
  if (o.script) {
    script_scan(Targets, SCRIPT_POST_SCAN);
    printscriptresults(script_scan_results, SCRIPT_POST_SCAN);
    for (ScriptResults::iterator it = script_scan_results->begin();
        it != script_scan_results->end(); it++) {
      delete (*it);
    }
    script_scan_results->clear();
  }
#endif

  addrset_free(exclude_group);

  if (o.inputfd != NULL)
    fclose(o.inputfd);

  printdatafilepaths();

  const bool output_saved = printfinaloutput();

  free_scan_lists(&ports);

  eth_close_cached();

  if (o.release_memory) {
    kmap_free_mem();
  }
  return output_saved ? 0 : 1;
}

/* Reads in a (normal or machine format) Kmap log file and gathers enough
   state to allow Kmap to continue where it left off.  The important things
   it must gather are:
   1) The last host completed
   2) The command arguments
*/

int gather_logfile_resumption_state(char *fname, int *myargc, char ***myargv) {
  char *filestr;
  s64 filelen;
  char kmap_arg_buffer[4096]; /* roughly aligned with arg_parse limit */
  struct sockaddr_storage *lastip = &o.resume_ip;
  int af = AF_INET; // default without -6 is ipv4
  size_t sslen;
  char *p, *q, *found;
  // Parse a private copy: a malformed log must never be damaged by temporary
  // delimiters or by fatal() exiting before those delimiters are restored.
  char *mapped = mmapfile(fname, &filelen, O_RDONLY);
  if (!mapped) {
    pfatal("Could not mmap() %s file", fname);
  }

  if (filelen < 20) {
    fatal("Output file %s is too short -- no use resuming", fname);
  }

  if (static_cast<u64>(filelen) >= static_cast<u64>(SIZE_MAX))
    fatal("Output file %s is too large to resume", fname);
  std::vector<char> contents(static_cast<size_t>(filelen) + 1);
  memcpy(&contents[0], mapped, static_cast<size_t>(filelen));
#ifdef WIN32
  win32_munmap(mapped, 0);
#else
  if (munmap(mapped, filelen) != 0)
    gh_perror("%s: error in munmap(%p, %ld)", __func__, mapped, filelen);
#endif
  filestr = &contents[0];
  if (memchr(filestr, '\0', static_cast<size_t>(filelen)) != NULL)
    fatal("Output file %s contains a NUL byte -- cannot safely resume", fname);
  if (filestr[filelen - 1] != '\n')
    fatal("Output file %s ends with an incomplete line -- cannot safely resume", fname);
  filestr[filelen] = '\0';

  /* First goal is to find the kmap args */
  if ((p = strstr(filestr, " as: ")))
    p += 5;
  else
    fatal("Unable to parse supposed log file %s.  Are you sure this is an Kmap output file?", fname);
  /* Skip the program name */
  while (*p && !isspace((int) (unsigned char) *p)){
    if (*p == '"' || *p == '\'') {
      /* Quoted, so find the matching quote.
       * TODO:Doesn't handle escaped quotes, but we don't generate them either. */
      p = strchr(p+1, *p);
      if (!p) {
        fatal("Unable to parse supposed log file %s: unclosed quote.", fname);
      }
    }
    else if (!strncasecmp(p, "&quot;", 6)) {
      /* We do XML unescaping later, but this is just special case of quoted
       * program name. */
      do {
        p = strstr(p+1, "&");
        if (!p) {
          fatal("Unable to parse supposed log file %s: unclosed quote.", fname);
        }
      } while (strncasecmp(p, "&quot;", 6));
      /* Only skip to the ';', because another increment happens below. */
      p += 5;
    }
    p++;
  }
  if (!*p)
    fatal("Unable to parse supposed log file %s.  Sorry", fname);
  p++; /* Skip the space between program name and first arg */
  if (*p == '\n' || !*p)
    fatal("Unable to parse supposed log file %s.  Sorry", fname);

  q = strchr(p, '\n');
  if (!q || ((unsigned int) (q - p) >= sizeof(kmap_arg_buffer) - 32))
    fatal("Unable to parse supposed log file %s.  Perhaps the Kmap execution had not finished at least one host?  In that case there is no use \"resuming\"", fname);

  strncpy(kmap_arg_buffer, "kmap --append-output ", sizeof(kmap_arg_buffer));
  if ((q - p) + 21 + 1 >= (int) sizeof(kmap_arg_buffer))
    fatal("0verfl0w");
  memcpy(kmap_arg_buffer + 21, p, q - p);
  kmap_arg_buffer[21 + q - p] = '\0';

  q = strstr(kmap_arg_buffer, "-->");
  if (q) {
    *q = '\0';
     char *unescaped = xml_unescape(kmap_arg_buffer);
     if (sizeof(kmap_arg_buffer) < strlen(unescaped) + 1)
       fatal("0verfl0w");
     memcpy(kmap_arg_buffer, unescaped, strlen(unescaped) + 1);
     free(unescaped);
  }

  if (strstr(kmap_arg_buffer, "--randomize-hosts") != NULL) {
    error("WARNING: You are attempting to resume a scan which used --randomize-hosts.  Some hosts in the last randomized batch may be missed and others may be repeated once");
  }

  *myargc = arg_parse(kmap_arg_buffer, myargv);
  if (*myargc == -1) {
    fatal("Unable to parse supposed log file %s.  Sorry", fname);
  }

  const ResumptionOptions restored = resumption_options(*myargc, *myargv);
  af = restored.af;

  /* Now it is time to figure out the last IP that was scanned */
  q = p;
  found = NULL;
  /* A status line is written before the port record. A crash between them
     must replay that host rather than silently skipping its unfinished data.
     Ping/list modes have no port record; down/timeout records are terminal. */
  const bool noports = restored.noports;
  bool grepable = false;
  while ((q = strstr(q, "\nHost: "))) {
    char *address = q + 7;
    char *line_end = strchr(address, '\n');
    char *space = strchr(address, ' ');
    if (!line_end || !space || space >= line_end)
      fatal("Unable to parse supposed log file %s.  Sorry", fname);
    grepable = true;
    char *field = static_cast<char *>(memchr(space, '\t', line_end - space));
    char *field_end = line_end;
    if (field_end > address && field_end[-1] == '\r') --field_end;
    const auto status_is = [&](const char *text) {
      return field && static_cast<size_t>(field_end - field) == strlen(text) &&
             !memcmp(field, text, strlen(text));
    };
    if (field && (!strncmp(field, "\tPorts:", 7) ||
                  !strncmp(field, "\tProtocols:", 11) ||
                  status_is("\tStatus: Down") || status_is("\tStatus: Timeout") ||
                  status_is("\tStatus: Unknown") ||
                  (noports && (status_is("\tStatus: Up") ||
                               !strncmp(field, "\tStatus: Smurf (", 16)))))
      found = address;
    q = line_end;
  }

  if (grepable && !found) {
    error("Warning: No complete host records in %s. Starting from the beginning.", fname);
    lastip->ss_family = AF_UNSPEC;
  } else if (found) {
    q = strchr(found, ' ');
    if (!q)
      fatal("Unable to parse supposed log file %s.  Sorry", fname);
    *q = '\0';
    if (resolve_numeric(found, 0, lastip, &sslen, af) != 0)
      fatal("Unable to parse ip (%s) in supposed log file %s. Sorry", found, fname);
    *q = ' ';
  } else {
    /* Let's see if it's an XML log (-oX) */
    q = p;
    found = NULL;
    while ((q = strstr(q, "\n<address addr=\""))) {
      q += 16;
      char *address_end = strchr(q, '"');
      if (!address_end)
        fatal("Unable to parse supposed log file %s.  Sorry", fname);
      if ((af == AF_INET && !strncmp("\" addrtype=\"ipv4\"", address_end, 17))
        || (af == AF_INET6 && !strncmp("\" addrtype=\"ipv6\"", address_end, 17))) {
        found = q;
      }
    }
    if (found) {
      q = strchr(found, '"');
      if (!q)
        fatal("Unable to parse supposed log file %s.  Sorry", fname);
      *q = '\0';
      if (resolve_numeric(found, 0, lastip, &sslen, af) != 0)
        fatal("Unable to parse ip (%s) supposed log file %s.  Sorry", found, fname);
      *q = '"';
    } else {
      /* OK, I guess (hope) it is a normal log then (-oN) */
      q = p;
      found = NULL;
      while ((q = strstr(q, "\nKmap scan report for ")))
        found = q = q + 22;

      /*  There may be some later IPs of the form :
          "Kmap scan report for florence (x.x.7.10)" (dns reverse lookup)
          or "Kmap scan report for x.x.7.10".
      */
      if (found) {
        q = strchr(found, '\n');
        if (!q)
          fatal("Unable to parse supposed log file %s.  Sorry", fname);
        // Normal logs may use either LF or CRLF. Strip only the line ending,
        // then extract the optional hostname's parenthesized numeric address.
        char *line_end = q;
        if (line_end > found && line_end[-1] == '\r')
          --line_end;
        p = static_cast<char *>(memchr(found, '(', line_end - found));
        std::string last_ip;
        if (!p) {
          last_ip.assign(found, line_end - found);
        } else {
          if (line_end <= p + 1 || line_end[-1] != ')')
            fatal("Unable to parse supposed log file %s: missing address parenthesis", fname);
          last_ip.assign(p + 1, line_end - p - 2);
        }
        if (resolve_numeric(last_ip.c_str(), 0, lastip, &sslen, af) != 0)
          fatal("Unable to parse ip (%s) in supposed log file %s.  Sorry", last_ip.c_str(), fname);
      } else {
        error("Warning: You asked for --resume but it doesn't look like any hosts in the log file were successfully scanned.  Starting from the beginning.");
        lastip->ss_family = AF_UNSPEC;
      }
    }
  }

  return 0;
}


static char *executable_dir(const char *argv0) {
  char *path, *dir;

  path = executable_path(argv0);
  if (path == NULL)
    return NULL;
  dir = path_get_dirname(path);
  free(path);

  return dir;
}

/* Returns true if the two given filenames refer to the same file. (Have the
   same device and inode number.) */
static bool same_file(const char *filename_a, const char *filename_b) {
  struct stat stat_a, stat_b;

  if (stat(filename_a, &stat_a) == -1)
    return false;
  if (stat(filename_b, &stat_b) == -1)
    return false;

  return stat_a.st_dev == stat_b.st_dev && stat_a.st_ino == stat_b.st_ino;
}

static int kmap_fetchfile_sub(char *filename_returned, int bufferlen, const char *file);

/* Search for a file in the standard data file locations. The result is stored
   in filename_returned, which must point to an allocated buffer of at least
   bufferlen bytes. Returns true iff the search should be considered finished
   (i.e., the caller shouldn't try to search anywhere else for the file).

   Options like --servicedb and --versiondb set explicit locations for
   individual data files. If any of these were used those locations are checked
   first, and no other locations are checked.

   After that, the following directories are searched in order:
    * --datadir
    * $KMAPDIR environment variable
    * User's home Kmap directory:
      - [Windows] %APPDATA%\kmap
      - [Non-Windows] ~/.kmap
    * The directory containing the kmap binary
    * [Non-Windows only]:
      - The directory containing the kmap binary plus "../share/kmap"
      - KMAPDATADIR (usually $prefix/share/kmap)
    */
int kmap_fetchfile(char *filename_returned, int bufferlen, const char *file) {
  std::map<std::string, std::string>::iterator iter;
  int res;

  /* Check the map of requested data file names. */
  iter = o.requested_data_files.find(file);
  if (iter != o.requested_data_files.end()) {
    Strncpy(filename_returned, iter->second.c_str(), bufferlen);
    /* If a special file name was requested, we must not return any other file
       name. Return a positive result even if the file doesn't exist or is not
       readable. It is the caller's responsibility to report the error if the
       file can't be accessed. */
    res = file_is_readable(filename_returned);
    return res != 0 ? res : 1;
  }

  res = kmap_fetchfile_sub(filename_returned, bufferlen, file);

  return res;
}

#ifdef WIN32
static int kmap_fetchfile_userdir(char *buf, size_t buflen, const char *file) {
  char appdata[MAX_PATH];
  int res;

  if (SHGetFolderPath(NULL, CSIDL_APPDATA, NULL, SHGFP_TYPE_CURRENT, appdata) != S_OK)
    return 0;
  res = Snprintf(buf, buflen, "%s\\kmap\\%s", appdata, file);
  if (res <= 0 || res >= buflen)
    return 0;

  return file_is_readable(buf);
}
#else
static int kmap_fetchfile_userdir_uid(char *buf, size_t buflen, const char *file, int uid) {
  struct passwd *pw;
  int res;

  pw = getpwuid(uid);
  if (pw == NULL)
    return 0;
  res = Snprintf(buf, buflen, "%s/.kmap/%s", pw->pw_dir, file);
  if (res <= 0 || (size_t) res >= buflen)
    return 0;

  return file_is_readable(buf);
}

static int kmap_fetchfile_userdir(char *buf, size_t buflen, const char *file) {
  int res;

  res = kmap_fetchfile_userdir_uid(buf, buflen, file, getuid());
  if (res != 0)
    return res;

  if (getuid() != geteuid()) {
    res = kmap_fetchfile_userdir_uid(buf, buflen, file, geteuid());
    if (res != 0)
      return res;
  }

  return 0;
}
#endif

static int kmap_fetchfile_sub(char *filename_returned, int bufferlen, const char *file) {
  char *dirptr;
  int res;
  int foundsomething = 0;
  char dot_buffer[512];
  static int warningcount = 0;

  if (o.datadir) {
    res = Snprintf(filename_returned, bufferlen, "%s/%s", o.datadir, file);
    if (res > 0 && res < bufferlen) {
      foundsomething = file_is_readable(filename_returned);
    }
  }

  if (!foundsomething && (dirptr = getenv("KMAPDIR"))) {
    res = Snprintf(filename_returned, bufferlen, "%s/%s", dirptr, file);
    if (res > 0 && res < bufferlen) {
      foundsomething = file_is_readable(filename_returned);
    }
  }

  if (!foundsomething)
    foundsomething = kmap_fetchfile_userdir(filename_returned, bufferlen, file);

  const char *argv0;
  char *dir;

  argv0 = get_program_name();
  assert(argv0 != NULL);
  dir = executable_dir(argv0);

  if (dir != NULL) {
    if (!foundsomething) { /* Try the nMap directory */
      res = Snprintf(filename_returned, bufferlen, "%s/%s", dir, file);
      if (res > 0 && res < bufferlen) {
        foundsomething = file_is_readable(filename_returned);
      }
    }
#ifndef WIN32
    if (!foundsomething) {
      res = Snprintf(filename_returned, bufferlen, "%s/../share/kmap/%s", dir, file);
      if (res > 0 && res < bufferlen) {
        foundsomething = file_is_readable(filename_returned);
      }
    }
#endif
    free(dir);
  }

#ifndef WIN32
  if (!foundsomething) {
    res = Snprintf(filename_returned, bufferlen, "%s/%s", KMAPDATADIR, file);
    if (res > 0 && res < bufferlen) {
      foundsomething = file_is_readable(filename_returned);
    }
  }
#endif

  if (foundsomething && (*filename_returned != '.')) {
    res = Snprintf(dot_buffer, sizeof(dot_buffer), "./%s", file);
    if (res > 0 && res < bufferlen) {
      if (file_is_readable(dot_buffer) && !same_file(filename_returned, dot_buffer)) {
#ifdef WIN32
        if (warningcount++ < 1 && o.debugging)
#else
        if (warningcount++ < 1)
#endif
          error("Warning: File %s exists, but Kmap is using %s for security and consistency reasons.  set KMAPDIR=. to give priority to files in your local directory (may affect the other data files too).", dot_buffer, filename_returned);
      }
    }
  }

  if (foundsomething && o.debugging > 1)
    log_write(LOG_PLAIN, "Fetchfile found %s\n", filename_returned);

  return foundsomething;

}

/* Extracts a whitespace-separated word from a string. Returns a zero-length
   string if there are too few words. */
static std::string get_word(const char *str, unsigned int n) {
  const char *p, *q;
  unsigned int i;

  p = str;
  for (i = 0; *p != '\0' && i <= n; i++) {
    while (isspace((int) (unsigned char) *p))
      p++;
    q = p;
    while (*q != '\0' && !isspace((int) (unsigned char) *q))
      q++;
    if (i == n)
      return std::string(p, q - p);
    p = q;
  }

  return std::string();
}

/* Helper for display_kmap_version. Tries to extract a word (presumably a
   version number) from a string, but if that fails, returns the whole string
   enclosed in parentheses as a failsafe. */
static std::string get_word_or_quote(const char *str, unsigned int n) {
  std::string word;

  word = get_word(str, n);
  if (word.length() == 0)
    word = std::string("(") + str + std::string(")");

  return word;
}

static void display_kmap_version() {
  std::vector<std::string> with, without;
  unsigned int i;

#ifndef NOLUA
#ifdef LUA_INCLUDED
  with.push_back(std::string("kmap-liblua-") + get_word_or_quote(LUA_RELEASE, 1));
#else
  with.push_back(std::string("liblua-") + get_word_or_quote(LUA_RELEASE, 1));
#endif
#else
  without.push_back("liblua");
#endif

#if HAVE_OPENSSL
#ifdef SSLEAY_VERSION
  with.push_back(std::string("openssl-") + get_word_or_quote(SSLeay_version(SSLEAY_VERSION), 1));
#else
  with.push_back(std::string("openssl-") + get_word_or_quote(OpenSSL_version(OPENSSL_VERSION), 1));
#endif
#else
  without.push_back("openssl");
#endif

#if HAVE_LIBSSH2
#ifdef LIBSSH2_INCLUDED
  with.push_back(std::string("kmap-libssh2-") + get_word_or_quote(LIBSSH2_VERSION, 0));
#else
  with.push_back(std::string("libssh2-") + get_word_or_quote(LIBSSH2_VERSION, 0));
#endif
#else
  without.push_back("libssh2");
#endif

#if HAVE_LIBZ
#ifdef ZLIB_INCLUDED
  with.push_back(std::string("kmap-libz-") + get_word_or_quote(ZLIB_VERSION, 0));
#else
  with.push_back(std::string("libz-") + get_word_or_quote(ZLIB_VERSION, 0));
#endif
#else
  without.push_back("libz");
#endif

  char pcre2_version[255];
  pcre2_config(PCRE2_CONFIG_VERSION, pcre2_version);
#ifdef PCRE_INCLUDED
  with.push_back(std::string("kmap-libpcre2-") + get_word_or_quote(pcre2_version, 0));
#else
  with.push_back(std::string("libpcre2-") + get_word_or_quote(pcre2_version, 0));
#endif

#ifdef WIN32
  if (o.have_pcap) {
    const char *pcap_version = pcap_lib_version();
    const char *pcap_num = strpbrk(pcap_version, "0123456789");
    if (pcap_num == NULL)
      pcap_num = "(unknown)";
    std::string pcap_num_str (pcap_num, strcspn(pcap_num, ","));
    with.push_back(get_word_or_quote(pcap_version, 0) + std::string("-") + pcap_num_str);
  }
#else
  const char *pcap_version = pcap_lib_version();
  std::string pcap_num_str = get_word_or_quote(pcap_version, 2);
  with.push_back(
#ifdef PCAP_INCLUDED
      std::string("kmap-") +
#endif
      get_word_or_quote(pcap_version, 0) + std::string("-") + pcap_num_str);
#endif

#ifdef DNET_INCLUDED
  with.push_back(std::string("kmap-libdnet-") + DNET_VERSION);
#else
  with.push_back(std::string("libdnet-") + DNET_VERSION);
#endif

#if HAVE_IPV6
  with.push_back("ipv6");
#else
  without.push_back("ipv6");
#endif

  log_write(LOG_STDOUT, "%s version %s ( %s )\n", KMAP_NAME, KMAP_VERSION, KMAP_URL);
  log_write(LOG_STDOUT, "Platform: %s\n", KMAP_PLATFORM);
  log_write(LOG_STDOUT, "Compiled with:");
  for (i = 0; i < with.size(); i++)
    log_write(LOG_STDOUT, " %s", with[i].c_str());
  log_write(LOG_STDOUT, "\n");
  log_write(LOG_STDOUT, "Compiled without:");
  for (i = 0; i < without.size(); i++)
    log_write(LOG_STDOUT, " %s", without[i].c_str());
  log_write(LOG_STDOUT, "\n");
  log_write(LOG_STDOUT, "Available nsock engines: %s\n", nsock_list_engines());
}
