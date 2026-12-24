/*
 * net_query.h -- Query engine for Kmap net-scan data.
 *
 * Searches all shard databases and watchlist.db by port, service, CVE,
 * CVSS score, web title, web server, or IP range.  Supports count-only mode and
 * file export.
 */

#ifndef NET_QUERY_H
#define NET_QUERY_H
#include <cstdint>

/* Run a query across the net-scan shards and the watchlist's database.  A port
 * that both hold is reported once, from the record that was seen last.
 *   data_dir    — directory containing shard_NNN.db files and watchlist.db
 *   port        — filter by port number (0 = no filter)
 *   service     — filter by service name substring (NULL = no filter)
 *   cve         - literal CVE ID fragment, case-insensitive (NULL = no filter)
 *   min_cvss    — filter by minimum CVSS score (0.0 = no filter)
 *   web_title   — filter by web page title substring (NULL = no filter)
 *   web_server  — filter by server header substring (NULL = no filter)
 *   ip_range    — restrict to IP range CIDR (NULL = all shards)
 *   asn         — filter by ASN exact match (-1 = no filter)
 *   country     — filter by 2-letter country code (NULL = no filter)
 *   device_class — filter by device-class tag (NULL = no filter,
 *                  e.g. "web", "ssh", "router", "iot")
 *   output_file — write results to file (NULL = stdout)
 *   format      — "text" (default human-readable) or "json"
 *   count_only  — if true, only print total count of matching rows
 *   kev_only    — restrict to hosts with a CISA-KEV-flagged CVE
 *   min_epss    — restrict to hosts whose max EPSS probability >= this (0..1)
 *   tag         — restrict to hosts carrying this derived tag (self-signed,
 *                 cloud, database, vuln, kev, ransomware, eol-product), or NULL
 * Returns 0 on success, 1 on error. */
int run_net_query(const char *data_dir,
                  int port,
                  const char *service,
                  const char *cve,
                  float min_cvss,
                  const char *web_title,
                  const char *web_server,
                  const char *ip_range,
                  int64_t asn,
                  const char *country,
                  const char *device_class,
                  const char *output_file,
                  const char *format,
                  bool count_only,
                  bool kev_only,
                  float min_epss,
                  const char *tag);

#endif /* NET_QUERY_H */
