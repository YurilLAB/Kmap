/*
 * fast_syn.cc -- High-speed asynchronous SYN scanner for Kmap net-scan.
 *
 * Uses raw sockets for TX and libpcap for RX.  Scans the IPv4 space
 * in randomized order using a multiplicative-inverse permutation.
 */

#ifdef WIN32
#include "kmap_winconfig.h"
#endif

#include "fast_syn.h"
#include "work_progress.h"
#include "joined_workers.h"
#include "persistence_boundary.h"
#include "net_db.h"
#include "kmap.h"
#include "tcpip.h"
#include "libnetutil/netutil.h"
#include "KmapOps.h"
#include "sys_resources.h"
#include "output.h"
#include "os_profile.h"
#include "scan_checkpoint.h"

#include <pcap.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <sstream>
#include <set>
#include <unordered_set>
#include <vector>
#include <memory>
#include <cstdint>
#include <thread>
#include <mutex>
#include <atomic>
#include <chrono>

#ifndef WIN32
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/time.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <signal.h>
#else
#include <winsock2.h>
#include <ws2tcpip.h>
#include <direct.h>
#include <io.h>
#include <mmsystem.h>
#include <psapi.h>
#pragma comment(lib, "winmm.lib")
#pragma comment(lib, "psapi.lib")
#endif

extern KmapOps o;

/* -----------------------------------------------------------------------
 * Exclusion list handling
 * ----------------------------------------------------------------------- */

static uint32_t cidr_mask(int prefix_len) {
  if (prefix_len <= 0) return 0;
  if (prefix_len >= 32) return 0xFFFFFFFF;
  return ~((1u << (32 - prefix_len)) - 1);
}

static bool parse_cidr(const char *line, uint32_t &net, uint32_t &mask) {
  char ip_buf[64];
  int prefix = 32;

  const char *slash = strchr(line, '/');
  if (slash) {
    size_t ip_len = static_cast<size_t>(slash - line);
    if (ip_len >= sizeof(ip_buf)) return false;
    memcpy(ip_buf, line, ip_len);
    ip_buf[ip_len] = '\0';
    /* Parse the prefix STRICTLY. atoi() silently returns 0 for a
     * non-numeric or empty prefix ("1.2.3.4/abc", "1.2.3.4/"), which made
     * cidr_mask(0) produce mask=0 -- and a {net=0, mask=0} range matches
     * EVERY IP in is_excluded(). A single typo in a user exclude file would
     * therefore silently exclude the entire internet and the scan would
     * find nothing. Require a non-empty, all-digits prefix and reject the
     * line otherwise; an explicit "x.x.x.x/0" is still honored as the
     * legitimate "match everything" CIDR. */
    const char *pp = slash + 1;
    if (*pp == '\0') return false;            /* empty prefix */
    char *endp = nullptr;
    long pv = strtol(pp, &endp, 10);
    if (endp == pp || *endp != '\0') return false;  /* non-numeric/trailing junk */
    if (pv < 0 || pv > 32) return false;
    prefix = static_cast<int>(pv);
  } else {
    strncpy(ip_buf, line, sizeof(ip_buf) - 1);
    ip_buf[sizeof(ip_buf) - 1] = '\0';
  }

  net = ip_to_u32(ip_buf);
  if (net == 0 && strcmp(ip_buf, "0.0.0.0") != 0) return false;
  mask = cidr_mask(prefix);
  net &= mask;
  return true;
}

std::vector<ExcludeRange> builtin_excludes() {
  std::vector<ExcludeRange> list;
  static const char *ranges[] = {
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
    "192.88.99.0/24", /* 6to4 relay anycast -- deprecated (RFC 7526), no hosts */
    "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/4", "240.0.0.0/4",
    /* DoD ranges */
    "6.0.0.0/8", "7.0.0.0/8", "11.0.0.0/8", "21.0.0.0/8",
    "22.0.0.0/8", "26.0.0.0/8", "28.0.0.0/8", "29.0.0.0/8",
    "30.0.0.0/8", "33.0.0.0/8", "55.0.0.0/8",
    "214.0.0.0/8", "215.0.0.0/8",
    nullptr
  };
  for (const char **r = ranges; *r; ++r) {
    ExcludeRange er;
    if (parse_cidr(*r, er.network, er.mask))
      list.push_back(er);
  }
  return list;
}

bool load_exclude_list(const char *path, std::vector<ExcludeRange> &list) {
  std::ifstream f(path);
  if (!f.is_open()) {
    fprintf(stderr, "net-scan: ERROR: cannot open exclude file: %s\n", path);
    return false;
  }
  std::string line;
  while (std::getline(f, line)) {
    /* Trim */
    size_t start = line.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) continue;
    line = line.substr(start);
    line.erase(line.find_last_not_of(" \t\r\n") + 1);
    /* Skip comments and empty lines */
    if (line.empty() || line[0] == '#') continue;

    ExcludeRange er;
    if (parse_cidr(line.c_str(), er.network, er.mask)) {
      list.push_back(er);
    } else {
      /* Surface malformed lines instead of dropping them silently -- a
       * bad CIDR that we ignore could otherwise leave the operator
       * believing a range is excluded when it is not. */
      fprintf(stderr,
        "net-scan: WARNING: ignoring malformed exclude line: %s\n",
        line.c_str());
    }
  }
  if (f.bad()) {
    fprintf(stderr, "net-scan: ERROR: cannot read exclude file: %s\n", path);
    return false;
  }
  return true;
}

bool is_excluded(uint32_t ip, const std::vector<ExcludeRange> &excludes) {
  for (const auto &er : excludes) {
    if ((ip & er.mask) == er.network)
      return true;
  }
  return false;
}

/* -----------------------------------------------------------------------
 * Port spec parser
 * ----------------------------------------------------------------------- */

std::vector<int> parse_port_spec(const char *spec) {
  std::set<int> ports;
  if (!spec || !spec[0]) {
    /* Default: top 100 common ports, numeric order. Tried reordering
       most-common-first to make the early-bail fire faster -- it
       actually slightly hurt coverage on a real 1000-IP sweep, because
       legacy low-number ports (7/20/21/etc) tend to elicit CLOSED RSTs
       from real hosts which reset the bail streak and let us continue
       probing weird-port-only services. Common ports (80/443/22/etc)
       are more often firewall-DROPped (no response) which builds the
       streak instead. Numeric order it is. */
    static const int top100[] = {
      7,20,21,22,23,25,43,53,67,68,69,79,80,88,110,111,113,119,123,
      135,137,138,139,143,161,162,179,194,389,443,445,465,514,515,
      520,523,554,587,631,636,873,902,993,995,1025,1080,1194,1433,
      1434,1521,1723,1883,2049,2082,2083,2086,2087,2181,2375,2376,
      3000,3128,3306,3389,3690,4443,4848,5000,5432,5555,5672,5683,
      5900,5901,5984,6379,6443,6660,6667,6697,7001,7077,7474,8000,
      8008,8009,8080,8081,8443,8880,8888,9000,9090,9200,9300,9418,
      9999,10000,11211,27017,27018,50000,50070
    };
    for (int p : top100) ports.insert(p);
    return std::vector<int>(ports.begin(), ports.end());
  }

  auto parse_num = [](const std::string &s, int &out) -> bool {
    if (s.empty()) return false;
    for (char c : s) if (c < '0' || c > '9') return false;
    char *end = nullptr;
    long v = strtol(s.c_str(), &end, 10);
    if (!end || *end != '\0' || v < 0 || v > 65535) return false;
    out = (int)v;
    return true;
  };

  std::istringstream ss(spec);
  std::string token;
  while (std::getline(ss, token, ',')) {
    size_t dash = token.find('-');
    if (dash != std::string::npos) {
      int lo = 0, hi = 0;
      std::string lo_s = token.substr(0, dash);
      std::string hi_s = token.substr(dash + 1);
      if (!parse_num(lo_s, lo) || !parse_num(hi_s, hi)) {
        fprintf(stderr, "net-scan: invalid port range '%s' -- skipping\n",
                token.c_str());
        continue;
      }
      if (lo < 1) lo = 1;
      if (hi > 65535) hi = 65535;
      if (lo > hi) {
        fprintf(stderr, "net-scan: port range '%s' has lo > hi -- skipping\n",
                token.c_str());
        continue;
      }
      for (int p = lo; p <= hi; p++) ports.insert(p);
    } else {
      int p = 0;
      if (!parse_num(token, p) || p < 1 || p > 65535) {
        fprintf(stderr, "net-scan: invalid port '%s' -- skipping\n",
                token.c_str());
        continue;
      }
      ports.insert(p);
    }
  }
  return std::vector<int>(ports.begin(), ports.end());
}

/* -----------------------------------------------------------------------
 * IP randomization -- multiplicative inverse permutation
 *
 * Maps index 0..N-1 to a unique IP in 0..N-1 using:
 *   permuted = (index * PRIME) mod N
 * where PRIME is coprime to N.  This visits every value exactly once.
 * ----------------------------------------------------------------------- */

static const uint64_t IP_SPACE = 0x100000000ULL; /* 2^32 */
/* A large prime coprime to 2^32 (any odd prime works) */
static const uint64_t PERMUTE_PRIME = 3948573427ULL;
/* Offset for additional randomization per-scan */
static const uint64_t PERMUTE_OFFSET = 1103515245ULL;

static uint32_t permute_ip(uint64_t index, uint64_t seed) {
  return static_cast<uint32_t>(((index * PERMUTE_PRIME) + seed) & 0xFFFFFFFF);
}

/* -----------------------------------------------------------------------
 * Checkpoint / resume
 * ----------------------------------------------------------------------- */

/* Persistence lives in scan_checkpoint.h so offline tests use the same code. */

/* -----------------------------------------------------------------------
 * Rate limiter -- token bucket
 * ----------------------------------------------------------------------- */

struct RateLimiter {
  double tokens;
  double max_tokens;
  double refill_rate;  /* tokens per microsecond */
  int64_t last_refill; /* microsecond timestamp */
  bool unlimited;      /* pps <= 0 -> no throttle; rate_wait() returns at once */
};

static int64_t now_usec() {
#ifdef WIN32
  /* QueryPerformanceCounter is monotonic on every Windows version we
   * support, so the rate-limiter math cannot see time step backwards. */
  static LARGE_INTEGER freq = {};
  if (freq.QuadPart == 0) QueryPerformanceFrequency(&freq);
  LARGE_INTEGER counter;
  QueryPerformanceCounter(&counter);
  return (int64_t)((double)counter.QuadPart / (double)freq.QuadPart * 1000000.0);
#else
  /* CLOCK_MONOTONIC, not gettimeofday(): on long-running scans NTP slew
   * can step the wall clock backwards, which made the previous
   * gettimeofday() path return a "now" earlier than rl.last_refill.
   * That produced a negative elapsed and the token bucket would silently
   * lose tokens, stalling the limiter until it caught back up. */
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (int64_t)ts.tv_sec * 1000000LL + (int64_t)ts.tv_nsec / 1000;
#endif
}

static void rate_init(RateLimiter &rl, int pps) {
  /* pps <= 0 means "no send-rate limit" -- the default now that the old 25k
   * pps ceiling has been removed. rate_wait() then returns immediately and
   * the TX loop runs as fast as the CPU / NIC / link can drive it. Pass a
   * positive --rate to re-enable the token bucket. */
  rl.unlimited = (pps <= 0);
  if (rl.unlimited) {
    rl.tokens = rl.max_tokens = rl.refill_rate = 0.0;
    rl.last_refill = now_usec();
    return;
  }
  /* Cap burst capacity at ~20 ms of refill. The previous value of
   * pps * 1.5 (1.5 seconds of accumulated tokens) caused a huge
   * opening burst at scan start -- for --rate 25000 the first ~37,500
   * packets fired as fast as the CPU could drive them, before any
   * throttling kicked in. That spike triggers IDS on the receiving
   * end and overflows upstream NIC buffers. A 20 ms ceiling absorbs
   * normal scheduler hiccups without producing detectable spikes. */
  rl.max_tokens = (double)pps * 0.02;
  if (rl.max_tokens < 4.0) rl.max_tokens = 4.0;  /* floor for low pps */
  rl.tokens = 1.0;                /* ramp up smoothly, don't burst */
  rl.refill_rate = (double)pps / 1000000.0;
  rl.last_refill = now_usec();
}

/* Read by token waits as well as the probe loops. */
static volatile int scan_interrupted = 0;

/* Acquire one token from the shared bucket.  Caller passes the mutex
 * protecting the bucket; we hold it only across the refill+decrement
 * arithmetic, NOT across the sleep, so 50 parallel workers do not
 * serialize on the lock while one is sleeping for 1 ms waiting for
 * more tokens.  That serialization was the real cause of the
 * net-scan run measuring only ~14 pps despite a 5000 pps target. */
static void rate_wait(RateLimiter &rl, std::mutex &mu,
                      const KmapPersistenceState &persistence) {
  /* unlimited is set once in rate_init() before any worker starts and never
   * mutated, so this lock-free read is safe. */
  if (rl.unlimited) return;
  while (!scan_interrupted && !persistence.failed()) {
    bool got_token = false;
    {
      std::lock_guard<std::mutex> lk(mu);
      int64_t now = now_usec();
      double elapsed = (double)(now - rl.last_refill);
      rl.tokens += elapsed * rl.refill_rate;
      if (rl.tokens > rl.max_tokens) rl.tokens = rl.max_tokens;
      rl.last_refill = now;
      if (rl.tokens >= 1.0) {
        rl.tokens -= 1.0;
        got_token = true;
      }
    }
    if (got_token) return;
    /* Sleep briefly to avoid busy-waiting -- mutex released so other
     * workers can race for the next refill. */
#ifdef WIN32
    Sleep(1);
#else
    usleep(100);
#endif
  }
}

/* -----------------------------------------------------------------------
 * Global scan interrupt flag
 * ----------------------------------------------------------------------- */

#ifndef WIN32
static void sigint_handler(int /*sig*/) {
  scan_interrupted = 1;
}
#else
/* Named handler so SetConsoleCtrlHandler(.., FALSE) at scan exit can
 * actually remove it; passing nullptr only resets default Ctrl+C
 * behavior, it does not unregister an installed handler. */
static BOOL WINAPI win_console_ctrl_handler(DWORD /*type*/) {
  scan_interrupted = 1;
  return TRUE;
}
#endif

/* Exposed so the net-scan orchestrator can fold a discovery-phase Ctrl+C into
   its own cross-phase interrupt flag (fast_syn_scan returns 0 even when
   interrupted; this reports the true state of the last run).  scan_interrupted
   is reset to 0 at the top of each fast_syn_scan, so this reflects only the most
   recent discovery run. */
bool fast_syn_was_interrupted() {
  return scan_interrupted != 0;
}

/* -----------------------------------------------------------------------
 * Fast SYN scan implementation
 *
 * This is a simplified scanner that works without Kmap's full Target
 * infrastructure.  It:
 *   1. Iterates IPs in permuted order
 *   2. For each IP+port, crafts a SYN packet using Kmap's build_tcp_raw
 *   3. Sends it via a raw socket
 *   4. Captures responses via pcap
 *   5. Inserts discovered open ports into shard databases
 *
 * For systems where raw sockets are not available (unprivileged users),
 * falls back to connect() scanning (slower but works without root).
 * ----------------------------------------------------------------------- */

/* Open shard databases -- one per shard index.  Returns nullptr entries
   for shards that fail to open (non-fatal). */
static std::vector<sqlite3 *> open_all_shards(const char *data_dir) {
  std::vector<sqlite3 *> shards(NET_SHARD_COUNT, nullptr);
  for (int i = 0; i < NET_SHARD_COUNT; i++) {
    std::string path = net_shard_path(data_dir, i);
    shards[i] = net_db_open(path);
  }
  return shards;
}

static void close_all_shards(std::vector<sqlite3 *> &shards) {
  for (auto *db : shards) {
    if (db) net_db_close(db);
  }
  shards.clear();
}

static void discovery_storage_error(KmapPersistenceState &state, const char *operation) {
  if (state.fail())
    fprintf(stderr, "net-scan: ERROR: %s failed; stopping without advancing the checkpoint.\n",
            operation);
}

static void rollback_all_shards(std::vector<sqlite3 *> &shards) {
  for (auto *db : shards) if (db) net_db_rollback(db);
}

/* Caller excludes concurrent writers until this boundary finishes. cp changes
 * only after the complete candidate checkpoint was successfully saved. */
static bool persist_discovery(std::vector<sqlite3 *> &shards,
                              KmapPersistenceState &state, bool reopen,
                              const char *data_dir, ScanCheckpoint &cp,
                              const ScanCheckpoint *candidate) {
  bool ok = kmap_persistence_boundary(state, shards.size(), reopen,
      [&](size_t i) { return shards[i] && net_db_commit(shards[i]) == 0; },
      [&](size_t i) { return shards[i] && net_db_begin(shards[i]) == 0; },
      [&]() { return !candidate || save_checkpoint(data_dir, *candidate); });
  if (!ok) {
    fprintf(stderr, "net-scan: ERROR: persistence boundary failed; keeping the last checkpoint.\n");
    return false;
  }
  if (candidate) cp = *candidate;
  return true;
}

/* -----------------------------------------------------------------------
 * Connect-scan fallback (for unprivileged users)
 *
 * When raw sockets are unavailable, we fall back to non-blocking
 * connect() probes.  Slower but works without root/admin.
 * ----------------------------------------------------------------------- */

/* Probe outcome.  CLOSED = host explicitly replied (RST / ECONNREFUSED),
 * arrives in microseconds and tells us the host is alive.  TIMEOUT =
 * select() expired with no response, the costly outcome and the one
 * we want to detect-and-bail on.  OPEN = SYN-ACK accepted. */
/* Raise the open-file-descriptor soft limit toward the hard limit so a
   high-concurrency sweep can actually hold `desired` sockets at once.
   Without this, KMAP_NETSCAN_CONCURRENCY near the recommended 1024 hits the
   default RLIMIT_NOFILE (1024 on most Linux); socket() then fails with EMFILE
   and connect_probe reports the host CLOSED -- a silent false negative that
   makes a mass scan quietly under-report. Only ever raises, never lowers;
   best-effort (a failure is non-fatal). No-op on Windows, whose handle table
   is not governed by this limit. */
static void raise_fd_limit(int desired) {
#ifndef WIN32
  struct rlimit r;
  if (getrlimit(RLIMIT_NOFILE, &r) != 0) return;
  if (r.rlim_cur == RLIM_INFINITY || r.rlim_cur >= (rlim_t)desired) return;
  r.rlim_cur = (r.rlim_max == RLIM_INFINITY || (rlim_t)desired < r.rlim_max)
                 ? (rlim_t)desired : r.rlim_max;
  setrlimit(RLIMIT_NOFILE, &r);   /* best-effort */
  /* If the hard limit still can't cover the pool, tell the operator -- this
     is the root cause of the "mass scan finds almost nothing" report. */
  if (getrlimit(RLIMIT_NOFILE, &r) == 0 &&
      r.rlim_cur != RLIM_INFINITY && r.rlim_cur < (rlim_t)desired) {
    log_write(LOG_STDOUT,
      "  WARNING: open-file limit is %lu but this scan needs ~%d descriptors; "
      "raise it (ulimit -Hn) or lower KMAP_NETSCAN_CONCURRENCY, otherwise some "
      "probes will fail with EMFILE and those hosts get marked closed.\n",
      (unsigned long)r.rlim_cur, desired);
  }
#else
  (void)desired;
#endif
}

enum class ProbeResult { OPEN, CLOSED, TIMEOUT };

static ProbeResult connect_probe(uint32_t ip, int port, int timeout_ms) {
  struct sockaddr_in sa{};
  sa.sin_family = AF_INET;
  sa.sin_port = htons(static_cast<uint16_t>(port));
  sa.sin_addr.s_addr = htonl(ip);

#ifdef WIN32
  SOCKET fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd == INVALID_SOCKET) return ProbeResult::CLOSED;
  u_long nb = 1;
  ioctlsocket(fd, FIONBIO, &nb);
#else
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return ProbeResult::CLOSED;
  int flags = fcntl(fd, F_GETFL, 0);
  fcntl(fd, F_SETFL, flags | O_NONBLOCK);
#endif

  int nodelay = 1;
  setsockopt(static_cast<int>(fd), IPPROTO_TCP, TCP_NODELAY,
             reinterpret_cast<const char *>(&nodelay), sizeof(nodelay));

  /* Abortive close (RST, not FIN) so a successful probe does not park the
     local ephemeral port in TIME_WAIT. A dense mass scan that connects to
     many open ports would otherwise exhaust the ~16k Windows dynamic-port
     range within minutes and stall; SO_LINGER{1,0} returns the port
     immediately. Harmless for filtered/closed probes -- there is no
     established connection to linger over. (RST-on-close verified in
     fuzz/test_linger.cc.) */
  struct linger lg; lg.l_onoff = 1; lg.l_linger = 0;
  setsockopt(fd, SOL_SOCKET, SO_LINGER,
             reinterpret_cast<const char *>(&lg), sizeof(lg));

  os_profile_apply_socket(static_cast<intptr_t>(fd), AF_INET,
                          os_profile_get_for_target(
                              o.spoof_os,
                              os_profile_seed_from_ipv4(ip)));

  connect(fd, reinterpret_cast<struct sockaddr *>(&sa), sizeof(sa));

  ProbeResult result = ProbeResult::TIMEOUT;
  int sel;
#ifdef WIN32
  /* Windows fd_set is a count-bounded array of SOCKET handles, so adding a
     single socket is safe regardless of the handle's numeric value. */
  fd_set wset;
  FD_ZERO(&wset);
  FD_SET(fd, &wset);
  struct timeval tv;
  tv.tv_sec = timeout_ms / 1000;
  tv.tv_usec = (timeout_ms % 1000) * 1000;
  sel = select(static_cast<int>(fd) + 1, nullptr, &wset, nullptr, &tv);
#else
  /* poll(), NOT select(): on POSIX an fd_set is a fixed bitmask indexed by the
     fd VALUE and capped at FD_SETSIZE (1024). A high-concurrency sweep
     (KMAP_NETSCAN_CONCURRENCY up to 1024, which the perf guide recommends for
     filtered space) keeps ~that many sockets open at once, so fd values
     routinely climb past 1024 -- FD_SET(fd >= 1024, &set) then writes past the
     end of the fd_set and corrupts the stack. poll takes the fd by value in a
     one-element array with no FD_SETSIZE ceiling, so it scales to any fd. */
  struct pollfd pfd;
  pfd.fd = fd;
  pfd.events = POLLOUT;
  pfd.revents = 0;
  sel = poll(&pfd, 1, timeout_ms);
#endif
  if (sel > 0) {
    int err = 0;
    socklen_t elen = sizeof(err);
    getsockopt(fd, SOL_SOCKET, SO_ERROR,
               reinterpret_cast<char *>(&err), &elen);
    result = (err == 0) ? ProbeResult::OPEN : ProbeResult::CLOSED;
  }
  /* sel == 0 -> TIMEOUT (already the default).
   * sel < 0 -> select error; treat as CLOSED so the bail heuristic
   *           does not over-trigger on transient kernel hiccups. */
  if (sel < 0) result = ProbeResult::CLOSED;

#ifdef WIN32
  closesocket(fd);
#else
  close(fd);
#endif
  return result;
}

/* -----------------------------------------------------------------------
 * Main scan function
 * ----------------------------------------------------------------------- */

/* =====================================================================
 * Raw SYN discovery engine (masscan/zmap-style, stateless TX/RX).
 *
 * Replaces the connect() worker pool when raw packet access is available
 * (Npcap on Windows / root on POSIX, i.e. o.have_pcap && o.isr00t).  One TX
 * loop blasts SYNs across the (permuted) address space at the rate-limited
 * pace -- no thread-per-host, no connection state -- while a separate RX
 * thread captures SYN-ACKs, validates each one STATELESSLY via a cookie in
 * the TCP sequence number, and inserts opens straight into the shard DBs
 * through the SAME net_db_insert_host() seam the connect path uses.  So
 * enrichment / CVE / ASN / report all run unchanged on the result.
 *
 * Returns 0 if it ran the scan, -1 if raw setup failed (caller then falls
 * back to the connect() pool, so a box without raw access still works).
 * ===================================================================== */
#ifndef TH_SYN
#define TH_SYN 0x02
#endif
#ifndef TH_RST
#define TH_RST 0x04
#endif

/* Stateless SYN cookie: the TCP seq we send encodes (dst ip, dst port), so a
   returning SYN-ACK (whose ack == our seq + 1) can be validated by recomputing
   the cookie from the reply's source (ip,port) -- no per-probe table.  The
   per-run secret rejects stale replies from a previous scan and off-path forgery. */
static inline uint32_t raw_syn_cookie(uint32_t ip_host, uint16_t port, uint64_t secret) {
  uint64_t x = (uint64_t)ip_host * 0x9E3779B97F4A7C15ULL
             ^ ((uint64_t)port << 16) ^ secret;
  x ^= x >> 30; x *= 0xBF58476D1CE4E5B9ULL;
  x ^= x >> 27; x *= 0x94D049BB133111EBULL;
  x ^= x >> 31;
  return (uint32_t)x;
}

/* An open port found by the RX thread, buffered in memory during the blast and
   flushed to the shard DBs after the sweep (decoupled from the RX hot path so a
   per-open sqlite write no longer serialises discovery). 16 bytes. */
struct OpenRec { uint32_t ip; uint16_t port; int64_t ts; };

/* Insert every buffered open into the shard DBs (within the transaction the
   caller already opened on each shard -- see net_db_begin at the top of
   fast_syn_scan).  Swaps the buffer out under the lock so the RX thread can keep
   appending while the (single) writer thread does the sqlite work lock-free. */
static bool flush_opens(std::vector<sqlite3 *> &shards,
                        std::vector<OpenRec> &rx_opens, std::mutex &opens_mu) {
  std::vector<OpenRec> batch;
  { std::lock_guard<std::mutex> lk(opens_mu); batch.swap(rx_opens); }
  if (batch.empty()) return true;
  /* Group opens by shard, then bulk-insert each shard with ONE prepared
     statement reused across its rows.  Per-row net_db_insert_host re-compiled
     the UPSERT every call (~1.3 ms/row), which made flushing a dense /20's 8192
     opens take ~10 s -- the real reason raw lost to connect() on dense ranges. */
  std::vector<std::vector<NetDbOpen>> by_shard(shards.size());
  for (const auto &r : batch) {
    int s = net_shard_index(r.ip);
    if (s < 0 || s >= (int)shards.size() || !shards[s]) return false;
    by_shard[s].push_back({r.ip, (int)r.port, r.ts});
  }
  for (size_t s = 0; s < shards.size(); s++)
    if (!by_shard[s].empty() &&
        net_db_insert_opens_bulk(shards[s], by_shard[s].data(), by_shard[s].size()) < 0)
      return false;
  return true;
}

/* Batched, lock-free token-bucket wait for the single TX thread: acquire n
   tokens at once (one check per flushed batch instead of one per packet).
   Returns immediately when unlimited (the default).  No mutex -- only the TX
   thread touches the bucket. */
static void rate_wait_batch(RateLimiter &rl, int n,
                            const KmapPersistenceState &persistence) {
  if (rl.unlimited) return;
  while (!scan_interrupted && !persistence.failed()) {
    int64_t now = now_usec();
    double elapsed = (double)(now - rl.last_refill);
    rl.tokens += elapsed * rl.refill_rate;
    if (rl.tokens > rl.max_tokens) rl.tokens = rl.max_tokens;
    rl.last_refill = now;
    if (rl.tokens >= (double)n) { rl.tokens -= (double)n; return; }
#ifdef WIN32
    Sleep(1);
#else
    usleep(100);
#endif
  }
}

/* ---- Per-probe packet template (masscan/zmap-style) -----------------------
   The 54-byte Ethernet+IP+TCP SYN frame is constant except for the destination
   IP, destination port, and sequence (the cookie).  We build it ONCE via the
   canonical build_tcp_raw() (byte-for-byte parity with the per-packet path),
   then per probe patch only those three fields and fix the IP and TCP checksums
   INCREMENTALLY (RFC 1624) instead of rebuilding + re-summing the whole packet.
   That removes the 3 malloc/free + full checksum + per-call header build that
   capped the old TX loop near ~10k pps. */
#ifndef DLT_EN10MB
#define DLT_EN10MB 1
#endif

/* RFC 1624: update a one's-complement checksum HC when a 16-bit header word
   changes from old_word to new_word.  Works in the same big-endian word space
   the checksum is stored in, so it stays consistent with the on-wire bytes. */
static inline uint16_t csum_patch(uint16_t hc, uint16_t old_word, uint16_t new_word) {
  uint32_t sum = (uint16_t)~hc;       /* ~HC  */
  sum += (uint16_t)~old_word;         /* + ~m */
  sum += new_word;                    /* + m' */
  while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
  return (uint16_t)~sum;
}

/* Frame field offsets for DLT_EN10MB (eth=14, ip=20, tcp=20). */
enum {
  ST_IP        = 14,
  ST_IP_CSUM   = 14 + 10,   /* IP header checksum     */
  ST_IP_DST    = 14 + 16,   /* IP destination address */
  ST_TCP_DPORT = 34 + 2,    /* TCP destination port   */
  ST_TCP_SEQ   = 34 + 4,    /* TCP sequence number    */
  ST_TCP_CSUM  = 34 + 16    /* TCP checksum           */
};

static inline uint16_t st_rd16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static inline void st_wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static inline void st_wr32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

struct SynTemplate {
  bool     usable;        /* false if datalink isn't Ethernet -> per-packet fallback */
  uint8_t  frame[54];     /* eth(14) + ip(20) + tcp(20), no options/payload */
  uint16_t base_ip_sum;   /* IP checksum with dst IP = 0            */
  uint16_t base_tcp_sum;  /* TCP checksum with dst IP/dport/seq = 0 */
};

static void syn_template_init(SynTemplate &t, const struct eth_nfo &eth,
                              const struct in_addr &src, uint16_t sport,
                              int ttl, uint16_t ipid, int datalink) {
  memset(&t, 0, sizeof(t));
  if (datalink != DLT_EN10MB) { t.usable = false; return; }

  /* Ethernet header: dst mac | src mac | 0x0800 (IPv4). */
  memcpy(t.frame + 0, eth.dstmac, 6);
  memcpy(t.frame + 6, eth.srcmac, 6);
  t.frame[12] = 0x08; t.frame[13] = 0x00;

  /* IP+TCP via the canonical builder.  victim 0.0.0.0 and dport 0 are already
     the "base" for those fields; the placeholder seq we subtract out below. */
  struct in_addr victim0; victim0.s_addr = 0;
  const uint32_t PLACEHOLDER_SEQ = 0xDEADBEEFu;
  u32 plen = 0;
  u8 *iptcp = build_tcp_raw(&src, &victim0, ttl, ipid, 0 /*tos*/, true /*df*/,
                            nullptr, 0, sport, 0 /*dport*/,
                            PLACEHOLDER_SEQ, 0 /*ack*/, 0 /*reserved*/, TH_SYN,
                            1024 /*window*/, 0 /*urp*/, nullptr, 0, nullptr, 0, &plen);
  if (!iptcp || plen != 40) { if (iptcp) free(iptcp); t.usable = false; return; }
  memcpy(t.frame + ST_IP, iptcp, 40);
  free(iptcp);

  /* Cache the base checksums.  dst IP and dport are already 0 in the frame, so
     their contribution is already absent; the placeholder seq is present, so
     subtract it out to get the seq=0 base. */
  uint16_t ip_sum  = st_rd16(t.frame + ST_IP_CSUM);
  uint16_t tcp_sum = st_rd16(t.frame + ST_TCP_CSUM);
  tcp_sum = csum_patch(tcp_sum, (uint16_t)(PLACEHOLDER_SEQ >> 16), 0);
  tcp_sum = csum_patch(tcp_sum, (uint16_t)(PLACEHOLDER_SEQ & 0xFFFF), 0);
  t.base_ip_sum  = ip_sum;
  t.base_tcp_sum = tcp_sum;

  /* Zero the mutable fields in the stored frame (overwritten per probe anyway). */
  st_wr32(t.frame + ST_IP_DST, 0);
  st_wr16(t.frame + ST_TCP_DPORT, 0);
  st_wr32(t.frame + ST_TCP_SEQ, 0);
  t.usable = true;
}

/* Patch dst IP, dst port, and seq (all host order) into a 54-byte output frame
   and fix both checksums incrementally.  out must be at least 54 bytes. */
static inline void syn_template_patch(const SynTemplate &t, uint8_t *out,
                                      uint32_t ip, uint16_t port, uint32_t cookie) {
  memcpy(out, t.frame, 54);
  st_wr32(out + ST_IP_DST, ip);
  st_wr16(out + ST_TCP_DPORT, port);
  st_wr32(out + ST_TCP_SEQ, cookie);

  uint16_t ih = (uint16_t)(ip >> 16),     il = (uint16_t)(ip & 0xFFFF);
  uint16_t sh = (uint16_t)(cookie >> 16), sl = (uint16_t)(cookie & 0xFFFF);

  /* IP checksum: only dst IP changed (from 0). */
  uint16_t ips = csum_patch(t.base_ip_sum, 0, ih);
  ips = csum_patch(ips, 0, il);
  st_wr16(out + ST_IP_CSUM, ips);

  /* TCP checksum: dst IP (pseudo-header), dst port, seq changed (all from 0). */
  uint16_t ts = csum_patch(t.base_tcp_sum, 0, ih);
  ts = csum_patch(ts, 0, il);
  ts = csum_patch(ts, 0, port);
  ts = csum_patch(ts, 0, sh);
  ts = csum_patch(ts, 0, sl);
  st_wr16(out + ST_TCP_CSUM, ts);
}

/* RX state shared with the pcap_dispatch callback (one RX thread, so the only
   lock is opens_mu guarding the open buffer against the spill writer). */
/* Bounded SYN-ACK retransmit dedup.
 *
 * This set only has to answer "have I seen this (ip,port) *recently*", because
 * the sole thing it protects against is a host retransmitting its SYN-ACK --
 * which happens within ~10 s of the first one.  The old std::set retained one
 * node per distinct open for the ENTIRE sweep, so on an internet-scale run it
 * grew without bound in the RX thread and could outweigh the whole rest of the
 * engine, defeating the explicit KMAP_RAWSYN_MAX_OPENS cap that bounds the
 * adjacent open-record buffer (this is a 32-bit binary; that is address space
 * it cannot spare).
 *
 * Two generations rotated on a wall clock give a hard bound with no behavioural
 * change: a key inserted within the last RAWSYN_DEDUP_WINDOW_US is guaranteed
 * still present (6x margin over the retransmit window), so a retransmit can
 * never be mistaken for a new open.  That matters beyond memory -- a false
 * "new open" re-anchors drain_anchor_us below, and letting retransmits do that
 * is exactly the ~14 s drain hang the RX loop's comment warns about.  Capacity
 * eviction was rejected for that reason: it can drop a two-second-old key. */
static const int64_t RAWSYN_DEDUP_WINDOW_US = 60 * 1000000LL;

struct RecentOpenSet {
  std::unordered_set<uint64_t> cur, prev;
  int64_t rotate_at_us = 0;

  /* True when `key` is newly seen (i.e. a genuine new open). */
  bool insert_new(uint64_t key, int64_t now_us) {
    if (rotate_at_us == 0)
      rotate_at_us = now_us + RAWSYN_DEDUP_WINDOW_US;
    if (now_us >= rotate_at_us) {
      prev.swap(cur);        /* drop the older generation, keep the newer */
      cur.clear();
      rotate_at_us = now_us + RAWSYN_DEDUP_WINDOW_US;
    }
    if (cur.find(key) != cur.end() || prev.find(key) != prev.end())
      return false;
    cur.insert(key);
    return true;
  }
};

struct RawRxCtx {
  int l2off;
  uint64_t secret;
  RecentOpenSet *seen;
  std::vector<OpenRec> *rx_opens;
  std::mutex *opens_mu;
  std::atomic<uint64_t> *opens;
  int64_t *drain_anchor_us;   /* bumped on each NEW open */
  bool manual_rst;
  const struct eth_nfo *eth;
  struct in_addr src_in;
  uint16_t src_port;
  int ttl;
  bool verbose;
};

/* pcap_dispatch callback: validate one captured frame's SYN-ACK cookie, dedup,
   and buffer the open.  pcap_dispatch hands us a whole kernel-read batch per
   call, so the per-packet kernel round-trip that capped pcap_next_ex at
   ~1.5k pkt/s on Npcap is amortised across the batch. */
static void raw_rx_cb(u_char *user, const struct pcap_pkthdr *h, const u_char *bytes) {
  RawRxCtx *c = reinterpret_cast<RawRxCtx *>(user);
  if (!h || !bytes || h->caplen <= (bpf_u_int32)c->l2off) return;
  const u8 *ipp = bytes + c->l2off;
  unsigned int iplen = h->caplen - (unsigned)c->l2off;
  if (iplen < 40) return;
  unsigned ihl = (ipp[0] & 0x0f) * 4;
  if (ihl < 20 || iplen < ihl + 20) return;
  const u8 *t = ipp + ihl;
  if ((t[13] & 0x12) != 0x12) return;  /* not SYN+ACK */
  uint32_t rip = ((uint32_t)ipp[12] << 24) | ((uint32_t)ipp[13] << 16) |
                 ((uint32_t)ipp[14] << 8) | (uint32_t)ipp[15];
  uint16_t rport = ((uint16_t)t[0] << 8) | t[1];
  uint32_t rack = ((uint32_t)t[8] << 24) | ((uint32_t)t[9] << 16) |
                  ((uint32_t)t[10] << 8) | (uint32_t)t[11];
  if (rack - 1 != raw_syn_cookie(rip, rport, c->secret)) return;  /* not ours */
  uint64_t key = ((uint64_t)rip << 16) | (uint64_t)rport;
  int64_t now_us = now_usec();
  if (!c->seen->insert_new(key, now_us)) return;  /* retransmit -- handled */
  *c->drain_anchor_us = now_us;                   /* NEW open extends the drain */
  if (c->manual_rst) {
    struct in_addr rvictim;
    rvictim.s_addr = htonl(rip);
    send_tcp_raw(-1, c->eth, &c->src_in, &rvictim, c->ttl, true,
                 nullptr, 0, c->src_port, rport, rack, 0, 0, TH_RST, 0, 0,
                 nullptr, 0, nullptr, 0);
  }
  {
    std::lock_guard<std::mutex> lk(*c->opens_mu);
    c->rx_opens->push_back({rip, rport, (int64_t)time(nullptr)});
    if (c->verbose) {
      std::string s = u32_to_ip(rip);
      log_write(LOG_STDOUT, "  OPEN %s:%u\n", s.c_str(), (unsigned)rport);
    }
  }
  c->opens->fetch_add(1, std::memory_order_relaxed);
}

static int run_raw_syn_engine(std::vector<sqlite3 *> &shards,
                              const std::vector<int> &ports, int rate_pps,
                              const std::vector<ExcludeRange> &excludes,
                              uint32_t target_base, uint64_t target_count,
                              ScanCheckpoint &cp, uint64_t scan_end,
                              uint64_t seed, const char *data_dir,
                              KmapPersistenceState &persistence) {
  // Own every handle acquired below, including exceptions before threads start
  // or after they join. The worker helpers never unwind with a live worker.
  struct HandleOwner {
    bool cached = false;
    pcap_t *capture = nullptr;
    netutil_eth_t *reset = nullptr;
    std::vector<netutil_eth_t *> extra;
    void close_extra() {
      for (auto *handle : extra) netutil_eth_close(handle);
      extra.clear();
    }
    ~HandleOwner() {
      close_extra();
      if (reset) netutil_eth_close(reset);
      if (capture) pcap_close(capture);
      if (cached) eth_close_cached();
    }
  } handles;
  /* ---- 1. Route to the internet: device, source IP, next-hop (gateway) ---- */
  struct sockaddr_storage dstss;
  memset(&dstss, 0, sizeof(dstss));
  struct sockaddr_in *d4 = reinterpret_cast<struct sockaddr_in *>(&dstss);
  d4->sin_family = AF_INET;
  d4->sin_addr.s_addr = htonl(0x08080808u);  /* 8.8.8.8 -- representative public dst */
  struct route_nfo rnfo;
  memset(&rnfo, 0, sizeof(rnfo));
  if (kmap_route_dst(&dstss, &rnfo) != 1) {
    log_write(LOG_STDOUT, "  raw: no route to the internet; using connect() mode\n");
    return -1;
  }
  struct in_addr src_in = reinterpret_cast<struct sockaddr_in *>(&rnfo.srcaddr)->sin_addr;
  struct sockaddr_storage nh = rnfo.direct_connect ? dstss : rnfo.nexthop;

  /* ---- 2. Resolve the next-hop MAC + open the L2 send handle ---- */
  u8 dstmac[6];
  if (!getNextHopMAC(rnfo.ii.devfullname, rnfo.ii.mac, &rnfo.srcaddr, &nh, dstmac)) {
    log_write(LOG_STDOUT, "  raw: could not resolve next-hop MAC; using connect() mode\n");
    return -1;
  }
  netutil_eth_t *ethsd = eth_open_cached(rnfo.ii.devfullname);
  if (!ethsd) {
    log_write(LOG_STDOUT, "  raw: could not open the ethernet device; using connect() mode\n");
    return -1;
  }
  handles.cached = true;
  struct eth_nfo eth;
  memset(&eth, 0, sizeof(eth));
  memcpy(eth.srcmac, rnfo.ii.mac, 6);
  memcpy(eth.dstmac, dstmac, 6);
  eth.ethsd = ethsd;
  strncpy(eth.devname, rnfo.ii.devfullname, sizeof(eth.devname) - 1);

  /* ---- 3. Open the pcap RX handle with a tight SYN-ACK filter ---- */
  /* Buffered (NOT immediate-mode) capture with a big kernel buffer: the RX must
     absorb a dense range's whole SYN-ACK burst and read it in batches.  Immediate
     mode delivers one packet per kernel round-trip (~0.8 ms), which capped the RX
     at ~1200 pkt/s and made a dense /20 take ~13 s. */
  pcap_t *pd = my_pcap_open_live_buffered(rnfo.ii.devfullname, 100, 0, 100,
                                          32 * 1024 * 1024);
  if (!pd) {
    log_write(LOG_STDOUT, "  raw: could not open pcap for receive; using connect() mode\n");
    return -1;
  }
  handles.capture = pd;
  /* Single source port keeps the filter tight; the cookie validates the rest. */
  uint16_t src_port = static_cast<uint16_t>(40000 + (seed & 0x3FFF));
  char myip[INET_ADDRSTRLEN];
  inet_ntop(AF_INET, &src_in, myip, sizeof(myip));
  char filt[256];
  snprintf(filt, sizeof(filt),
           "tcp and dst host %s and dst port %u and (tcp[13] & 0x12) = 0x12",
           myip, (unsigned)src_port);
  set_pcap_filter(rnfo.ii.devfullname, pd, "%s", filt);

  uint64_t secret = seed * 0xD6E8FEB86659FD93ULL + 0xA0761D6478BD642FULL;
  uint32_t src_ip_host = ntohl(src_in.s_addr);

  char ratebuf[32];
  if (rate_pps > 0) snprintf(ratebuf, sizeof(ratebuf), "%d pps", rate_pps);
  else              snprintf(ratebuf, sizeof(ratebuf), "unlimited");
  log_write(LOG_STDOUT,
    "\n  Raw SYN engine: dev=%s src=%s sport=%u rate=%s (no thread-per-host)\n",
    rnfo.ii.devfullname, myip, (unsigned)src_port, ratebuf);

  std::atomic<bool> tx_done{false};
  std::atomic<uint64_t> opens{0};
  std::atomic<uint64_t> sent{0};
  /* Totals already recorded before a --net-resume; the counters above are
     this run's (they also drive the live rate), so checkpoints add both. */
  const uint64_t base_sent = cp.packets_sent, base_opens = cp.hosts_found;

  /* Opens are buffered here during the blast and flushed to the shard DBs after
     the sweep (or periodically when the buffer grows), NOT written one-per-open
     on the RX hot path.  That decoupling is what lets the raw engine win on
     dense ranges too (the old per-open sqlite write cost ~1.3 ms each).  The RX
     thread is the only appender; the TX/main thread is the only DB writer, so
     opens_mu guards just the vector (swapped out cheaply in flush_opens). */
  std::vector<OpenRec> rx_opens;
  rx_opens.reserve(8192);
  std::mutex opens_mu;
  std::mutex persistence_mu;
  /* The kernel auto-RSTs an unsolicited SYN-ACK arriving on our unbound source
     port (RFC 793), so the half-open connection is torn down for free and an
     explicit RST per open is redundant -- masscan/zmap omit it in stateless
     mode for exactly this reason.  Dropping it removes a full build+checksum+
     send from the RX hot path.  Set KMAP_RAWSYN_MANUAL_RST=1 to restore the
     explicit RST (e.g. if a host's stack is seen retransmitting SYN-ACKs). */
  bool manual_rst = (getenv("KMAP_RAWSYN_MANUAL_RST") != nullptr);
  /* Dedicated L2 send handle for the RX thread's manual RSTs.  The RX path must
     NOT share TX thread 0's handle (ethsd / txh[0]): libpcap/dnet send handles
     are not safe for concurrent use, and TX thread 0 blasts SYNs on ethsd for
     the whole sweep (the very reason each extra TX thread opens its own handle
     below).  Open a private handle here, driven solely by the single RX thread,
     so the RST send never races the TX send.  If it can't be opened, disable
     manual RST rather than race the shared handle -- the kernel auto-RSTs the
     unsolicited SYN-ACK anyway, so dropping the explicit RST is safe. */
  netutil_eth_t *rst_handle = nullptr;
  struct eth_nfo rst_eth = eth;
  if (manual_rst) {
    rst_handle = netutil_eth_open(rnfo.ii.devfullname);
    handles.reset = rst_handle;
    if (rst_handle) {
      rst_eth.ethsd = rst_handle;
    } else {
      manual_rst = false;
      log_write(LOG_STDOUT,
        "  raw: KMAP_RAWSYN_MANUAL_RST set but a dedicated RST send handle could "
        "not be opened; relying on the kernel auto-RST instead.\n");
    }
  }
  /* Hard cap on buffered opens before a forced spill, so an extreme dense sweep
     can't grow rx_opens without bound between the 60 s checkpoints. 1,000,000
     opens ~= 16 MB. Tunable. */
  size_t max_opens = 1000000;
  if (const char *e = getenv("KMAP_RAWSYN_MAX_OPENS")) {
    long v = atol(e);
    if (v >= 1000 && v <= 100000000L) max_opens = (size_t)v;
  }

  /* Post-TX drain window: after the TX loop finishes, keep reading until this
   * many ms elapse with no NEW open discovered (TIME-based, not empty-read
   * counted).  This must be time-based: on a dense range the hosts retransmit
   * SYN-ACKs for their half-open connections for ~10 s, so readip_pcap() keeps
   * returning packets (never an empty read) -- a count-of-empty-reads drain
   * would never fire and the scan would hang ~14 s on retransmit noise.  Tracking
   * "time since the last NEW open" instead means deduped retransmits cannot keep
   * the drain alive, while a genuine late FIRST response (a straggler) is a new
   * open and does extend it.  The window is anchored at TX-completion so a final
   * in-flight response still gets a full drain_ms to arrive.  Default 2000 ms. */
  int drain_ms = 2000;
  if (const char *e = getenv("KMAP_RAWSYN_DRAIN_MS")) {
    int v = atoi(e);
    if (v >= 100 && v <= 60000) drain_ms = v;
  }

  /* Link-layer header length of the RX handle, so we can read frames directly
     with pcap_next_ex (see the RX loop).  Ethernet is the internet-scan case. */
  int rx_dl = pcap_datalink(pd);
  int l2off = (rx_dl == DLT_NULL) ? 4 : (rx_dl == DLT_RAW) ? 0 : 14;

  /* ---- 4. RX thread: validate SYN-ACK cookies, buffer opens ---- */
  auto rx_worker = [&](size_t) {
    /* `seen` dedups SYN-ACK retransmits over a rolling recency window, so it
       is bounded by the opens found in that window rather than by the whole
       sweep. Single RX thread -> no lock on it. */
    RecentOpenSet seen;
    const int64_t drain_us = (int64_t)drain_ms * 1000;
    int64_t drain_anchor_us = now_usec();  /* last NEW open, or TX-completion */
    bool tx_anchored = false;
    RawRxCtx ctx{ l2off, secret, &seen, &rx_opens, &opens_mu, &opens,
                  &drain_anchor_us, manual_rst, manual_rst ? &rst_eth : &eth,
                  src_in, src_port, o.ttl ? o.ttl : 64, o.verbose != 0 };
    while (!scan_interrupted && !persistence.failed()) {
      /* pcap_dispatch processes a whole kernel-read batch per call (callback per
         packet), so the per-packet kernel round-trip that capped pcap_next_ex /
         readip_pcap at ~1.5k pkt/s on Npcap is amortised across the batch.  We do
         NOT use readip_pcap(): on Windows it toggles pcap non-blocking mode twice
         per packet.  pd is a buffered handle (my_pcap_open_live_buffered), so a
         dense range's SYN-ACK burst is captured and drained in big batches. */
      int n = pcap_dispatch(pd, 1024, raw_rx_cb, reinterpret_cast<u_char *>(&ctx));
      if (n == PCAP_ERROR) break;  /* capture handle died */
      /* Re-anchor the drain window to the moment TX finished, so a final
         in-flight SYN-ACK still gets a full drain_ms; a NEW open (in the callback)
         pushes it out further, deduped retransmits do not. */
      if (tx_done.load(std::memory_order_acquire)) {
        if (!tx_anchored) { tx_anchored = true; drain_anchor_us = now_usec(); }
        if (now_usec() - drain_anchor_us >= drain_us) break;  /* drain_ms since last NEW open */
      }
    }
  };

  /* ---- 5. TX: blast SYNs across the permuted space ----
     One or more TX threads (KMAP_RAWSYN_TX_THREADS, default 1).  A single Npcap
     send handle saturates near ~70-75k pps on a typical NIC; sharding the
     address space across N threads, each with its OWN send handle, pushes the
     aggregate toward the adapter's packet-rate ceiling (zmap's multi-sender
     trick).  Thread t walks idx = start+t, start+t+N, ... so the union covers
     the whole range with no overlap; permute_ip()/target_base are stateless, so
     the split needs no shared cursor. */
  int datalink = netutil_eth_datalink(ethsd);
  SynTemplate tpl;
  syn_template_init(tpl, eth, src_in, src_port, o.ttl ? o.ttl : 64,
                    (uint16_t)(seed & 0xFFFF), datalink);
  bool use_tpl = tpl.usable;

  /* Frames accumulated before one transmit (Windows pcap_sendqueue = one kernel
     call per batch) or one throttle check (POSIX per-frame send). Env-tunable. */
  int batch = 64;
  if (const char *e = getenv("KMAP_RAWSYN_BATCH")) {
    int v = atoi(e);
    if (v >= 1 && v <= 1024) batch = v;
  }

  int tx_threads = 1;
  if (const char *e = getenv("KMAP_RAWSYN_TX_THREADS")) {
    int v = atoi(e);
    if (v >= 1 && v <= 16) tx_threads = v;
  }

  /* One send handle per TX thread.  Thread 0 reuses the cached handle; extra
     threads open their own (a single handle is not safe for concurrent send). */
  std::vector<netutil_eth_t *> txh(tx_threads, nullptr);
  handles.extra.reserve(static_cast<size_t>(tx_threads - 1));
  txh[0] = ethsd;
  for (int t = 1; t < tx_threads; t++) {
    txh[t] = netutil_eth_open(rnfo.ii.devfullname);
    if (!txh[t]) {  /* couldn't open an extra handle -> degrade to one thread */
      handles.close_extra();
      tx_threads = 1;
      txh.resize(1);
      log_write(LOG_STDOUT, "  raw: extra TX handle open failed; using 1 TX thread\n");
      break;
    }
    handles.extra.push_back(txh[t]);
  }

  log_write(LOG_STDOUT, "  TX mode: %s, batch=%d, tx-threads=%d\n",
            use_tpl ? "templated+batched" : "per-packet (fallback)",
            batch, tx_threads);

  const uint64_t start_index = cp.next_index;
  std::unique_ptr<std::atomic<uint64_t>[]> tx_cur(new std::atomic<uint64_t>[tx_threads]);
  for (int t = 0; t < tx_threads; t++)
    tx_cur[t].store(start_index, std::memory_order_relaxed);

  time_t scan_start = time(nullptr);

  /* The per-thread TX worker.  `leader` (thread 0) also prints status and writes
     periodic checkpoints; the others just send. */
  auto tx_worker = [&](int t, bool leader) {
    netutil_eth_t *h = txh[t];
    RateLimiter rl;
    /* Split the global rate across the TX threads so the aggregate honours
       --rate; unlimited (the default) stays unlimited per thread. */
    rate_init(rl, rate_pps > 0 ? (rate_pps / tx_threads > 0 ? rate_pps / tx_threads : 1) : 0);
    if (!rl.unlimited && rl.max_tokens < (double)batch) rl.max_tokens = (double)batch;

    bool tpl_ok = use_tpl;
#ifdef WIN32
    pcap_t *pt = tpl_ok ? (pcap_t *)netutil_eth_pcap_handle(h) : nullptr;
    pcap_send_queue *sq = nullptr;
    std::unique_ptr<pcap_send_queue, decltype(&pcap_sendqueue_destroy)>
        owned_sq(nullptr, &pcap_sendqueue_destroy);
    if (tpl_ok && pt) {
      unsigned slot = (unsigned)(sizeof(struct pcap_pkthdr) + 54);
      sq = pcap_sendqueue_alloc((unsigned)batch * slot + 128);
      owned_sq.reset(sq);
    }
#else
    std::vector<uint8_t> pbuf;
    if (tpl_ok) pbuf.resize((size_t)batch * 54);
    size_t pcount = 0;
#endif
    uint8_t fbuf[54];
    size_t inbatch = 0;
    time_t last_ckpt = scan_start, last_status = scan_start;

    /* Flush the accumulated batch (templated path), pacing first. */
    auto flush_tx = [&]() {
      if (!inbatch || persistence.failed()) return;
      rate_wait_batch(rl, (int)inbatch, persistence);
      if (persistence.failed()) return;
#ifdef WIN32
      if (sq) { pcap_sendqueue_transmit(pt, sq, 0); sq->len = 0; }
#else
      for (size_t k = 0; k < pcount; k++) netutil_eth_send(h, &pbuf[k * 54], 54);
      pcount = 0;
#endif
      inbatch = 0;
    };

    for (uint64_t idx = start_index + (uint64_t)t;
         idx < scan_end && !scan_interrupted && !persistence.failed();
         idx += (uint64_t)tx_threads) {
      uint32_t ip = (target_count > 0)
                      ? static_cast<uint32_t>(target_base + idx)
                      : permute_ip(idx, seed);
      tx_cur[t].store(idx, std::memory_order_relaxed);
      if (ip == src_ip_host || is_excluded(ip, excludes)) continue;
      struct in_addr victim;
      victim.s_addr = htonl(ip);
      for (size_t pi = 0; pi < ports.size(); pi++) {
        if (scan_interrupted || persistence.failed()) break;
        uint32_t cookie = raw_syn_cookie(ip, (uint16_t)ports[pi], secret);
        if (tpl_ok) {
          syn_template_patch(tpl, fbuf, ip, (uint16_t)ports[pi], cookie);
#ifdef WIN32
          if (sq) {
            struct pcap_pkthdr ph;
            memset(&ph, 0, sizeof(ph));
            ph.caplen = 54; ph.len = 54;
            pcap_sendqueue_queue(sq, &ph, fbuf);
          } else {
            pcap_inject(pt, fbuf, 54);   /* no sendqueue -> per-frame inject */
          }
#else
          memcpy(&pbuf[pcount * 54], fbuf, 54);
          pcount++;
#endif
          sent.fetch_add(1, std::memory_order_relaxed);
          if (++inbatch >= (size_t)batch) flush_tx();
        } else {
          struct eth_nfo eth_h = eth;
          eth_h.ethsd = h;
          rate_wait_batch(rl, 1, persistence);
          if (persistence.failed()) break;
          send_tcp_raw(-1, &eth_h, &src_in, &victim, o.ttl ? o.ttl : 64, true,
                       nullptr, 0, src_port, (u16)ports[pi],
                       cookie, 0, 0, TH_SYN, 1024, 0, nullptr, 0, nullptr, 0);
          sent.fetch_add(1, std::memory_order_relaxed);
        }
      }
      if (leader) {
        time_t nowt = time(nullptr);
        if (nowt - last_status >= 10) {
          double el = (double)(nowt - scan_start) + 0.001;
          double pct = scan_end > start_index
                         ? 100.0 * (double)(idx - start_index) / (double)(scan_end - start_index)
                         : 100.0;
          if (pct > 100.0) pct = 100.0;
          log_write(LOG_STDOUT,
            "  raw: %.1f%% | sent %llu | open %llu | %.0f pps\n",
            pct, (unsigned long long)sent.load(), (unsigned long long)opens.load(),
            (double)sent.load() / el);
          last_status = nowt;
          /* Hard memory guard: spill if the open buffer grew past the cap
             between checkpoints (keeps the open set bounded on dense sweeps). */
          size_t cur;
          { std::lock_guard<std::mutex> lk(opens_mu); cur = rx_opens.size(); }
          if (cur >= max_opens) {
            std::lock_guard<std::mutex> boundary_lock(persistence_mu);
            if (persistence.failed()) break;
            if (!flush_opens(shards, rx_opens, opens_mu))
              discovery_storage_error(persistence, "buffered result write");
            if (persistence.failed() ||
                !persist_discovery(shards, persistence, true, data_dir, cp, nullptr)) break;
          }
        }
        if (nowt - last_ckpt >= 60) {
          std::lock_guard<std::mutex> boundary_lock(persistence_mu);
          if (persistence.failed()) break;
          /* Persist buffered opens into the open shard transactions at the same
             60 s cadence the per-open path used, then checkpoint at the lowest
             index any thread has not yet passed. */
          if (!flush_opens(shards, rx_opens, opens_mu)) {
            discovery_storage_error(persistence, "buffered result write");
            break;
          }
          uint64_t lo = scan_end;
          for (int u = 0; u < tx_threads; u++) {
            uint64_t v = tx_cur[u].load(std::memory_order_relaxed);
            if (v < lo) lo = v;
          }
          ScanCheckpoint candidate = cp;
          candidate.next_index = lo;
          candidate.packets_sent = base_sent + sent.load();
          candidate.hosts_found = base_opens + opens.load();
          candidate.last_save = nowt;
          if (!persist_discovery(shards, persistence, true, data_dir, cp, &candidate)) break;
          last_ckpt = nowt;
        }
      }
    }
    flush_tx();
  };

  // All handles are ready before RX starts. Nested groups keep the leader on
  // this thread and join every TX worker before announcing TX completion.
  auto stop = [&]() noexcept {
    std::lock_guard<std::mutex> boundary_lock(persistence_mu);
    persistence.fail();
  };
  auto raw_result = kmap_run_joined_workers_with_monitor(1, rx_worker, stop, [&]() {
    auto tx_result = kmap_run_joined_workers_with_monitor(
        static_cast<size_t>(tx_threads - 1),
        [&](size_t t) { tx_worker(static_cast<int>(t + 1), false); }, stop,
        [&]() { tx_worker(0, true); });
    if (tx_result.error)
      fprintf(stderr, "net-scan: ERROR: raw worker startup/execution failed.\n");
    tx_done.store(true, std::memory_order_release);
  });
  if (raw_result.error)
    fprintf(stderr, "net-scan: ERROR: raw receive/coordinator startup/execution failed.\n");

  /* RX has joined: drain the remaining buffered opens into the (still-open)
     shard transactions.  The caller commits them (see the fast_syn_scan tail),
     then enrichment / CVE / report run unchanged over the same shard DBs. */
  if (!persistence.failed() && !flush_opens(shards, rx_opens, opens_mu))
    discovery_storage_error(persistence, "final buffered result write");

  /* Resume point: the lowest index any thread had not yet passed.  Everything
     below it was sent; a few duplicates above it on resume are harmless (SYNs
     are idempotent and opens dedup). */
  if (!persistence.failed() && scan_interrupted) {
    uint64_t lo = scan_end;
    for (int t = 0; t < tx_threads; t++) {
      uint64_t v = tx_cur[t].load(std::memory_order_relaxed);
      if (v < lo) lo = v;
    }
    cp.next_index = lo;
  } else if (!persistence.failed()) {
    /* scan_end is the exclusive end of what this run actually swept, which is
       the correct resume point in every case: a bounded CIDR ends at
       target_count, a full sweep ends at IP_SPACE, and a --net-max-ips sample
       ends at start_index+take.  Writing IP_SPACE unconditionally for the
       no-target case ignored max_ips and claimed the whole 2^32 permutation
       space had been covered after a 100k-IP sample, so the next --net-resume
       computed avail=0 and swept ZERO indices -- permanently, since the
       poisoned value is re-saved every run.  (The connect path below documents
       the same intent for its own sample case.) */
    cp.next_index = scan_end;
  }
  cp.packets_sent = base_sent + sent.load();
  cp.hosts_found = base_opens + opens.load();

  // Positive errors are terminal. Only negative setup results permit fallback.
  return persistence.failed() ? 1 : 0;
}

int fast_syn_scan(const char *data_dir,
                  const std::vector<int> &ports,
                  int rate_pps,
                  const std::vector<ExcludeRange> &excludes,
                  bool resume,
                  uint64_t max_ips,
                  uint32_t target_base,
                  uint64_t target_count) {
  if (ports.empty()) {
    fprintf(stderr, "net-scan: no ports to scan\n");
    return 1;
  }

  /* Warn on a very high send ceiling.  This is a permitted setting (the cap is
     1e9 pps), but at these rates the operator must have the authorization, the
     link capacity, and -- crucially -- a high enough KMAP_NETSCAN_CONCURRENCY
     for the connect()-model probe rate to actually approach it.  At default
     concurrency the rate ceiling never engages, so a huge --rate alone changes
     nothing (see docs/performance-roadmap.md). */
  if (rate_pps > 1000000) {
    fprintf(stderr,
      "net-scan: NOTE: --rate %d pps is very high. Ensure you have "
      "authorization and link capacity; actual throughput is bounded by "
      "KMAP_NETSCAN_CONCURRENCY (the connect() model), not by --rate alone.\n",
      rate_pps);
  }

  /* Create data directory */
#ifdef WIN32
  _mkdir(data_dir);
#else
  mkdir(data_dir, 0755);
#endif

  /* Open all shard databases */
  auto shards = open_all_shards(data_dir);
  int shards_ok = 0;
  for (auto *db : shards) if (db) shards_ok++;
  if (shards_ok != NET_SHARD_COUNT) {
    fprintf(stderr, "net-scan: failed to open all shard databases (%d/%d); refusing to discard results.\n",
            shards_ok, NET_SHARD_COUNT);
    close_all_shards(shards);
    return 1;
  }
  KmapPersistenceState persistence;

  /* Load checkpoint if resuming */
  ScanCheckpoint cp{};
  cp.next_index = 0;
  cp.packets_sent = 0;
  cp.hosts_found = 0;
  cp.seed = 0;
  cp.last_save = time(nullptr);

  bool resumed = false;
  if (resume) {
    const auto checkpoint_status = load_checkpoint_status(data_dir, cp);
    if (checkpoint_status == CheckpointLoadStatus::Loaded) {
      /* A checkpoint that indicates progress but lacks a seed cannot
       * be resumed safely -- without the original permutation seed the
       * scanner would walk a different IP order, leaving some IPs
       * never scanned and others scanned twice. Older checkpoints
       * from before seed tracking land here. */
      if (cp.seed == 0 && cp.next_index > 0) {
        fprintf(stderr,
          "net-scan: ERROR: checkpoint at %s shows progress (index %llu) "
          "but has no permutation seed; cannot resume safely. Delete the "
          "checkpoint and restart, or use a checkpoint from a newer kmap "
          "build that records the seed.\n",
          checkpoint_path(data_dir).c_str(),
          (unsigned long long)cp.next_index);
        close_all_shards(shards);
        return 1;
      }
      /* Reset last_save to "now" so ETA calculations measure rate
       * since-resume rather than since-original-checkpoint (which
       * could be days ago and produces a useless "calculating..."
       * for the first 60 s post-resume). */
      cp.last_save = time(nullptr);
      log_write(LOG_STDOUT, "net-scan: Resuming from index %llu (%llu packets sent, %llu hosts found)\n",
                (unsigned long long)cp.next_index,
                (unsigned long long)cp.packets_sent,
                (unsigned long long)cp.hosts_found);
      resumed = true;
    } else if (checkpoint_status == CheckpointLoadStatus::Missing) {
      log_write(LOG_STDOUT, "net-scan: No checkpoint found, starting fresh\n");
    } else {
      fprintf(stderr, "net-scan: ERROR: checkpoint exists or cannot be read, but no valid record is recoverable; refusing to restart over it.\n");
      close_all_shards(shards);
      return 1;
    }
  }

  /* Set up rate limiter */
  RateLimiter rl;
  rate_init(rl, rate_pps);

  /* Set up interrupt handler */
#ifndef WIN32
  struct sigaction sa_old, sa_new;
  memset(&sa_new, 0, sizeof(sa_new));
  sa_new.sa_handler = sigint_handler;
  sigaction(SIGINT, &sa_new, &sa_old);
#else
  SetConsoleCtrlHandler(win_console_ctrl_handler, TRUE);
  /* Raise Windows timer resolution so Sleep(1) in the rate limiter
   * actually sleeps ~1 ms instead of the default ~15.6 ms. Without
   * this, the limiter degenerates into 15 ms-long pauses followed by
   * burst sends, which makes high --rate values much noisier on
   * Windows than on Linux. timeEndPeriod() restores the system
   * default at scan exit. */
  timeBeginPeriod(1);
#endif
  scan_interrupted = 0;

  // Used only before workers start or after every worker has joined. A failed
  // run never commits pending work during cleanup or writes a new checkpoint.
  auto finish = [&](int status) {
    if (status != 0) rollback_all_shards(shards);
#ifndef WIN32
    sigaction(SIGINT, &sa_old, nullptr);
#else
    SetConsoleCtrlHandler(win_console_ctrl_handler, FALSE);
    timeEndPeriod(1);
#endif
    close_all_shards(shards);
    return status;
  };

  // Read every count before printing a completion banner. A summary query
  // failure is still an error, even when discovery data committed successfully.
  auto report_summary = [&]() {
    int64_t counts[NET_SHARD_COUNT] = {};
    for (int i = 0; i < NET_SHARD_COUNT; ++i) {
      if (!shards[i]) continue;
      counts[i] = net_db_count(shards[i]);
      if (counts[i] < 0) {
        log_write(LOG_STDERR, "net-scan: ERROR: could not read final count for shard_%03d.db: %s\n",
                  i, sqlite3_errmsg(shards[i]));
        return false;
      }
    }
    log_write(LOG_STDOUT, "\n\nnet-scan: Discovery %s\n",
              scan_interrupted ? "interrupted (re-run with --net-resume to continue)" : "complete");
    log_write(LOG_STDOUT, "  Packets sent:   %llu\n", (unsigned long long)cp.packets_sent);
    log_write(LOG_STDOUT, "  Open ports:     %llu\n", (unsigned long long)cp.hosts_found);
    for (int i = 0; i < NET_SHARD_COUNT; ++i) {
      if (counts[i] > 0)
        log_write(LOG_STDOUT, "  shard_%03d.db:   %lld entries\n", i, (long long)counts[i]);
    }
    return true;
  };

  try {

  /* Seed for IP permutation -- stored in checkpoint so resume uses
     the same permutation order as the original scan. */
  uint64_t seed;
  if (resumed && cp.seed != 0) {
    seed = cp.seed;
  } else {
    seed = static_cast<uint64_t>(time(nullptr)) ^ PERMUTE_OFFSET;
    cp.seed = seed;
  }

  log_write(LOG_STDOUT, "\nnet-scan: Starting discovery scan\n");
  if (rate_pps > 0)
    log_write(LOG_STDOUT, "  Rate:       %d pps\n", rate_pps);
  else
    log_write(LOG_STDOUT, "  Rate:       unlimited (no send-rate cap)\n");
  log_write(LOG_STDOUT, "  Ports:      %d\n", (int)ports.size());
  log_write(LOG_STDOUT, "  Excludes:   %d ranges\n", (int)excludes.size());
  log_write(LOG_STDOUT, "  Shards:     %d databases\n", shards_ok);
  log_write(LOG_STDOUT, "\n");

  /* Begin transactions on all shards for batch insert performance */
  for (auto *db : shards) {
    if (net_db_begin(db) != 0) {
      discovery_storage_error(persistence, "initial transaction begin");
      return finish(1);
    }
  }

  /* Discovery timestamp stamped on every inserted host. Refreshed on the
     60s checkpoint cadence (below) so a multi-day sweep records each host's
     actual discovery window instead of freezing every row at scan-start.
     Atomic because the insert reads it from worker threads. */
  std::atomic<int64_t> now_ts{static_cast<int64_t>(time(nullptr))};
  time_t last_status = time(nullptr);
  time_t last_checkpoint = time(nullptr);
  uint64_t batch_inserts = 0;

  /* Main scan loop -- using connect() fallback for safety.
   * Raw SYN scanning requires root privileges and careful pcap setup
   * that varies by OS.  The connect() approach works everywhere and is
   * the fallback when raw setup is unavailable.  Send pace is governed by
   * the rate limiter (unlimited by default; --rate re-enables throttling)
   * and, on dark space, by the worker-pool ceiling noted above. */

  /* Compute the stop index.  When max_ips is set we cap the loop at
   * (resume-start + max_ips) so a re-run with the same checkpoint
   * advances past the previously-scanned slice instead of re-scanning
   * the same first-N IPs.  Clamp to IP_SPACE so a giant max_ips just
   * means "scan everything from here on". */
  /* The iteration space is the bounded target range when one was given,
     otherwise the full IPv4 space. */
  uint64_t space = (target_count > 0) ? target_count : IP_SPACE;
  uint64_t scan_end = space;
  if (max_ips > 0) {
    /* Cap the slice within [next_index, space).  Compute the remaining
       count first so the subtraction can never underflow: when max_ips
       is larger than what is left in the range (e.g. --net-max-ips
       1000000 on a /24), we stop at the end of the range and no further.
       A previous form computed `space - max_ips` directly, which wrapped
       around 2^64 when max_ips > space and let a bounded sweep run past
       the authorized CIDR into addresses the operator never scoped. */
    uint64_t avail = (cp.next_index < space) ? space - cp.next_index : 0;
    uint64_t take  = (max_ips < avail) ? max_ips : avail;
    scan_end = cp.next_index + take;
  }
  if (max_ips > 0) {
    /* Report the actual (clamped) span, not the raw --net-max-ips, so the
       count never overstates a bounded sweep that was capped at the range. */
    log_write(LOG_STDOUT,
      "  Sample mode: scanning %llu IPs starting at index %llu\n",
      (unsigned long long)(scan_end - cp.next_index),
      (unsigned long long)cp.next_index);
  }

  /* ---- Raw SYN fast path -------------------------------------------------
     When raw packet access is available (Npcap / root: o.have_pcap &&
     o.isr00t), use the stateless SYN engine instead of the connect() worker
     pool below -- one TX loop + one RX thread, no thread-per-host, so
     throughput is bounded by the send rate, not the 1024-thread ceiling.
     KMAP_RAWSYN forces it on(1)/off(0); unset = auto (on when available).
     On raw setup failure the engine returns -1 and we fall through to the
     connect pool, so a box without raw access still scans. */
  bool use_raw = (o.have_pcap && o.isr00t);
  if (const char *e = getenv("KMAP_RAWSYN")) use_raw = atoi(e) > 0;
  if (use_raw) {
    int rrc = run_raw_syn_engine(shards, ports, rate_pps, excludes,
                                 target_base, target_count, cp, scan_end,
                                 seed, data_dir, persistence);
    if (rrc > 0) return finish(1); // Runtime failure is never a setup fallback.
    if (rrc == 0) {
      /* Mirror the connect path's tail: commit, final checkpoint, summary,
         restore the signal handler, close the shards, return. */
      ScanCheckpoint candidate = cp;
      candidate.last_save = time(nullptr);
      if (!persist_discovery(shards, persistence, false, data_dir, cp, &candidate))
        return finish(1);
      return finish(report_summary() ? 0 : 1);
    }
  }

  /* Parallel probe pool.
   *
   * The original serial loop was dominated by the 500 ms connect()
   * timeout on filtered IPs: a 150-IP random sample over the top-100
   * ports came out to ~2 hours wall time, well below the configured
   * rate ceiling because the limiter never even got to release
   * tokens before connect_probe returned.  Same fan-out treatment
   * I gave watchlist: N workers pop an IP index from an atomic
   * counter and walk the inner port loop themselves.  The token
   * bucket stays shared (rate_mu) so the global pps cap still
   * applies across all threads, and the per-shard sqlite handles
   * stay shared too (db_mu) so writes are serialized. */
  /* Default 100 workers (was 50): the metric emit added in this commit
   * confirmed kmap discovery runs at ~1-2% CPU and ~23MB RSS during
   * a 150-IP probe wave -- the bottleneck is purely network RTT on
   * filtered ports, not local resources.  100 saturates the RTT
   * waits without straining a typical client machine.  1024 cap
   * retained as the sanity ceiling. */
  int worker_count = 100;
  /* --efficient / --fast derive a resource-aware default from the detected
   * CPU/RAM. The KMAP_NETSCAN_CONCURRENCY env var still wins (checked
   * after), so explicit operator overrides keep their priority. */
  {
    const KmapPerfProfile &pp = kmap_perf_profile();
    if (pp.mode != KMAP_PERF_NORMAL && pp.discovery_workers > 0)
      worker_count = pp.discovery_workers;
  }
  if (const char *env = getenv("KMAP_NETSCAN_CONCURRENCY")) {
    int v = atoi(env);
    if (v > 0 && v <= 1024) worker_count = v;
  }

  /* Per-probe TCP-connect timeout, milliseconds.  500 ms default --
   * I briefly tried 250 ms but it cut off legitimate services on
   * cross-continent paths (a host in us-east-1 from Australia has
   * ~200 ms RTT, leaving 50 ms of margin which lost ~37% of real
   * opens on the validation scan).  500 ms covers any reasonable
   * one-way RTT and the early-bail heuristic below handles the
   * 100%-filtered-host case without needing the lower timeout.
   * Tunable via KMAP_PROBE_TIMEOUT_MS for LAN-only scans (lower)
   * or satellite-tier paths (higher). */
  int probe_timeout_ms = 500;
  if (const char *env = getenv("KMAP_PROBE_TIMEOUT_MS")) {
    int v = atoi(env);
    if (v >= 50 && v <= 30000) probe_timeout_ms = v;
  }

  /* Per-IP early-bail threshold: after this many CONSECUTIVE timeouts
   * with zero opens seen on the current IP, skip the remaining ports
   * for that IP.  Single biggest discovery-time win on random-IPv4
   * samples: a fully-filtered host that would otherwise burn
   * N_ports * timeout_ms now burns only N_bail * timeout_ms.  A
   * single early CLOSED reply resets the counter -- so a host that
   * is up but firewalled on most ports still gets fully scanned
   * because the RST tells us it's alive. */
  /* Default 8. Tested 5 and 7: bail=5 collapsed host count 727 -> 150
     on a 1000-IP random sweep (real alive hosts got bailed before we
     reached their listening port). bail=7 cost about the same time as
     bail=8 with slightly worse coverage, so there is no benefit to
     lowering it -- discovery wall time is dominated by responsive hosts
     probing all 100 ports, not by bail-streak-on-dead-hosts. Real perf
     wins come from parallelizing within-host enrichment (Phase 0) and
     async I/O (Phase 1), not from tightening this counter. */
  int bail_after_timeouts = 8;
  if (const char *env = getenv("KMAP_BAIL_AFTER_TIMEOUTS")) {
    int v = atoi(env);
    if (v >= 1 && v <= 100) bail_after_timeouts = v;
  }

  std::atomic<uint64_t> probe_idx{cp.next_index};
  std::atomic<uint64_t> probes_done{0};
  std::atomic<uint64_t> hosts_found_atomic{0};
  /* Totals already recorded before a --net-resume (see the raw engine). */
  const uint64_t base_sent = cp.packets_sent, base_found = cp.hosts_found;
  std::mutex rate_mu;
  std::mutex db_mu;

  /* Discovery concurrency is a single flat pool of persistent workers.
     The previous design was two-level -- worker_count outer threads each
     spawning up to KMAP_DISCOVERY_PORT_PARALLELISM *inner* threads PER IP
     to probe that IP's ports in parallel, then joining them. On a
     multi-port sweep that created and destroyed inner_workers threads for
     every single IP: cheap-looking per IP, catastrophic in aggregate
     (a multi-port internet sweep would churn billions of thread
     create/destroy cycles -- pure scheduler/handle overhead on a desktop).

     This pool folds the two levels into one: total_workers persistent
     threads, each of which claims an IP and probes its ports SEQUENTIALLY
     with a thread-local bail counter, then moves to the next IP. The peak
     number of concurrent connect() probes -- and therefore aggregate probe
     throughput, since every probe still draws from the one shared
     rate-limiter token bucket -- is unchanged (total_workers ==
     worker_count * inner_workers at the old peak). We simply keep more
     distinct IPs in flight instead of more ports of fewer IPs, and pay the
     thread create/destroy cost once per worker for the whole scan instead
     of once per IP. For a single-port sweep (inner_workers == 1, the
     canonical internet-scale workload) total_workers == worker_count, so
     that path is unchanged. */
  int port_parallelism = 8;
  if (const char *env = getenv("KMAP_DISCOVERY_PORT_PARALLELISM")) {
    int v = atoi(env);
    if (v >= 1 && v <= 32) port_parallelism = v;
  }
  int inner_workers = port_parallelism;
  if (inner_workers > static_cast<int>(ports.size()))
    inner_workers = static_cast<int>(ports.size());
  if (inner_workers < 1) inner_workers = 1;

  /* Flat worker total = old (outer x inner) peak concurrency. Clamped so
     that cranking both knobs to their maxima (1024 * 32) cannot request a
     pathological number of persistent threads; 4096 concurrent connects is
     already far past what a residential uplink can usefully drive. */
  long total_workers = static_cast<long>(worker_count) *
                       static_cast<long>(inner_workers);
  const long TOTAL_WORKER_CAP = 4096;
  if (total_workers > TOTAL_WORKER_CAP) total_workers = TOTAL_WORKER_CAP;
  /* 32-bit address-space guard. A 32-bit process has ~2 GB of user address
     space and each std::thread reserves ~1 MB of stack by default, so a pool of
     a few thousand persistent workers exhausts the address space and the
     process FAST-FAILS (STATUS_STACK_BUFFER_OVERRUN, 0xC0000409) before it
     probes anything -- reproduced at 2400 workers (400 conc x 6 ports) on the
     Win32 build; 1200 was fine. Cap so the pool's stack reservation stays ~1 GB,
     leaving room for the results vector, the 32 shard DBs and OpenSSL. 64-bit
     builds keep the full 4096. */
#if (defined(_WIN32) && !defined(_WIN64)) || \
    (defined(__SIZEOF_POINTER__) && __SIZEOF_POINTER__ <= 4)
  const long CAP_32BIT = 1024;
  if (total_workers > CAP_32BIT) {
    log_write(LOG_STDOUT,
      "  NOTE: 32-bit build -- capping the discovery pool at %ld workers "
      "(%ld requested) to stay within address space. For higher throughput use "
      "the 64-bit build, fewer ports, or a lower KMAP_NETSCAN_CONCURRENCY.\n",
      CAP_32BIT, total_workers);
    total_workers = CAP_32BIT;
  }
#endif
  if (total_workers < 1) total_workers = 1;

  /* Claim reservations are visible before the counter advances. A worker
     preempted before publication cannot be skipped by a live checkpoint. */
  KmapWorkProgress work_progress(probe_idx, cp.next_index, scan_end,
                                 static_cast<size_t>(total_workers));
  auto compute_low_water = [&]() { return work_progress.low_water(); };

  auto worker = [&](long w) {
    while (!scan_interrupted && !persistence.failed()) {
      uint64_t my_idx;
      if (!work_progress.claim(static_cast<size_t>(w), my_idx)) return;
      /* Bounded scan: walk the target range sequentially (base + offset).
         Full sweep: the multiplicative-inverse permutation over 2^32. */
      uint32_t ip = (target_count > 0)
                      ? static_cast<uint32_t>(target_base + my_idx)
                      : permute_ip(my_idx, seed);

      if (is_excluded(ip, excludes)) {
        work_progress.complete(static_cast<size_t>(w));
        continue;
      }

      /* Thread-local per-IP bail state -- no atomics needed because one
         worker owns the whole IP. Matches the established bail semantics:
         after bail_after_timeouts no-response probes from the start of the
         IP's port list (i.e. before any sign of life), skip the remaining
         ports. Any CLOSED/OPEN reply marks the host alive (sticky) and
         permanently disables the bail for this IP, so a host that is up but
         firewalled on most ports still gets every port probed. */
      int  timeout_streak = 0;
      bool any_response   = false;

      for (size_t i = 0; i < ports.size(); i++) {
        if (scan_interrupted || persistence.failed()) return;

        rate_wait(rl, rate_mu, persistence);
        if (scan_interrupted || persistence.failed()) return;

        int port = ports[i];
        ProbeResult pr = connect_probe(ip, port, probe_timeout_ms);
        probes_done.fetch_add(1, std::memory_order_relaxed);

        if (pr == ProbeResult::TIMEOUT) {
          if (!any_response && ++timeout_streak >= bail_after_timeouts) {
            /* Host has shown zero life across N probes from the start --
               almost certainly filtered or offline. Skip the rest of its
               ports; the dominant time sink on filtered random samples. */
            break;
          }
        } else {
          /* CLOSED counts as a sign of life and is sticky for this IP. */
          any_response = true;
          if (pr == ProbeResult::OPEN) {
            hosts_found_atomic.fetch_add(1, std::memory_order_relaxed);
            int shard_idx = net_shard_index(ip);
            sqlite3 *db = shards[shard_idx];
            {
              std::lock_guard<std::mutex> lk(db_mu);
              if (persistence.failed()) return;
              if (!db || net_db_insert_host(db, ip, port, "tcp",
                                 now_ts.load(std::memory_order_relaxed)) < 0) {
                discovery_storage_error(persistence, "discovered result write");
                return; // Keep this work item pending; no new checkpoint.
              }
            }
            if (o.verbose) {
              std::string ip_str = u32_to_ip(ip);
              std::lock_guard<std::mutex> lk(db_mu);
              log_write(LOG_STDOUT, "  OPEN %s:%d\n", ip_str.c_str(), port);
            }
          }
        }
      }
      /* Index fully probed and any opens inserted -- release it from the
         in-flight set so the resume low-water-mark can advance past it.
         The scan_interrupted return inside the port loop deliberately does
         NOT reach here, so an abandoned index stays published for re-cover. */
      work_progress.complete(static_cast<size_t>(w));
    }
  };

  /* Make room for one socket per worker plus the shard DBs, CVE DB, log and
     the std streams before the pool starts opening connections. */
  raise_fd_limit(static_cast<int>(total_workers) + 128);

  log_write(LOG_STDOUT, "  Probing with %ld workers...\n", total_workers);

  /* Throughput reality check for internet-scale sweeps.
   *
   * This is a connect()-based scanner: on unresponsive (filtered / dark)
   * IP space every probe runs to the full timeout before the worker is
   * freed, so the pool can issue at most
   *     total_workers / (probe_timeout_ms / 1000)
   * probes per second there -- a hard ceiling INDEPENDENT of --rate. With
   * the defaults (100 workers, 500 ms) that is ~200 pps, so a single-port
   * internet sweep started with `--rate 25000` actually crawls and the
   * token bucket never even engages. That surprise is the single most
   * common "why is my mass scan so slow" report, so surface the knob up
   * front when the worker ceiling sits well under the requested rate.
   * (Responsive hosts answer in microseconds, so real-world throughput on
   * live ranges is higher; this is the worst-case dark-space floor.) */
  {
    double worst_case_pps =
        (double)total_workers * 1000.0 / (double)probe_timeout_ms;
    /* With an explicit --rate, warn when the pool ceiling sits well under it.
     * With unlimited rate (the default) the pool ceiling IS the only limit, so
     * surface the knob whenever that floor is low. */
    bool show_note = rate_pps > 0
                       ? worst_case_pps < (double)rate_pps * 0.5
                       : worst_case_pps < 5000.0;
    if (show_note) {
      char tgt[48];
      if (rate_pps > 0) snprintf(tgt, sizeof(tgt), "the --rate %d target", rate_pps);
      else              snprintf(tgt, sizeof(tgt), "an unlimited --rate");
      log_write(LOG_STDOUT,
        "  NOTE: on unresponsive ranges this pool tops out near %.0f pps "
        "(%ld workers / %d ms timeout) -- below %s. To "
        "push filtered-space throughput, raise KMAP_NETSCAN_CONCURRENCY "
        "(e.g. 512-1024) or lower KMAP_PROBE_TIMEOUT_MS.\n",
        worst_case_pps, total_workers, probe_timeout_ms, tgt);
    }
  }

  /* Resource-metrics gather, cross-platform.  Caller keeps a "last"
   * snapshot and we derive CPU% from the delta in process CPU time
   * over the wall-clock interval since the last snapshot.  RSS is
   * a point-in-time reading. */
  struct ProcMetrics {
    double  cpu_seconds;   /* user+kernel CPU time, total since start */
    size_t  rss_kb;        /* current working set / resident set, KB */
    int64_t wall_usec;     /* wall-clock at sample time, microseconds */
  };
  auto gather_metrics = []() -> ProcMetrics {
    ProcMetrics m{};
    m.wall_usec = now_usec();
#ifdef WIN32
    HANDLE proc = GetCurrentProcess();
    PROCESS_MEMORY_COUNTERS pmc;
    if (GetProcessMemoryInfo(proc, &pmc, sizeof(pmc))) {
      m.rss_kb = (size_t)(pmc.WorkingSetSize / 1024);
    }
    FILETIME ftC, ftE, ftK, ftU;
    if (GetProcessTimes(proc, &ftC, &ftE, &ftK, &ftU)) {
      ULONGLONG kernel = ((ULONGLONG)ftK.dwHighDateTime << 32) | ftK.dwLowDateTime;
      ULONGLONG user   = ((ULONGLONG)ftU.dwHighDateTime << 32) | ftU.dwLowDateTime;
      /* FILETIME is in 100-ns units */
      m.cpu_seconds = (double)(kernel + user) / 10000000.0;
    }
#else
    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) == 0) {
      /* Linux: ru_maxrss is kilobytes.  macOS: bytes (caller can
       * normalize if cross-targeting; for now Linux assumption is fine
       * since the Windows path is the production target.) */
      m.rss_kb = (size_t)ru.ru_maxrss;
      m.cpu_seconds =
        (double)ru.ru_utime.tv_sec + (double)ru.ru_utime.tv_usec / 1e6 +
        (double)ru.ru_stime.tv_sec + (double)ru.ru_stime.tv_usec / 1e6;
    }
#endif
    return m;
  };

  /* Prime so the first emit shows accurate CPU% rather than zero. */
  ProcMetrics last_metrics = gather_metrics();

  /* Monitor loop on the main thread: emit per-10s status, save a
   * checkpoint per 60s, and trigger periodic per-shard transaction
   * rollovers so a long sweep does not pile everything into one
   * giant transaction.  Loop exits when probe_idx has been claimed
   * past scan_end (every worker has bailed) or scan_interrupted.
   *
   * Progress emission is two-track:
   *   - `\r`-rewritten line every 10s for interactive terminals
   *   - `\n`-terminated line every KMAP_PROGRESS_INTERVAL_SECS
   *     (default 30s) so pipes / logs / scrollback all capture the
   *     progress even when stdout is not a TTY.  Without the \n
   *     variant, `kmap --net-scan | tee log.txt` shows no progress
   *     at all because every \r line overwrites the previous one in
   *     the pipe buffer. */
  int progress_n_interval = 30;
  if (const char *env = getenv("KMAP_PROGRESS_INTERVAL_SECS")) {
    int v = atoi(env);
    if (v > 0 && v <= 3600) progress_n_interval = v;
  }
  time_t last_progress_n = time(nullptr);
  time_t scan_start_time = time(nullptr);
  /* Capture the slice anchor ONCE so periodic checkpoints (which
   * mutate cp.next_index every 60 s) cannot shift the displayed
   * percentage.  Without this, after a checkpoint cp.next_index ==
   * cur_idx and the displayed slice_done collapses to 0 / (scan_end
   * - cur_idx), which renders the progress line as "0/29 IPs (0.0%)"
   * partway through a 150-IP scan instead of "121/150 (80.7%)". */
  uint64_t scan_start_idx = cp.next_index;
  auto monitor = [&]() {
  while (!scan_interrupted && !persistence.failed()) {
    std::this_thread::sleep_for(std::chrono::seconds(1));
    uint64_t cur_idx  = probe_idx.load();
    uint64_t done     = probes_done.load();
    uint64_t found    = hosts_found_atomic.load();
    bool finished = (cur_idx >= scan_end);

    time_t now_time = time(nullptr);

    if (finished) break;

    /* Pct relative to the SLICE we are actually scanning, not the
     * full IPv4 space.  For sample mode (max_ips > 0) the slice is
     * small and a 0.0001% number is useless; for a full sweep it
     * collapses to the same thing because scan_start_idx = 0.
     *
     * Uses the immutable scan_start_idx captured before the monitor
     * loop, not the live cp.next_index which the per-60s checkpoint
     * code mutates and would otherwise rebase the slice mid-scan. */
    uint64_t slice_total = scan_end - scan_start_idx;
    uint64_t slice_done  = cur_idx > scan_start_idx
                           ? cur_idx - scan_start_idx : 0;
    double pct = (slice_total > 0)
                 ? 100.0 * (double)slice_done / (double)slice_total : 100.0;
    time_t scan_elapsed = now_time - scan_start_time + 1;
    double ips_per_sec = (scan_elapsed > 0 && slice_done > 0)
                         ? (double)slice_done / (double)scan_elapsed : 0;
    uint64_t ips_left = scan_end - cur_idx;
    int64_t eta_sec = (ips_per_sec > 0)
                      ? static_cast<int64_t>((double)ips_left / ips_per_sec)
                      : -1;

    auto fmt_eta = [](int64_t s, char *buf, size_t n) {
      if (s < 0) { snprintf(buf, n, "calculating..."); return; }
      if (s > 86400) {
        int days = (int)(s / 86400);
        int hrs  = (int)((s % 86400) / 3600);
        int mins = (int)((s % 3600) / 60);
        snprintf(buf, n, "%dd %02d:%02d", days, hrs, mins);
      } else {
        int hrs  = (int)(s / 3600);
        int mins = (int)((s % 3600) / 60);
        int secs = (int)(s % 60);
        snprintf(buf, n, "%02d:%02d:%02d", hrs, mins, secs);
      }
    };
    char eta_buf[32];
    fmt_eta(eta_sec, eta_buf, sizeof(eta_buf));

    if (now_time - last_status >= 10) {
      log_write(LOG_STDOUT,
        "  Progress: %.2f%% | IPs: %llu/%llu | Packets: %llu | Found: %llu | %.0f pps | ETA: %-15s\r",
                pct,
                (unsigned long long)slice_done,
                (unsigned long long)slice_total,
                (unsigned long long)done,
                (unsigned long long)found,
                ips_per_sec,
                eta_buf);
      fflush(stdout);
      last_status = now_time;
    }

    /* Pipe-friendly progress line: same data, newline-terminated, less
     * frequent.  Survives `kmap | tee` / log redirection / journalctl.
     * Includes resource metrics so operators running long scans can
     * tell at a glance whether the box is CPU-bound, memory-pressured,
     * or just network-RTT bound. */
    if (now_time - last_progress_n >= progress_n_interval) {
      ProcMetrics cur = gather_metrics();
      double cpu_delta = cur.cpu_seconds - last_metrics.cpu_seconds;
      double wall_delta_s = (double)(cur.wall_usec - last_metrics.wall_usec) / 1e6;
      double cpu_pct = (wall_delta_s > 0.001)
                       ? 100.0 * cpu_delta / wall_delta_s : 0.0;
      double rss_mb  = (double)cur.rss_kb / 1024.0;
      last_metrics = cur;

      log_write(LOG_STDOUT,
        "  [%lds] discover: %llu/%llu IPs (%.1f%%) opens=%llu rate=%.0f pps "
        "| cpu=%.1f%% rss=%.0fMB | ETA %s\n",
        (long)(now_time - scan_start_time),
        (unsigned long long)slice_done,
        (unsigned long long)slice_total,
        pct,
        (unsigned long long)found,
        ips_per_sec,
        cpu_pct,
        rss_mb,
        eta_buf);
      fflush(stdout);
      last_progress_n = now_time;
    }

    /* Periodic checkpoint + per-shard transaction rollover. */
    if (now_time - last_checkpoint >= 60) {
      /* Advance the host-insert timestamp so rows discovered in this window
         are stamped with the current time, not the scan-start time. */
      now_ts.store(static_cast<int64_t>(now_time), std::memory_order_relaxed);
      ScanCheckpoint candidate = cp;
      candidate.packets_sent = base_sent + done;
      candidate.hosts_found  = base_found + found;
      /* Save the EXACT in-flight low-water-mark (see worker_inflight): the
         lowest index any worker is still probing, or probe_idx if every
         worker is idle. A crash right after this checkpoint resumes here and
         re-covers exactly the in-flight window -- no skips (the old
         cur_idx - total_workers heuristic under-rewound whenever a worker
         stalled while the pool raced ahead) and no needless rescan past it.
         cur_idx itself is untouched, so the live progress display is
         unaffected. */
      candidate.next_index = compute_low_water();
      candidate.last_save = now_time;
      {
        std::lock_guard<std::mutex> lk(db_mu);
        // Hold the writer lock through save: a failed worker must not slip
        // between a successful COMMIT and publication of this checkpoint.
        if (!persist_discovery(shards, persistence, true, data_dir, cp, &candidate))
          break;
      }
      last_checkpoint = now_time;
    }
  }
  };

  // Startup, worker and monitor exceptions request a cooperative stop and join
  // every started worker before database rollback/close can run.
  auto workers = kmap_run_joined_workers_with_monitor(
      static_cast<size_t>(total_workers),
      [&](size_t w) { worker(static_cast<long>(w)); },
      [&]() noexcept {
        std::lock_guard<std::mutex> boundary_lock(db_mu);
        persistence.fail();
      }, monitor);
  if (workers.error)
    fprintf(stderr, "net-scan: ERROR: discovery worker/coordinator startup/execution failed.\n");
  if (persistence.failed()) return finish(1);

  /* Final discovery metrics -- always emitted regardless of how long
   * the scan ran so short bounded-sample scans (--net-max-ips) still
   * surface resource usage in the log. */
  {
    ProcMetrics fin = gather_metrics();
    double cpu_delta = fin.cpu_seconds - last_metrics.cpu_seconds;
    double wall_delta_s =
      (double)(fin.wall_usec - last_metrics.wall_usec) / 1e6;
    double cpu_pct = (wall_delta_s > 0.001)
                     ? 100.0 * cpu_delta / wall_delta_s : 0.0;
    double rss_mb = (double)fin.rss_kb / 1024.0;
    time_t scan_elapsed = time(nullptr) - scan_start_time;
    log_write(LOG_STDOUT,
      "  [%lds] discover DONE  cpu=%.1f%% rss=%.0fMB total_cpu=%.1fs\n",
      (long)scan_elapsed, cpu_pct, rss_mb, fin.cpu_seconds);
    fflush(stdout);
  }

  /* Sync stats vector to atomic results before the final checkpoint. */
  cp.packets_sent = base_sent + probes_done.load();
  cp.hosts_found  = base_found + hosts_found_atomic.load();
  uint64_t idx    = probe_idx.load();
  if (idx > scan_end) idx = scan_end;
  (void)batch_inserts;  /* kept for ABI -- replaced by 60s commit cycle */

  /* Save final checkpoint -- use actual loop position so a follow-up resume
   * picks up where this run stopped.  idx is already clamped to scan_end
   * above, so it is the right value for every clean-completion case: a full
   * sweep ends at IP_SPACE (resume stays a no-op, as before), a --net-max-ips
   * sample ends at the end of its slice, and a bounded CIDR ends at
   * target_count.  The old code special-cased only max_ips and wrote
   * IP_SPACE for a bounded target, which poisoned the shared per-data-dir
   * checkpoint into claiming the entire IPv4 space had been swept. */
  if (scan_interrupted) {
    /* Exact in-flight low-water-mark, computed after the pool has joined:
       workers that abandoned a claimed-but-unfinished index on interrupt
       left it published in worker_inflight, so resume restarts before the
       lowest such index. Harmless overlap on resume (seed preserved, inserts
       idempotent). A clean completion below needs no rewind: a worker
       finishes processing each claimed index < scan_end before it claims the
       out-of-range index that makes it return, so nothing is left in flight
       (and every worker_inflight slot is INFLIGHT_NONE, so this would equal
       idx anyway). */
    cp.next_index = compute_low_water();
  } else {
    cp.next_index = idx;  /* end of what this run swept; next run starts here */
  }
  cp.last_save = time(nullptr);
  ScanCheckpoint candidate = cp;
  if (!persist_discovery(shards, persistence, false, data_dir, cp, &candidate))
    return finish(1);

  return finish(report_summary() ? 0 : 1);
  } catch (const std::exception &error) {
    fprintf(stderr, "net-scan: ERROR: discovery setup/finalization failed: %s\n", error.what());
    return finish(1);
  } catch (...) {
    fprintf(stderr, "net-scan: ERROR: discovery setup/finalization failed.\n");
    return finish(1);
  }
}
