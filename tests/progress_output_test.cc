/* Exercise the ordinary progress display with a fixed clock and no network. */
#include "timing.h"
#include "KmapOps.h"
#include "output.h"

#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <limits>
#include <string>

extern KmapOps o;

static std::string contents(FILE *stream) {
  std::rewind(stream);
  char buf[512];
  size_t n = std::fread(buf, 1, sizeof(buf), stream);
  if (n == sizeof(buf) || std::ferror(stream)) {
    std::fprintf(stderr, "progress_output_test: cannot read fixture\n");
    std::exit(1);
  }
  return std::string(buf, n);
}

static int failures = 0;

// Null percent means the sample is invalid. Null duration means that a
// percentage alone is meaningful. The two displays must agree to the second.
static void check(double fraction, long elapsed, const char *percent,
                  const char *duration = nullptr, int remaining = 0,
                  int begin_usec = 0, int now_usec = 0, bool reverse = false) {
  ScanProgressMeter progress("Fixture");
  progress.begin = {1700000000, begin_usec};
  timeval now = {1700000000 + elapsed, now_usec};
  FILE *terminal = std::tmpfile();
  FILE *xml = std::tmpfile();
  if (!terminal || !xml) {
    std::perror("tmpfile");
    std::exit(1);
  }
  int index = 0;
  while ((1 << index) != LOG_XML) ++index;
  FILE *saved_stdout = o.kmap_stdout;
  FILE *saved_xml = o.logfd[index];
  o.kmap_stdout = terminal;
  o.logfd[index] = xml;
  if (reverse) {
    timeval later = now;
    later.tv_sec += 10;
    progress.printStats(fraction, &later);
  }
  const long text_offset = std::ftell(terminal);
  const long xml_offset = std::ftell(xml);
  bool printed = progress.printStats(fraction, &now);
  if (!percent) {
    o.verbose = 1;
    printed = progress.printStatsIfNecessary(fraction, &now) || printed;
    o.verbose = 0;
  }
  o.logfd[index] = saved_xml;
  o.kmap_stdout = saved_stdout;
  std::string text = contents(terminal).substr(text_offset);
  std::string record = contents(xml).substr(xml_offset);
  std::fclose(terminal);
  std::fclose(xml);

  bool ok;
  if (!percent) {
    ok = !printed && text.empty() && record.empty();
  } else {
    ok = printed && text.find(std::string(percent) + "% done") != std::string::npos &&
         record.find("percent=\"" + std::string(percent) + "\"") != std::string::npos &&
         record.find("time=\"" + std::to_string(now.tv_sec) + "\"") != std::string::npos;
    if (duration) {
      const std::time_t completion = now.tv_sec + remaining;
      char local[16];
      const auto *clock = std::localtime(&completion);
      ok = ok && clock && std::strftime(local, sizeof(local), "%H:%M", clock) &&
           text.find("ETC: " + std::string(local) + " (" + duration + " remaining)") != std::string::npos &&
           record.find("remaining=\"" + std::to_string(remaining) + "\"") != std::string::npos &&
           record.find("etc=\"" + std::to_string(now.tv_sec + remaining) + "\"") != std::string::npos;
    } else {
      ok = ok && text.find("ETC:") == std::string::npos &&
           record.find("remaining=") == std::string::npos && record.find("etc=") == std::string::npos;
    }
  }
  if (!ok) {
    std::fprintf(stderr, "fraction=%g elapsed=%ld produced %s%s\n",
                 fraction, elapsed, text.c_str(), record.c_str());
    ++failures;
  }
}

int main() {
  o.verbose = 0;
  check(.5, 61, "50.00", "0:01:01", 61);
  check(.5, 62, "50.00", "0:01:01", 61, 900000, 0);
  check(.5, 61, "50.00", "0:01:02", 62, 0, 900000);
  check(.5, 1, "50.00", nullptr, 0, 900000, 0);
  check(.5, std::numeric_limits<long>::max() - 1700000000L, "50.00");
  check(.4, 61, "40.00", "0:01:32", 92);
  check(.5, 3661, "50.00", "1:01:01", 3661);
  check(.01, 1, "1.00", "0:01:39", 99);
  check(.9, 1, "90.00", "0:00:01", 1);
  check(.999999, 61, "99.99", "0:00:01", 1);
  check(1.0, 61, "100.00", "0:00:00", 0);
  check(0, 61, "0.00");
  check(.009, 61, "0.90");
  check(.5, 0, "50.00");
  check(.5, -2, "50.00");
  check(.5, 61, "50.00", nullptr, 0, 0, 0, true);
  check(-.1, 61, nullptr);
  check(1.1, 61, nullptr);
  check(std::numeric_limits<double>::quiet_NaN(), 61, nullptr);
  check(std::numeric_limits<double>::infinity(), 61, nullptr);
  if (failures) return 1;
  std::puts("progress_output_test: terminal and XML agree");
  return 0;
}
