// Exercise the production stored-metadata parser and its serialization bound.
#include "../../stored_json.h"
#include <cstdint>
#include <cstdlib>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  const std::string input(reinterpret_cast<const char *>(data), size);
  const std::string line = kmap_single_line_text(input);
  for (unsigned char c : line)
    if (c < ' ' || c == 0x7f) std::abort();
  if (kmap_single_line_text(line) != line) std::abort();
  const std::string field = kmap_report_field(input);
  if (kmap_report_field(field) != field ||
      field.find("\xc2\x85") != std::string::npos ||
      field.find("\xe2\x80\xa8") != std::string::npos ||
      field.find("\xe2\x80\xa9") != std::string::npos) std::abort();
  const auto parsed = kmap_stored_json_array(input);
  if (parsed.is_discarded()) return 0;
  if (!parsed.is_array()) std::abort();
  const std::string canonical = parsed.dump();
  const auto roundtrip = kmap_stored_json_array(canonical);
  if (roundtrip != parsed || kmap_stored_cve_ids(roundtrip) != kmap_stored_cve_ids(parsed))
    std::abort();
  return 0;
}
