#include "../KmapOutputTable.h"

#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

static void expect(KmapOutputTable &table, const std::string &expected) {
  int size = -1;
  const char *text = table.printableTable(&size);
  if (size < 0 || static_cast<size_t>(size) != expected.size() ||
      std::memcmp(text, expected.c_str(), expected.size() + 1) != 0 ||
      std::memcmp(table.printableTable(nullptr), expected.c_str(), expected.size() + 1) != 0) {
    std::fprintf(stderr, "output_table_test: expected %zu bytes, got %d or mismatched content\n",
                 expected.size(), size);
    std::exit(1);
  }
}

// Every occupancy pattern for three rows and four columns. Fill right to
// left, then compare against a reference built from padded, trimmed rows.
static void check_layouts() {
  for (unsigned mask = 0; mask < (1u << 12); mask++) {
    KmapOutputTable table(3, 4);
    std::string cells[3][4];
    size_t widths[4] = {};
    for (int row = 0; row < 3; row++) {
      for (int col = 3; col >= 0; col--) {
        if (!(mask & (1u << (4 * row + col))))
          continue;
        std::string &value = cells[row][col];
        value.assign(row + 1, 'a' + col);
        table.addItem(row, col, true, value.c_str());
        widths[col] = value.size();
      }
    }
    std::string expected;
    for (const auto &row : cells) {
      std::string line;
      for (int col = 0; col < 4; col++) {
        line += row[col];
        line.append(widths[col] + 1 - row[col].size(), ' ');
      }
      while (!line.empty() && line.back() == ' ')
        line.pop_back();
      if (!line.empty())
        expected += line + "\n";
    }
    expect(table, expected);
  }
}

int main(int argc, char **argv) {
  // Fatal diagnostics are checked in separate processes by output_table_errors.py.
  if (argc == 2) {
    const std::string mode(argv[1]);
    if (mode == "dimensions") {
      KmapOutputTable invalid(-1, 2);
    } else if (mode == "capacity") {
      KmapOutputTable invalid(INT_MAX, INT_MAX);
    } else if (mode == "format") {
      KmapOutputTable invalid(1, 1);
      invalid.addItemFormatted(0, 0, false, "%4096s", "x");
    }
    std::fprintf(stderr, "unexpected return for %s\n", argv[1]);
    return 1;
  }

  check_layouts();
  KmapOutputTable table(6, 4);
  expect(table, "");
  // An empty spanning item should leave the cell available for ordinary text.
  table.addItem(1, 0, true, true, "");
  table.addItem(1, 0, false, "A");
  table.addItem(1, 1, false, "B");
  expect(table, "A B\n");
  table.addItem(2, 0, true, false, "a title");
  table.addItemFormatted(3, 1, true, "note %d", 42);
  table.addItem(4, 0, true, "wide");
  table.addItem(4, 2, false, "last");
  expect(table, "A    B\na title\n     note 42\nwide   last\n");

  // Exercise growth for padding, copied slices, and non-leading spans.
  for (int len : {508, 509, 510, 511, 512, 513, 4095, 8192}) {
    KmapOutputTable wide(4, 3);
    std::string word(len, 'x');
    wide.addItem(0, 1, false, "end");
    wide.addItem(1, 0, false, word.c_str());
    wide.addItem(2, 0, true, "abc!", 3);
    wide.addItem(2, 1, true, true, word.c_str());
    wide.addItem(3, 0, true, false, word.c_str());
    expect(wide, std::string(len + 1, ' ') + "end\n" + word + "\nabc" +
           std::string(len - 2, ' ') + word + "\n" + word + "\n");
  }
  KmapOutputTable sparse(3, 80);
  sparse.addItem(2, 79, false, "last");
  sparse.addItem(2, 1, false, "first");
  sparse.addItem(0, 1, false, "one");
  expect(sparse, " one\n first" + std::string(78, ' ') + "last\n");

  KmapOutputTable formatted(1, 2);
  std::string limit(4095, 'z');
  formatted.addItemFormatted(0, 1, true, "%s", limit.c_str());
  expect(formatted, " " + limit + "\n");
  std::puts("output_table_test: 4096 layouts, spans and repeated rendering passed");
}
