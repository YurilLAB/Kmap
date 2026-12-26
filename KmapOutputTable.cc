
/***************************************************************************
 * KmapOutputTable.cc -- A relatively simple class for organizing Kmap     *
 * output into an orderly table for display to the user.                   *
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
#include "kmap_winconfig.h"
#endif

#include "KmapOutputTable.h"
#include "kmap_error.h"

#include <limits.h>
#include <stdlib.h>

KmapOutputTable::KmapOutputTable(int nrows, int ncols) {
  // nbase allocation helpers accept at most INT_MAX bytes.
  if (nrows <= 0 || ncols <= 0 ||
      static_cast<size_t>(nrows) > INT_MAX / sizeof(*table) / ncols)
    fatal("Invalid output table dimensions: %d x %d", nrows, ncols);
  numRows = nrows;
  numColumns = ncols;
  table = (struct KmapOutputTableCell *) safe_zalloc(sizeof(struct KmapOutputTableCell) * nrows * ncols);
  maxColLen = (int *) safe_zalloc(sizeof(*maxColLen) * ncols);
  rowEnds = (unsigned int *) safe_zalloc(sizeof(*rowEnds) * nrows);
  tableout = NULL;
  tableoutsz = 0;
}

KmapOutputTable::~KmapOutputTable() {
  unsigned int col, row;
  struct KmapOutputTableCell *cell;

  for(row = 0; row < numRows; row++) {
    for(col = 0; col < rowEnds[row]; col++) {
      cell = getCellAddy(row, col);
      if (cell->weAllocated) {
        assert(cell->str);
        free(cell->str);
      }
    }
  }

  free(table);
  free(maxColLen);
  free(rowEnds);
  if (tableout) free(tableout);
}

void KmapOutputTable::addItem(unsigned int row, unsigned int column, bool copy,
                              const char *item, int itemlen) {
  addItem(row, column, false, copy, item, itemlen);
}

void KmapOutputTable::addItem(unsigned int row, unsigned int column, bool fullrow,
                              bool copy, const char *item, int itemlen) {
  KmapOutputTableCell *cell = getCellAddy(row, column);
  const size_t length = itemlen < 0 ? strlen(item) : static_cast<size_t>(itemlen);
  if (!length)
    return;
  if (length >= INT_MAX)
    fatal("Output table item is too long.");
  itemlen = static_cast<int>(length);

  assert(cell->str == NULL);
  if (rowEnds[row] <= column)
    rowEnds[row] = column + 1;
  cell->strlength = itemlen;
  cell->fullrow = fullrow;
  cell->weAllocated = copy;
  if (copy) {
    cell->str = (char *) safe_malloc(itemlen + 1);
    memcpy(cell->str, item, itemlen);
    cell->str[itemlen] = '\0';
  } else {
    cell->str = (char *) item;
  }

  if (!fullrow && maxColLen[column] < itemlen)
    maxColLen[column] = itemlen;
}

void KmapOutputTable::addItemFormatted(unsigned int row, unsigned int column,
                                       bool fullrow, const char *fmt, ...) {
  char buf[4096];
  va_list ap;
  va_start(ap, fmt);
  int res = Vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  if (res < 0)
    fatal("Could not format output table item.");
  if (static_cast<size_t>(res) >= sizeof(buf))
    fatal("Formatted output table items are limited to %d bytes.", (int) sizeof(buf) - 1);

  addItem(row, column, fullrow, true, buf, res);
}

inline void KmapOutputTable::reserveOutput(size_t required) {
  if (required <= static_cast<size_t>(tableoutsz))
    return;
  if (required > INT_MAX)
    fatal("Output table is too large.");
  size_t capacity = tableoutsz ? static_cast<size_t>(tableoutsz) * 2 : 512;
  if (capacity < required)
    capacity = required;
  tableoutsz = capacity > INT_MAX ? INT_MAX : static_cast<int>(capacity);
  tableout = (char *) safe_realloc(tableout, tableoutsz);
}

char *KmapOutputTable::printableTable(int *size) {
  size_t pos = 0;
  reserveOutput(1);
  for (unsigned int row = 0; row < numRows; row++) {
    const unsigned int end = rowEnds[row];
    if (!end)
      continue;

    const KmapOutputTableCell *cells = getCellAddy(row, 0);
    for (unsigned int col = 0; col < end; col++) {
      const KmapOutputTableCell &cell = cells[col];
      // Spanning cells can be wider than their column. Only intermediate
      // columns need padding. Always leave room for the newline and NUL.
      if (col + 1 == end || cell.fullrow) {
        reserveOutput(pos + cell.strlength + 2);
        memcpy(tableout + pos, cell.str, cell.strlength);
        pos += cell.strlength;
        break;
      }

      size_t width = maxColLen[col] + 1;
      reserveOutput(pos + width + 2);
      if (cell.strlength)
        memcpy(tableout + pos, cell.str, cell.strlength);
      size_t padding = width - cell.strlength;
      if (padding == 1)
        tableout[pos + cell.strlength] = ' ';
      else
        memset(tableout + pos + cell.strlength, ' ', padding);
      pos += width;
    }
    tableout[pos++] = '\n';
  }
  tableout[pos] = '\0';
  if (size)
    *size = static_cast<int>(pos);
  return tableout;
}
