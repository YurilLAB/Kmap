/* Open exports without destroying the SQLite store they read. */
#ifndef KMAP_STORE_OUTPUT_H
#define KMAP_STORE_OUTPUT_H

#include "net_db.h"
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <vector>
#include <fcntl.h>
#include <sys/stat.h>
#ifdef WIN32
#include <winsock2.h>
#include <windows.h>
#include <io.h>
#include <share.h>
#else
#include <unistd.h>
#endif

// One output per instance. Write regular files beside their destination and
// publish only after successful input, output and close. Pipes and devices
// retain stream semantics. Callers must keep store paths stable during export.
class StoreOutput {
 public:
  StoreOutput() = default;
  StoreOutput(const StoreOutput &) = delete;
  StoreOutput &operator=(const StoreOutput &) = delete;
  ~StoreOutput() {
    if (fp_ && fp_ != stdout) std::fclose(fp_);
    if (!temporary_.empty()) std::remove(temporary_.c_str());
  }

  FILE *open_file(const char *path, const char *data_dir, std::string &error);
  bool commit(std::string &error) {
    error.clear();
    if (!fp_) { error = "output is not open"; return false; }
    if (std::ferror(fp_)) error = "stream write failed";
    if (std::fflush(fp_) != 0) error = std::strerror(errno);
#ifndef WIN32
    // Keep the temporary file private until all writes have succeeded.
    if (error.empty() && keep_mode_ && fchmod(fileno(fp_), mode_) != 0)
      error = std::strerror(errno);
#endif
    if (fp_ != stdout && std::fclose(fp_) != 0) error = std::strerror(errno);
    fp_ = nullptr;
    if (!error.empty()) return false;
    if (temporary_.empty()) return true; // stdout, a pipe or a device
#ifdef WIN32
    if (!MoveFileExA(temporary_.c_str(), target_.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
      error = std::error_code(GetLastError(), std::system_category()).message();
      return false;
    }
#else
    if (std::rename(temporary_.c_str(), target_.c_str()) != 0) {
      error = std::strerror(errno);
      return false;
    }
#endif
    temporary_.clear();
    return true;
  }

 private:
  FILE *fp_ = nullptr;
#ifndef WIN32
  bool keep_mode_ = false;
  mode_t mode_ = 0;
#endif
  std::string temporary_;
  std::string target_;
};

inline FILE *StoreOutput::open_file(const char *path, const char *data_dir,
                                    std::string &error) {
  error.clear();
  if (!path) return fp_ = stdout;
  if (!*path || !data_dir) { error = "invalid output path"; return nullptr; }
  // Reserve database names and SQLite sidecars even when absent.
  std::error_code path_error;
  auto absolute = std::filesystem::absolute(path, path_error);
  if (path_error) { error = path_error.message(); return nullptr; }
  auto destination = std::filesystem::weakly_canonical(absolute, path_error);
  if (path_error) { error = path_error.message(); return nullptr; }
  absolute = std::filesystem::absolute(data_dir, path_error);
  if (path_error) { error = path_error.message(); return nullptr; }
  auto directory = std::filesystem::weakly_canonical(absolute, path_error);
  if (path_error) { error = path_error.message(); return nullptr; }
#ifdef WIN32
  auto name = destination.filename().native();
  // A stream suffix can create its base file; protect every stream belonging
  // to a reserved store name, including the default ::$DATA stream.
  auto stream = name.find(L':');
  if (stream != std::wstring::npos) name.resize(stream);
  // Ordinary Win32 names discard trailing dots/spaces when a file is created.
  // Extended literal paths deliberately retain their distinct spelling.
  if (std::strncmp(path, "\\\\?\\", 4) != 0) {
    while (!name.empty() && (name.back() == L'.' || name.back() == L' ')) name.pop_back();
  }
  destination.replace_filename(name);
#else
  // Reserve ASCII database names across case-sensitive and insensitive
  // volumes. A catalog may later be copied to a different filesystem.
  auto fold = [](std::string value) {
    for (char &c : value)
      if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    return value;
  };
  const auto name = fold(destination.filename().native());
#endif
  std::vector<std::string> inputs;
  auto protect = [&](const std::string &base) {
    for (const char *suffix : {"", "-wal", "-shm", "-journal"})
      inputs.push_back(base + suffix);
  };
  auto protect_database = [&](const std::string &base) {
    protect((directory / std::filesystem::path(base).filename()).string());
    // SQLite on Unix resolves symbolic links before choosing the names of
    // its WAL, shared memory and journal. Guard both sets of names, even
    // when SQLite has not created those files yet.
    std::string target;
    if (!net_db_file_exists(base, error, &target) && !error.empty()) {
      error = "cannot inspect store file " + base + ": " + error;
      return false;
    }
    if (!target.empty()) protect(target);
    return true;
  };
  if (!protect_database(net_watchlist_path(data_dir)) ||
      !protect_database(std::string(data_dir) + "/topo.db")) return nullptr;
  for (int shard = 0; shard < NET_SHARD_COUNT; ++shard)
    if (!protect_database(net_shard_path(data_dir, shard))) return nullptr;

  for (const auto &input : inputs) {
    const std::filesystem::path reserved(input);
#ifdef WIN32
    const bool same = CompareStringOrdinal(destination.c_str(), -1, reserved.c_str(), -1, TRUE) == CSTR_EQUAL;
#else
    const bool same = name == fold(reserved.filename().native()) &&
        (destination.parent_path() == reserved.parent_path() ||
         std::filesystem::equivalent(destination.parent_path(), reserved.parent_path(), path_error));
    if (path_error) { error = path_error.message(); return nullptr; }
#endif
    if (same) { error = "output aliases a store file: " + input; return nullptr; }
  }
  // Check access and file identity without creating or truncating the target.
  int fd = -1;
#ifdef WIN32
  if (stream != std::wstring::npos) {
    error = "an export requires a regular filename, not an alternate stream";
    return nullptr;
  }
  if (_sopen_s(&fd, path, _O_WRONLY | _O_TEXT,
               _SH_DENYNO, _S_IREAD | _S_IWRITE) != 0) fd = -1;
#else
  fd = open(path, O_WRONLY);
#endif
  if (fd < 0 && errno != ENOENT) { error = std::strerror(errno); return nullptr; }
  const bool existing = fd >= 0;
  if (!existing) {
    auto status = std::filesystem::symlink_status(path, path_error);
    if (path_error && path_error != std::errc::no_such_file_or_directory) {
      error = path_error.message();
      return nullptr;
    }
    if (std::filesystem::is_symlink(status)) {
      error = "output is a dangling symbolic link";
      return nullptr;
    }
  }
  auto close_fd = [&]() {
#ifdef WIN32
    _close(fd);
#else
    close(fd);
#endif
  };
#ifdef WIN32
  HANDLE output_handle = existing ? reinterpret_cast<HANDLE>(_get_osfhandle(fd)) : INVALID_HANDLE_VALUE;
  const bool regular = !existing || GetFileType(output_handle) == FILE_TYPE_DISK;
  BY_HANDLE_FILE_INFORMATION output_info{};
  if (existing && regular && !GetFileInformationByHandle(output_handle, &output_info)) {
    error = "cannot identify output file"; close_fd(); return nullptr;
  }
#else
  struct stat output_info{};
  if (existing && fstat(fd, &output_info) != 0) {
    error = std::strerror(errno); close_fd(); return nullptr;
  }
  const bool regular = !existing || S_ISREG(output_info.st_mode);
#endif
  // Compare the open file against the same inventory to catch hard links.
  if (existing) {
    for (const auto &input : inputs) {
      bool same = false;
#ifdef WIN32
      HANDLE h = CreateFileA(input.c_str(), FILE_READ_ATTRIBUTES,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
      if (h == INVALID_HANDLE_VALUE) {
        DWORD code = GetLastError();
        if (code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND) continue;
        error = "cannot identify store file: " + input;
        close_fd(); return nullptr;
      }
      BY_HANDLE_FILE_INFORMATION info{};
      bool identified = GetFileInformationByHandle(h, &info) != 0;
      CloseHandle(h);
      if (!identified) {
        error = "cannot identify store file: " + input;
        close_fd(); return nullptr;
      }
      same = regular && output_info.dwVolumeSerialNumber == info.dwVolumeSerialNumber &&
          output_info.nFileIndexHigh == info.nFileIndexHigh &&
          output_info.nFileIndexLow == info.nFileIndexLow;
#else
      struct stat info{};
      if (stat(input.c_str(), &info) != 0) {
        if (errno == ENOENT) continue;
        error = "cannot identify store file: " + input;
        close_fd(); return nullptr;
      }
      same = output_info.st_dev == info.st_dev && output_info.st_ino == info.st_ino;
#endif
      if (same) {
        error = "output aliases a store file: " + input;
        close_fd(); return nullptr;
      }
    }
  }
  if (regular) {
    if (existing) close_fd();
    // Follow a valid symlink to its target, preserving the link itself.
    target_ = existing ? destination.string() : path;
    std::string candidate = (std::filesystem::path(target_).parent_path() /
                             ".kmap-output-XXXXXX").string();
#ifdef WIN32
    if (_mktemp_s(candidate.data(), candidate.size() + 1) != 0 ||
        _sopen_s(&fd, candidate.c_str(), _O_WRONLY | _O_CREAT | _O_EXCL | _O_TEXT,
                 _SH_DENYRW, _S_IREAD | _S_IWRITE) != 0) fd = -1;
#else
    fd = mkstemp(candidate.data());
#endif
    if (fd < 0) {
      error = std::string("cannot create temporary export: ") + std::strerror(errno);
      return nullptr;
    }
    temporary_ = candidate;
#ifndef WIN32
    // Keep ordinary permission bits on replacement. New reports start private.
    keep_mode_ = existing;
    mode_ = output_info.st_mode & 0777;
#endif
  }
#ifdef WIN32
  fp_ = _fdopen(fd, "w");
#else
  fp_ = fdopen(fd, "w");
#endif
  if (!fp_) { error = std::strerror(errno); close_fd(); }
  return fp_;
}

#endif
