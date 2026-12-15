// SPDX-License-Identifier: GPL-3.0-or-later

// Code signatures of guest executables: the identifier, team ID and entitlements from the
// Mach-O's embedded signature (LC_CODE_SIGNATURE superblob), for csops. Nothing is
// verified; the firmware's binaries are all platform binaries.
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

#include "codesign_parse.h"
#include "darwin.h"
#include "log.h"
#include "path.h"
#include "pidfd.h"
#include "proc.h"
#include "sep.h"
#include "trap.h"

namespace idroid { extern char g_exe_path[1024]; }

namespace idroid::trap {
namespace {

namespace d = idroid::darwin;

// Which file a signature was read from. A binary replaced at its path (an app reinstalled
// into its container) is another file, with a signature of its own; as on XNU, a process
// still running the old one keeps the old one's (proc::ExecImage).
struct FileId {
  uint64_t dev, ino, size;
  int64_t mtime_ns;
  bool operator==(const FileId& o) const {
    return dev == o.dev && ino == o.ino && size == o.size && mtime_ns == o.mtime_ns;
  }
};

FileId file_id(const struct stat& st) {
  return {static_cast<uint64_t>(st.st_dev), static_cast<uint64_t>(st.st_ino),
          static_cast<uint64_t>(st.st_size),
          static_cast<int64_t>(st.st_mtim.tv_sec) * 1000000000 + st.st_mtim.tv_nsec};
}

struct Sig : codesign_parse::ParsedSig {
  uint32_t hash;
  char path[512];
  FileId file;  // zero: nothing at the path
};

constexpr int kCache = 512;
std::mutex g_sig_mu;
Sig g_cache[kCache];
int g_next;
int g_count;

uint32_t path_hash(const char* s) {
  uint32_t h = 2166136261u;
  for (const auto* p = reinterpret_cast<const unsigned char*>(s); *p; ++p)
    h = (h ^ *p) * 16777619u;
  return h;
}

// A descriptor on the file a process runs (img), now that its path names another: the one
// the process holds (proc.cpp: hold_image), taken over with pidfd_getfd or reopened through
// /proc. -1 when neither is allowed, or the process holds no such file.
int open_image(const proc::ExecImage& img, const FileId& want) {
  if (img.fd < 0 || img.host_pid <= 0) return -1;
  int fd = -1;
  if (img.host_pid == getpid()) {
    fd = fcntl(img.fd, F_DUPFD_CLOEXEC, 0);
  } else {
    fd = pidfd::duplicate(img.host_pid, img.fd);
    if (fd < 0) {
      char p[64];
      snprintf(p, sizeof p, "/proc/%d/fd/%d", img.host_pid, img.fd);
      fd = open(p, O_RDONLY | O_CLOEXEC);
    }
  }
  struct stat st;
  if (fd >= 0 && (fstat(fd, &st) != 0 || !(file_id(st) == want))) {
    close(fd);
    fd = -1;
  }
  return fd;
}

Sig* find(uint32_t h, const char* guest_path, const FileId& file) {
  for (int i = 0; i < g_count; ++i) {
    Sig& c = g_cache[i];
    if (c.hash == h && c.file == file && strcmp(c.path, guest_path) == 0) return &c;
  }
  return nullptr;
}

// The signature of the executable at guest_path, or, given img, of the file a process
// started from it runs (which may since have been replaced at that path).
const Sig* sig_of(const char* guest_path, const proc::ExecImage* img = nullptr) {
  const uint32_t h = path_hash(guest_path);
  const FileId ran = img ? FileId{img->dev, img->ino, img->size, img->mtime_ns} : FileId{};
  if (ran.ino)
    if (const Sig* c = find(h, guest_path, ran)) return c;
  char hp[path::kMax];
  const bool resolved = path::resolve(guest_path, true, hp) == 0;
  struct stat st;
  FileId now = {};
  if (resolved && stat(hp, &st) == 0) now = file_id(st);
  int fd = -1;
  if (ran.ino && !(ran == now)) {
    fd = open_image(*img, ran);
    if (fd >= 0) now = ran;
    else  // answered from the file now at the path, as before images were tracked
      ILOG(kMissing, "csops: %s was replaced, and the old file host pid %d runs cannot be read",
           guest_path, img->host_pid);
  }
  if (fd < 0) {
    if (const Sig* c = find(h, guest_path, now)) return c;
    if (resolved) fd = open(hp, O_RDONLY | O_CLOEXEC);
    if (fd >= 0 && fstat(fd, &st) == 0) now = file_id(st);
  }
  const int idx = g_next++ % kCache;
  if (g_count < kCache) ++g_count;
  Sig& s = g_cache[idx];
  codesign_parse::free_parsed_sig(&s);
  s = {};
  s.hash = h;
  snprintf(s.path, sizeof s.path, "%s", guest_path);
  s.file = now;
  if (fd >= 0) {
    codesign_parse::parse_macho_signature(fd, &s);
    close(fd);
  }
  return &s;
}


void der_append_tlv(std::vector<uint8_t>& dst, uint8_t tag, const void* body, size_t len) {
  dst.push_back(tag);
  if (len < 128) {
    dst.push_back(static_cast<uint8_t>(len));
  } else if (len < 256) {
    dst.push_back(0x81);
    dst.push_back(static_cast<uint8_t>(len));
  } else {
    dst.push_back(0x82);
    dst.push_back(static_cast<uint8_t>((len >> 8) & 0xff));
    dst.push_back(static_cast<uint8_t>(len & 0xff));
  }
  const auto* p = static_cast<const uint8_t*>(body);
  dst.insert(dst.end(), p, p + len);
}

std::vector<uint8_t> der_utf8(const std::string& s) {
  std::vector<uint8_t> out;
  der_append_tlv(out, 0x0c, s.data(), s.size());
  return out;
}

std::vector<uint8_t> der_pair(const std::string& key, const std::vector<uint8_t>& val) {
  std::vector<uint8_t> body = der_utf8(key);
  body.insert(body.end(), val.begin(), val.end());
  std::vector<uint8_t> seq;
  der_append_tlv(seq, 0x30, body.data(), body.size());
  return seq;
}

// Synthesizes minimal XML (0xfade7171) or Apple CoreEntitlements DER (0xfade7172) entitlements
// for third-party user apps whose ad-hoc signature lacks them, so securityd keychain queries
// (SecItemCopyMatching / SecItemAdd) succeed instead of returning errSecMissingEntitlement (-34018).
std::vector<uint8_t> synthesize_user_app_entitlements(const char* gpath, const Sig* s, bool want_der) {
  std::string ident = s->ident[0] ? std::string(s->ident) : std::string();
  if (ident.empty()) {
    const char* base = strrchr(gpath, '/');
    ident = (base && base[1]) ? std::string(base + 1) : std::string(gpath);
  }
  std::string team = s->team[0] ? std::string(s->team) : std::string("IDROID0000");
  std::string app_id = team + "." + ident;

  std::vector<uint8_t> payload;
  if (!want_der) {
    std::string xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
        "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
        "<plist version=\"1.0\">\n<dict>\n"
        "  <key>application-identifier</key>\n"
        "  <string>" + app_id + "</string>\n"
        "  <key>com.apple.developer.team-identifier</key>\n"
        "  <string>" + team + "</string>\n"
        "  <key>get-task-allow</key>\n"
        "  <true/>\n"
        "  <key>keychain-access-groups</key>\n"
        "  <array>\n    <string>" + app_id + "</string>\n  </array>\n"
        "</dict>\n</plist>\n";
    payload.assign(xml.begin(), xml.end());
  } else {
    uint8_t true_val = 0xff;
    std::vector<uint8_t> bool_true;
    der_append_tlv(bool_true, 0x01, &true_val, 1);

    std::vector<uint8_t> kcg_elem = der_utf8(app_id);
    std::vector<uint8_t> kcg_seq;
    der_append_tlv(kcg_seq, 0x30, kcg_elem.data(), kcg_elem.size());

    std::vector<uint8_t> pairs;
    auto add = [&](const std::vector<uint8_t>& v) { pairs.insert(pairs.end(), v.begin(), v.end()); };
    add(der_pair("application-identifier", der_utf8(app_id)));
    add(der_pair("com.apple.developer.team-identifier", der_utf8(team)));
    add(der_pair("get-task-allow", bool_true));
    add(der_pair("keychain-access-groups", kcg_seq));

    std::vector<uint8_t> dict;
    der_append_tlv(dict, 0xb0, pairs.data(), pairs.size());  // CoreEntitlements dict tag

    uint8_t ver_one = 1;
    std::vector<uint8_t> outer_body;
    der_append_tlv(outer_body, 0x02, &ver_one, 1);
    outer_body.insert(outer_body.end(), dict.begin(), dict.end());

    der_append_tlv(payload, 0x70, outer_body.data(), outer_body.size());  // CoreEntitlements root tag
  }

  uint32_t total = static_cast<uint32_t>(8 + payload.size());
  uint32_t magic = __builtin_bswap32(want_der ? 0xfade7172u : 0xfade7171u);
  uint32_t len_be = __builtin_bswap32(total);
  std::vector<uint8_t> blob(total);
  memcpy(blob.data(), &magic, 4);
  memcpy(blob.data() + 4, &len_be, 4);
  memcpy(blob.data() + 8, payload.data(), payload.size());
  return blob;
}

int copy_token(const void* start, uint32_t length, uint64_t usize, uint64_t uaddr) {
  uint8_t fake[8] = {};
  if (usize < 8) return d::ERANGE_;
  if (!start) {
    memcpy(reinterpret_cast<void*>(uaddr), fake, 8);
    return 0;
  }
  if (usize < length) {
    uint32_t l = __builtin_bswap32(length);
    memcpy(fake + 4, &l, 4);
    memcpy(reinterpret_cast<void*>(uaddr), fake, 8);
    return d::ERANGE_;
  }
  memcpy(reinterpret_cast<void*>(uaddr), start, length);
  return 0;
}

}  // namespace

// The value of an entitlement in a program's signature, read from the XML form
// (<key>NAME</key> followed by the value): "" when the entitlement is absent or false, the
// text of its first string when it is a string or a list of strings, "true" otherwise.
bool entitlement(const char* guest_path, const char* key, char* out, size_t cap) {
  out[0] = 0;
  // Asked of this process's own executable (its exec, its MIG calls): the file it runs.
  proc::ExecImage img;
  char own[512];
  const bool self = proc::image_of(proc::self_pid(), own, sizeof own, &img) && strcmp(own, guest_path) == 0;
  std::lock_guard<std::mutex> lock(g_sig_mu);
  const Sig* s = sig_of(guest_path, self ? &img : nullptr);
  if (!s->ents || s->ents_len <= 8) return false;
  char want[200];
  int n = snprintf(want, sizeof want, "<key>%s</key>", key);
  const char* p = static_cast<const char*>(memmem(s->ents + 8, s->ents_len - 8, want, static_cast<size_t>(n)));
  if (!p) return false;
  const char* end = reinterpret_cast<const char*>(s->ents) + s->ents_len;
  p += n;
  auto skip = [&](const char* tag) {
    while (p < end && (*p == ' ' || *p == '\n' || *p == '\t' || *p == '\r')) ++p;
    size_t len = strlen(tag);
    if (static_cast<size_t>(end - p) < len || memcmp(p, tag, len)) return false;
    p += len;
    return true;
  };
  if (skip("<false/>")) return false;
  skip("<array>");
  if (skip("<string>")) {
    const char* e = static_cast<const char*>(memmem(p, static_cast<size_t>(end - p), "</string>", 9));
    size_t len = e ? static_cast<size_t>(e - p) : 0;
    if (len >= cap) len = cap - 1;
    memcpy(out, p, len);
    out[len] = 0;
  } else {
    snprintf(out, cap, "true");
  }
  return true;
}

// csops(pid, ops, useraddr, usersize) / csops_audittoken(..., token)
Sys csops(Ctx&, const uint64_t* a) {
  int32_t pid = static_cast<int32_t>(a[0]);
  uint32_t ops = static_cast<uint32_t>(a[1]);
  uint64_t uaddr = a[2], usize = a[3];
  char gpath[512];
  int32_t target_pid = pid ? pid : proc::self_pid();
  proc::ExecImage img;
  if (!proc::image_of(target_pid, gpath, sizeof gpath, &img)) return Sys::fail(d::ESRCH_);
  if (sep::is_traced_daemon(g_exe_path)) {
    const char* base = strrchr(g_exe_path, '/');
    logf("ikernel: SEP csops(%s pid %d) target=%d(%s) op=%u usize=%llu",
         base ? base + 1 : g_exe_path, proc::self_pid(), target_pid, gpath, ops,
         static_cast<unsigned long long>(usize));
  }
  const bool is_user_app = strncmp(gpath, "/private/var/containers/Bundle/Application/", 43) == 0 ||
                           strncmp(gpath, "/var/containers/Bundle/Application/", 35) == 0;
  switch (ops) {
    case 0: {  // STATUS: platform binaries carry full platform flags; third-party user apps
               // must NOT carry CS_PLATFORM_BINARY / CS_DYLD_PLATFORM / CS_REQUIRE_LV so dyld
               // allows loading their embedded third-party frameworks and dylibs. Only explicitly
               // opt-in managed tweak-injection targets (proc::tweak_injected) and akd's Anisette
               // bridge (proc::anisette_injected) drop CS_RESTRICT/LV/HARD/KILL and set CS_DEBUGGED.
      uint32_t flags = is_user_app
          ? (0x1u | 0x2u | 0x4000u | 0x20000000u)  // CS_VALID | CS_ADHOC | CS_ENTITLEMENTS_VALIDATED | CS_SIGNED
          : (0x1u | 0x100u | 0x200u | 0x800u | 0x1000u | 0x2000u | 0x4000u | 0x2000000u | 0x4000000u | 0x20000000u);
      if (proc::tweak_injected(target_pid) || proc::anisette_injected(target_pid)) {
        flags &= ~(0x100u | 0x200u | 0x800u | 0x2000u);
        flags |= 0x10000000u;  // CS_DEBUGGED
      }
      if (usize >= 4) memcpy(reinterpret_cast<void*>(uaddr), &flags, 4);
      return Sys::ok();
    }
    case 5: {  // CDHASH
      if (usize < 20) return Sys::fail(d::ERANGE_);
      std::lock_guard<std::mutex> lock(g_sig_mu);
      const Sig* s = sig_of(gpath, &img);
      if (s->has_cdhash) memcpy(reinterpret_cast<void*>(uaddr), s->cdhash, 20);
      else memset(reinterpret_cast<void*>(uaddr), 0, 20);
      return Sys::ok();
    }
    case 6: {  // PIDOFFSET: Mach-O slice offset inside a fat binary (off_t)
      if (usize < 8) return Sys::fail(d::ERANGE_);
      std::lock_guard<std::mutex> lock(g_sig_mu);
      const Sig* s = sig_of(gpath, &img);
      uint64_t off = s->slice_offset;
      memcpy(reinterpret_cast<void*>(uaddr), &off, 8);
      return Sys::ok();
    }
    case 10: {  // BLOB: embedded CS_SuperBlob (0xfade0cc0)
      std::lock_guard<std::mutex> lock(g_sig_mu);
      const Sig* s = sig_of(gpath, &img);
      if (!s->superblob) return Sys::fail(d::ENOENT_);
      int e = copy_token(s->superblob, s->superblob_len, usize, uaddr);
      return e ? Sys::fail(e) : Sys::ok();
    }
    case 7: case 16: {  // ENTITLEMENTS_BLOB, DER_ENTITLEMENTS_BLOB
      std::lock_guard<std::mutex> lock(g_sig_mu);
      const Sig* s = sig_of(gpath, &img);
      const void* ptr = ops == 7 ? s->ents : s->der;
      uint32_t len = ops == 7 ? s->ents_len : s->der_len;
      std::vector<uint8_t> synth;
      if (!ptr && is_user_app) {
        synth = synthesize_user_app_entitlements(gpath, s, ops == 16);
        ptr = synth.data();
        len = static_cast<uint32_t>(synth.size());
      }
      int e = copy_token(ptr, len, usize, uaddr);
      return e ? Sys::fail(e) : Sys::ok();
    }
    case 11: case 14: {  // IDENTITY, TEAMID
      std::lock_guard<std::mutex> lock(g_sig_mu);
      const Sig* s = sig_of(gpath, &img);
      const char* id = ops == 11 ? s->ident : s->team;
      if (!id[0] && ops == 11) {
        const char* base = strrchr(gpath, '/');
        id = base && base[1] ? base + 1 : gpath;
      }
      if (!id[0] && ops == 14 && is_user_app) {
        id = "IDROID0000";
      }
      if (!id[0]) return Sys::fail(d::ENOENT_);
      if (usize < 8) return Sys::fail(d::ERANGE_);
      uint32_t idlen = static_cast<uint32_t>(strlen(id)) + 1, len = idlen + 8;
      uint8_t fake[8] = {};
      uint32_t l = __builtin_bswap32(len);
      memcpy(fake + 4, &l, 4);
      memcpy(reinterpret_cast<void*>(uaddr), fake, 8);
      if (usize < len) return Sys::fail(d::ERANGE_);
      memcpy(reinterpret_cast<uint8_t*>(uaddr) + 8, id, idlen);
      return Sys::ok();
    }
    case 17: {  // VALIDATION_CATEGORY: platform (1) for system, development (3) for user apps
      uint32_t cat = is_user_app ? 3 : 1;
      if (usize >= 4) memcpy(reinterpret_cast<void*>(uaddr), &cat, 4);
      return Sys::ok();
    }
    case 1: case 2: case 3: case 8: case 9: case 12: case 13: case 15:
      return Sys::ok();  // mark/clear operations
    default:
      ILOG(kMissing, "csops op %u", ops);
      return Sys::fail(d::EINVAL_);
  }
}

}  // namespace idroid::trap
