// SPDX-License-Identifier: GPL-3.0-or-later

#include "sep.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <cstdio>
#include <cstring>

#include "identity.h"
#include "log.h"
#include "path.h"
#include "proc.h"
#include "shm.h"
#include "vm.h"

namespace idroid {
extern char g_exe_path[1024];
}

namespace idroid::sep {
namespace {

constexpr int32_t kIOReturnSuccess = 0;
constexpr int32_t kIOReturnBadArgument = static_cast<int32_t>(0xe00002c2u);
constexpr int32_t kIOReturnNoSpace = static_cast<int32_t>(0xe00002e8u);
constexpr uint32_t kLegacyWrappedKeyMagic = 0x574b4449u;  // 'IDKW': pre-vSEP AppleKeyStore envelope

// Shared virtual SEP hardware state (initialized once in PID 1, shared across forks).
struct SepShm {
  uint8_t root_seed[64];
  uint8_t uid_key[32];
  uint8_t gid_key[32];
  uint8_t aks_master[32];
  uint8_t refkey_master[32];
  uint32_t initialized;
  std::atomic<uint32_t> trace_count;
};

SepShm* g_sep = nullptr;

// ---------------------------------------------------------------------------
// Clean-room SHA-256 (FIPS 180-4)
// ---------------------------------------------------------------------------
struct Sha256 {
  uint32_t h[8];
  uint64_t len;
  uint8_t buf[64];
  size_t fill;

  static inline uint32_t rotr(uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); }

  void init() {
    h[0] = 0x6a09e667u;
    h[1] = 0xbb67ae85u;
    h[2] = 0x3c6ef372u;
    h[3] = 0xa54ff53au;
    h[4] = 0x510e527fu;
    h[5] = 0x9b05688cu;
    h[6] = 0x1f83d9abu;
    h[7] = 0x5be0cd19u;
    len = 0;
    fill = 0;
  }

  void compress(const uint8_t blk[64]) {
    static constexpr uint32_t K[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
    };
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
      w[i] = (static_cast<uint32_t>(blk[i * 4]) << 24) |
             (static_cast<uint32_t>(blk[i * 4 + 1]) << 16) |
             (static_cast<uint32_t>(blk[i * 4 + 2]) << 8) |
             static_cast<uint32_t>(blk[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
      uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
      uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
    uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; ++i) {
      uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      uint32_t ch = (e & f) ^ ((~e) & g);
      uint32_t t1 = hh + S1 + ch + K[i] + w[i];
      uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      uint32_t t2 = S0 + maj;
      hh = g; g = f; f = e; e = d + t1;
      d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
  }

  void update(const void* data, size_t n) {
    const auto* p = static_cast<const uint8_t*>(data);
    len += n;
    if (fill) {
      size_t take = 64 - fill;
      if (n < take) take = n;
      memcpy(buf + fill, p, take);
      fill += take;
      p += take;
      n -= take;
      if (fill == 64) {
        compress(buf);
        fill = 0;
      }
    }
    while (n >= 64) {
      compress(p);
      p += 64;
      n -= 64;
    }
    if (n) {
      memcpy(buf, p, n);
      fill = n;
    }
  }

  void final(uint8_t out[32]) {
    uint64_t bits = len * 8;
    uint8_t pad = 0x80;
    update(&pad, 1);
    uint8_t zero[64] = {};
    if (fill > 56) {
      update(zero, 64 - fill);
    }
    if (fill < 56) {
      update(zero, 56 - fill);
    }
    uint8_t len_be[8];
    for (int i = 0; i < 8; ++i) len_be[i] = static_cast<uint8_t>(bits >> (56 - 8 * i));
    update(len_be, 8);
    for (int i = 0; i < 8; ++i) {
      out[i * 4] = static_cast<uint8_t>(h[i] >> 24);
      out[i * 4 + 1] = static_cast<uint8_t>(h[i] >> 16);
      out[i * 4 + 2] = static_cast<uint8_t>(h[i] >> 8);
      out[i * 4 + 3] = static_cast<uint8_t>(h[i]);
    }
  }
};

void hmac_sha256(const uint8_t* key, size_t key_len, const void* msg, size_t msg_len,
                 uint8_t out[32]) {
  uint8_t k[64] = {};
  if (key_len > 64) {
    Sha256 s;
    s.init();
    s.update(key, key_len);
    s.final(k);
  } else {
    memcpy(k, key, key_len);
  }
  uint8_t ipad[64], opad[64];
  for (int i = 0; i < 64; ++i) {
    ipad[i] = k[i] ^ 0x36u;
    opad[i] = k[i] ^ 0x5cu;
  }
  uint8_t inner[32];
  Sha256 s1;
  s1.init();
  s1.update(ipad, 64);
  s1.update(msg, msg_len);
  s1.final(inner);

  Sha256 s2;
  s2.init();
  s2.update(opad, 64);
  s2.update(inner, 32);
  s2.final(out);
}

void hkdf_sha256_32(const uint8_t* salt, size_t salt_len, const uint8_t* ikm, size_t ikm_len,
                    const char* info, uint8_t out[32]) {
  uint8_t prk[32];
  hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
  std::string msg(info);
  msg.push_back(static_cast<char>(1));
  hmac_sha256(prk, 32, msg.data(), msg.size(), out);
}

// ---------------------------------------------------------------------------
// Clean-room AES-256 (FIPS 197) + RFC 3394 AES-256 Key Wrap / Key Unwrap
// ---------------------------------------------------------------------------
struct Aes256 {
  uint32_t ek[60];
  uint32_t dk[60];

  static constexpr uint8_t kSbox[256] = {
      0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
      0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
      0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
      0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
      0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
      0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
      0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
      0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
      0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
      0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
      0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
      0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
      0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
      0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
      0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
      0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
  };

  static constexpr uint8_t kInvSbox[256] = {
      0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
      0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
      0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
      0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
      0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
      0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
      0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
      0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
      0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
      0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
      0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
      0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
      0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
      0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
      0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
      0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d,
  };

  static inline uint8_t xtime(uint8_t x) { return static_cast<uint8_t>((x << 1) ^ ((x & 0x80u) ? 0x1bu : 0u)); }
  static inline uint8_t mul(uint8_t a, uint8_t b) {
    uint8_t r = 0;
    for (int i = 0; i < 8; ++i) {
      if (b & 1u) r ^= a;
      a = xtime(a);
      b >>= 1;
    }
    return r;
  }

  static inline uint32_t sub_word(uint32_t w) {
    return (static_cast<uint32_t>(kSbox[(w >> 24) & 0xff]) << 24) |
           (static_cast<uint32_t>(kSbox[(w >> 16) & 0xff]) << 16) |
           (static_cast<uint32_t>(kSbox[(w >> 8) & 0xff]) << 8) |
           static_cast<uint32_t>(kSbox[w & 0xff]);
  }

  void set_key(const uint8_t key[32]) {
    static constexpr uint32_t kRcon[8] = {0x01000000u, 0x02000000u, 0x04000000u, 0x08000000u,
                                          0x10000000u, 0x20000000u, 0x40000000u, 0x80000000u};
    for (int i = 0; i < 8; ++i) {
      ek[i] = (static_cast<uint32_t>(key[4 * i]) << 24) |
              (static_cast<uint32_t>(key[4 * i + 1]) << 16) |
              (static_cast<uint32_t>(key[4 * i + 2]) << 8) |
              static_cast<uint32_t>(key[4 * i + 3]);
    }
    for (int i = 8; i < 60; ++i) {
      uint32_t t = ek[i - 1];
      if ((i % 8) == 0) {
        t = sub_word((t << 8) | (t >> 24)) ^ kRcon[i / 8 - 1];
      } else if ((i % 8) == 4) {
        t = sub_word(t);
      }
      ek[i] = ek[i - 8] ^ t;
    }
    for (int r = 0; r <= 14; ++r) {
      for (int c = 0; c < 4; ++c) dk[r * 4 + c] = ek[(14 - r) * 4 + c];
    }
  }

  static void add_round_key(uint8_t s[16], const uint32_t rk[4]) {
    for (int c = 0; c < 4; ++c) {
      s[4 * c] ^= static_cast<uint8_t>(rk[c] >> 24);
      s[4 * c + 1] ^= static_cast<uint8_t>(rk[c] >> 16);
      s[4 * c + 2] ^= static_cast<uint8_t>(rk[c] >> 8);
      s[4 * c + 3] ^= static_cast<uint8_t>(rk[c]);
    }
  }

  void encrypt_block(const uint8_t in[16], uint8_t out[16]) const {
    uint8_t s[16];
    memcpy(s, in, 16);
    add_round_key(s, ek);
    for (int r = 1; r <= 14; ++r) {
      for (int i = 0; i < 16; ++i) s[i] = kSbox[s[i]];
      // ShiftRows (column-major layout: s[col*4 + row])
      uint8_t t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
      t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
      t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
      if (r < 14) {
        for (int c = 0; c < 4; ++c) {
          uint8_t a0 = s[4 * c], a1 = s[4 * c + 1], a2 = s[4 * c + 2], a3 = s[4 * c + 3];
          uint8_t ax = a0 ^ a1 ^ a2 ^ a3;
          s[4 * c] ^= ax ^ xtime(a0 ^ a1);
          s[4 * c + 1] ^= ax ^ xtime(a1 ^ a2);
          s[4 * c + 2] ^= ax ^ xtime(a2 ^ a3);
          s[4 * c + 3] ^= ax ^ xtime(a3 ^ a0);
        }
      }
      add_round_key(s, ek + r * 4);
    }
    memcpy(out, s, 16);
  }

  void decrypt_block(const uint8_t in[16], uint8_t out[16]) const {
    uint8_t s[16];
    memcpy(s, in, 16);
    add_round_key(s, dk);
    for (int r = 1; r <= 14; ++r) {
      // InvShiftRows
      uint8_t t = s[13]; s[13] = s[9]; s[9] = s[5]; s[5] = s[1]; s[1] = t;
      t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
      t = s[3]; s[3] = s[7]; s[7] = s[11]; s[11] = s[15]; s[15] = t;
      for (int i = 0; i < 16; ++i) s[i] = kInvSbox[s[i]];
      add_round_key(s, dk + r * 4);
      if (r < 14) {
        for (int c = 0; c < 4; ++c) {
          uint8_t a0 = s[4 * c], a1 = s[4 * c + 1], a2 = s[4 * c + 2], a3 = s[4 * c + 3];
          s[4 * c] = mul(a0, 14) ^ mul(a1, 11) ^ mul(a2, 13) ^ mul(a3, 9);
          s[4 * c + 1] = mul(a0, 9) ^ mul(a1, 14) ^ mul(a2, 11) ^ mul(a3, 13);
          s[4 * c + 2] = mul(a0, 13) ^ mul(a1, 9) ^ mul(a2, 14) ^ mul(a3, 11);
          s[4 * c + 3] = mul(a0, 11) ^ mul(a1, 13) ^ mul(a2, 9) ^ mul(a3, 14);
        }
      }
    }
    memcpy(out, s, 16);
  }
};

// RFC 3394 AES-256 Key Wrap (input len must be >= 16 and multiple of 8).
bool aes256_key_wrap(const uint8_t kek[32], const uint8_t iv[8],
                     const uint8_t* pt, size_t pt_len, uint8_t* ct_out) {
  if (pt_len < 16 || (pt_len % 8) != 0) return false;
  const size_t n = pt_len / 8;
  Aes256 aes;
  aes.set_key(kek);
  uint8_t a[8];
  memcpy(a, iv, 8);
  memcpy(ct_out + 8, pt, pt_len);
  uint8_t blk[16], enc[16];
  for (size_t j = 0; j < 6; ++j) {
    for (size_t i = 1; i <= n; ++i) {
      memcpy(blk, a, 8);
      memcpy(blk + 8, ct_out + i * 8, 8);
      aes.encrypt_block(blk, enc);
      uint64_t t = n * j + i;
      for (int k = 0; k < 8; ++k) a[k] = enc[k] ^ static_cast<uint8_t>(t >> (56 - 8 * k));
      memcpy(ct_out + i * 8, enc + 8, 8);
    }
  }
  memcpy(ct_out, a, 8);
  return true;
}

bool aes256_key_unwrap(const uint8_t kek[32], const uint8_t expected_iv[8],
                       const uint8_t* ct, size_t ct_len, uint8_t* pt_out) {
  if (ct_len < 24 || (ct_len % 8) != 0) return false;
  const size_t n = ct_len / 8 - 1;
  Aes256 aes;
  aes.set_key(kek);
  uint8_t a[8];
  memcpy(a, ct, 8);
  memcpy(pt_out, ct + 8, n * 8);
  uint8_t blk[16], dec[16];
  for (int j = 5; j >= 0; --j) {
    for (size_t i = n; i >= 1; --i) {
      uint64_t t = n * static_cast<size_t>(j) + i;
      for (int k = 0; k < 8; ++k) blk[k] = a[k] ^ static_cast<uint8_t>(t >> (56 - 8 * k));
      memcpy(blk + 8, pt_out + (i - 1) * 8, 8);
      aes.decrypt_block(blk, dec);
      memcpy(a, dec, 8);
      memcpy(pt_out + (i - 1) * 8, dec + 8, 8);
    }
  }
  uint8_t diff = 0;
  for (int k = 0; k < 8; ++k) diff |= static_cast<uint8_t>(a[k] ^ expected_iv[k]);
  return diff == 0;
}

void aks_class_kek(uint32_t cls_id, uint8_t kek[32], uint8_t iv[8]) {
  char info[32];
  snprintf(info, sizeof info, "aks-class-%u", cls_id);
  const uint8_t* master = g_sep ? g_sep->aks_master : nullptr;
  static const uint8_t kFallback[32] = {0x49, 0x44, 0x52, 0x4f, 0x49, 0x44};
  hkdf_sha256_32(reinterpret_cast<const uint8_t*>("iDroid-AKS-KEK"), 14,
                 master ? master : kFallback, 32, info, kek);
  iv[0] = 0xa6; iv[1] = 0xa6; iv[2] = 0xa6; iv[3] = 0xa6;
  iv[4] = static_cast<uint8_t>(cls_id >> 24);
  iv[5] = static_cast<uint8_t>(cls_id >> 16);
  iv[6] = static_cast<uint8_t>(cls_id >> 8);
  iv[7] = static_cast<uint8_t>(cls_id);
}

// ---------------------------------------------------------------------------
// Minimal ASN.1 DER SET of SEQUENCE { UTF8String key, value } decoder for logging
// ---------------------------------------------------------------------------
bool read_der_tlv(const uint8_t* p, size_t end, size_t* pos, uint8_t* tag,
                  const uint8_t** val, size_t* vlen) {
  if (*pos + 2 > end) return false;
  *tag = p[(*pos)++];
  uint8_t l0 = p[(*pos)++];
  size_t len = 0;
  if ((l0 & 0x80u) == 0) {
    len = l0;
  } else {
    unsigned n = l0 & 0x7fu;
    if (n == 0 || n > 4 || *pos + n > end) return false;
    for (unsigned i = 0; i < n; ++i) len = (len << 8) | p[(*pos)++];
  }
  if (*pos + len > end) return false;
  *val = p + *pos;
  *vlen = len;
  *pos += len;
  return true;
}

std::string summarize_der_set(const std::string& raw) {
  if (raw.empty()) return "{}";
  const auto* p = reinterpret_cast<const uint8_t*>(raw.data());
  size_t pos = 0;
  uint8_t tag = 0;
  const uint8_t* body = nullptr;
  size_t blen = 0;
  if (!read_der_tlv(p, raw.size(), &pos, &tag, &body, &blen) || tag != 0x31) return "(non-SET)";
  std::string out = "{";
  size_t bpos = 0;
  bool first = true;
  while (bpos < blen) {
    uint8_t stag = 0;
    const uint8_t* seq = nullptr;
    size_t slen = 0;
    if (!read_der_tlv(body, blen, &bpos, &stag, &seq, &slen) || stag != 0x30) break;
    size_t spos = 0;
    uint8_t ktag = 0, vtag = 0;
    const uint8_t* kv = nullptr;
    const uint8_t* vv = nullptr;
    size_t klen = 0, vlen = 0;
    if (!read_der_tlv(seq, slen, &spos, &ktag, &kv, &klen)) break;
    if (!read_der_tlv(seq, slen, &spos, &vtag, &vv, &vlen)) break;
    if (!first) out += ", ";
    first = false;
    out.append(reinterpret_cast<const char*>(kv), klen);
    out += "=";
    if (vtag == 0x0c || vtag == 0x13 || vtag == 0x16) {
      out += "\"";
      out.append(reinterpret_cast<const char*>(vv), vlen);
      out += "\"";
    } else if (vtag == 0x02 && vlen > 0 && vlen <= 8) {
      int64_t num = (vv[0] & 0x80u) ? -1 : 0;
      for (size_t i = 0; i < vlen; ++i) num = (num << 8) | vv[i];
      char nb[32];
      snprintf(nb, sizeof nb, "%lld", static_cast<long long>(num));
      out += nb;
    } else if (vtag == 0x01 && vlen == 1) {
      out += vv[0] ? "true" : "false";
    } else {
      char nb[32];
      snprintf(nb, sizeof nb, "<tag=0x%02x len=%zu>", vtag, vlen);
      out += nb;
    }
  }
  out += "}";
  return out;
}

bool fill_random(uint8_t* buf, size_t n) {
  size_t done = 0;
  while (done < n) {
    ssize_t r = getrandom(buf + done, n - done, 0);
    if (r > 0) {
      done += static_cast<size_t>(r);
      continue;
    }
    if (r < 0 && errno == EINTR) continue;
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    while (done < n) {
      ssize_t rr = read(fd, buf + done, n - done);
      if (rr <= 0) break;
      done += static_cast<size_t>(rr);
    }
    close(fd);
    return done == n;
  }
  return true;
}

const char* prog_base(const char* p) {
  const char* s = strrchr(p, '/');
  return s ? s + 1 : p;
}

bool write_output(const uint8_t* data, size_t len, uint32_t* inband_out, uint64_t ool_addr,
                  uint64_t ool_out, uint64_t* ool_written, std::vector<uint8_t>& obytes,
                  int32_t* ret_out) {
  if (ool_addr && ool_out) {
    if (len > ool_out) {
      *ret_out = kIOReturnNoSpace;
      return true;
    }
    if (!vm::range_in_guest(ool_addr, len)) {
      *ret_out = kIOReturnBadArgument;
      return true;
    }
    if (len) memcpy(reinterpret_cast<void*>(ool_addr), data, len);
    *ool_written = len;
    *inband_out = 0;
    *ret_out = kIOReturnSuccess;
    return true;
  }
  if (*inband_out < len) {
    *ret_out = kIOReturnNoSpace;
    return true;
  }
  *inband_out = static_cast<uint32_t>(len);
  obytes.assign(data, data + len);
  *ret_out = kIOReturnSuccess;
  return true;
}

}  // namespace

void init() {
  if (g_sep) return;
  g_sep = shm::make<SepShm>();
  if (!g_sep) return;

  char hbuf[path::kMax];
  bool loaded = false;
  if (path::resolve("/private/var/idroid/sep.key", true, hbuf) == 0) {
    int fd = open(hbuf, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
      uint8_t tmp[64];
      if (read(fd, tmp, sizeof tmp) == sizeof tmp) {
        memcpy(g_sep->root_seed, tmp, sizeof tmp);
        loaded = true;
      }
      close(fd);
    }
    if (!loaded) {
      if (fill_random(g_sep->root_seed, sizeof g_sep->root_seed)) {
        // Ensure parent dir exists.
        char dir[path::kMax];
        if (path::resolve("/private/var/idroid", true, dir) == 0) mkdir(dir, 0755);
        std::string tmp_path = std::string(hbuf) + ".tmp";
        int wfd = open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (wfd >= 0) {
          if (write(wfd, g_sep->root_seed, sizeof g_sep->root_seed) == sizeof g_sep->root_seed) {
            close(wfd);
            chmod(tmp_path.c_str(), 0600);
            rename(tmp_path.c_str(), hbuf);
            loaded = true;
          } else {
            close(wfd);
            unlink(tmp_path.c_str());
          }
        }
      }
    }
  }

  const auto& id = identity::get();
  const auto& sb = identity::smbios();
  hkdf_sha256_32(sb.uuid_bytes, sizeof sb.uuid_bytes, g_sep->root_seed, sizeof g_sep->root_seed,
                 "iDroid-vSEP-UID-v1", g_sep->uid_key);
  hkdf_sha256_32(reinterpret_cast<const uint8_t*>(id.machine), strlen(id.machine),
                 reinterpret_cast<const uint8_t*>(id.board), strlen(id.board),
                 "iDroid-vSEP-GID-v1", g_sep->gid_key);
  hkdf_sha256_32(sb.uuid_bytes, sizeof sb.uuid_bytes, g_sep->root_seed, sizeof g_sep->root_seed,
                 "iDroid-vSEP-AKS-v1", g_sep->aks_master);
  hkdf_sha256_32(sb.uuid_bytes, sizeof sb.uuid_bytes, g_sep->root_seed, sizeof g_sep->root_seed,
                 "iDroid-vSEP-RefKey-v1", g_sep->refkey_master);
  g_sep->initialized = 1;

  logf("ikernel: vSEP initialized (%s persisted=%d uid=%02x%02x%02x%02x..)",
       id.machine, loaded ? 1 : 0,
       g_sep->uid_key[0], g_sep->uid_key[1], g_sep->uid_key[2], g_sep->uid_key[3]);
}

bool is_traced_daemon(const char* exe_path) {
  const char* prog = prog_base(exe_path);
  return !strcmp(prog, "absd") || !strcmp(prog, "adid") ||
         !strncmp(prog, "fairplay", 8) || !strcmp(prog, "mobileactivationd");
}

bool aks_method(uint32_t conn_type, uint32_t selector, const std::vector<uint64_t>& scalars,
                const std::string& inband, uint32_t scalar_out, uint32_t* inband_out,
                uint64_t ool_addr, uint64_t ool_out, uint64_t* ool_written,
                std::vector<uint64_t>& oscal, std::vector<uint8_t>& obytes, int32_t* ret_out) {
  *ret_out = kIOReturnSuccess;
  switch (selector) {
    case 0:  // AppleKeyStoreUserClient::open
      return true;

    case 7:  // aks_get_lock_state(handle) -> flags (no_passcode=2 | been_unlocked=4)
      if (scalar_out >= 1) oscal[0] = 2 | 4;
      return true;

    case 10: {  // aks_wrap_key(key, class, handle) -> wrapped key (+8B), class
      if (inband.empty() || inband.size() > 64) {
        *ret_out = kIOReturnBadArgument;
        return true;
      }
      const uint32_t cls_id = scalars.size() > 1 ? static_cast<uint32_t>(scalars[1]) : 0;
      const size_t out_len = 8 + inband.size();
      if (*inband_out < out_len) {
        *ret_out = kIOReturnNoSpace;
        return true;
      }
      obytes.resize(out_len);
      if (inband.size() >= 16 && (inband.size() % 8) == 0) {
        uint8_t kek[32], iv[8];
        aks_class_kek(cls_id, kek, iv);
        if (!aes256_key_wrap(kek, iv, reinterpret_cast<const uint8_t*>(inband.data()),
                             inband.size(), obytes.data())) {
          *ret_out = kIOReturnBadArgument;
          return true;
        }
      } else {
        // Non-8-byte-aligned key: fall back to typed envelope.
        uint32_t env[2] = {kLegacyWrappedKeyMagic, cls_id};
        memcpy(obytes.data(), env, 8);
        memcpy(obytes.data() + 8, inband.data(), inband.size());
      }
      *inband_out = static_cast<uint32_t>(out_len);
      if (scalar_out >= 1) oscal[0] = cls_id;
      return true;
    }

    case 11: {  // aks_unwrap_key(wrapped, class, handle) -> key
      if (inband.size() <= 8) {
        *ret_out = kIOReturnBadArgument;
        return true;
      }
      const uint32_t cls_wanted = scalars.size() > 1 ? static_cast<uint32_t>(scalars[1]) : 0;
      const size_t pt_len = inband.size() - 8;
      if (*inband_out < pt_len) {
        *ret_out = kIOReturnNoSpace;
        return true;
      }
      // 1) Backwards-compatible unwrap for existing pre-vSEP Keychain items on disk.
      uint32_t env[2] = {};
      memcpy(env, inband.data(), 8);
      if (env[0] == kLegacyWrappedKeyMagic) {
        if (env[1] != cls_wanted) {
          *ret_out = kIOReturnBadArgument;
          return true;
        }
        *inband_out = static_cast<uint32_t>(pt_len);
        obytes.assign(inband.begin() + 8, inband.end());
        return true;
      }
      // 2) RFC 3394 AES-256 Key Unwrap with per-class KEK and IV verification.
      if (inband.size() >= 24 && (inband.size() % 8) == 0) {
        uint8_t kek[32], iv[8];
        aks_class_kek(cls_wanted, kek, iv);
        std::vector<uint8_t> pt(pt_len);
        if (aes256_key_unwrap(kek, iv, reinterpret_cast<const uint8_t*>(inband.data()),
                              inband.size(), pt.data())) {
          *inband_out = static_cast<uint32_t>(pt_len);
          obytes = std::move(pt);
          return true;
        }
      }
      *ret_out = kIOReturnBadArgument;
      return true;
    }

    case 14:   // aks_get_system() -> device keybag handle (0)
    case 107:  // aks_get_lock_mode / system handle query -> 0
      if (scalar_out >= 1) oscal[0] = 0;
      return true;

    case 17: {  // aks_get_device_state(handle) -> DER SET {"sls": 3}
      static constexpr uint8_t kState[] = {
          0x31, 10, 0x30, 8, 0x0c, 3, 's', 'l', 's', 0x02, 1, 3,
      };
      if (scalars.size() != 1 || !inband.empty() || scalar_out != 0) {
        *ret_out = kIOReturnBadArgument;
        return true;
      }
      return write_output(kState, sizeof kState, inband_out, ool_addr, ool_out, ool_written,
                          obytes, ret_out);
    }

    case 31:    // aks_get_bag_info / configuration (profiled, PasscodeAndBiometrics)
    case 35: {  // aks_get_extended_device_state(handle) -> DER SET {"sls": 3, "lks": 6}
      static constexpr uint8_t kExtState[] = {
          0x31, 20,
          0x30, 8, 0x0c, 3, 's', 'l', 's', 0x02, 1, 3,
          0x30, 8, 0x0c, 3, 'l', 'k', 's', 0x02, 1, 6,
      };
      if (scalars.size() != 1 || !inband.empty() || scalar_out != 0) {
        *ret_out = kIOReturnBadArgument;
        return true;
      }
      return write_output(kExtState, sizeof kExtState, inband_out, ool_addr, ool_out, ool_written,
                          obytes, ret_out);
    }

    case 43: {  // aks_operation(handle, DER SET) — log decoded op + return empty DER SET
      static constexpr uint8_t kEmptySet[] = {0x31, 0x00};
      uint32_t cnt = g_sep ? g_sep->trace_count.fetch_add(1, std::memory_order_relaxed) : 0;
      if (log_on(Log::kMissing) || cnt < 96) {
        std::string summary = summarize_der_set(inband);
        logf("ikernel: vSEP AppleKeyStore(%s pid %d) sel=43(aks_op) handle=%lld der=%s ool_out=%llu",
             prog_base(g_exe_path), proc::self_pid(),
             scalars.empty() ? 0LL : static_cast<long long>(scalars[0]),
             summary.c_str(), static_cast<unsigned long long>(ool_out));
      }
      return write_output(kEmptySet, sizeof kEmptySet, inband_out, ool_addr, ool_out, ool_written,
                          obytes, ret_out);
    }

    default: {
      // Trace unhandled AppleKeyStore calls so future vSEP selectors can be implemented exactly.
      uint32_t cnt = g_sep ? g_sep->trace_count.fetch_add(1, std::memory_order_relaxed) : 0;
      if (log_on(Log::kMissing) || cnt < 96) {
        char hex[193] = {};
        size_t n = inband.size() < 64 ? inband.size() : 64;
        for (size_t i = 0; i < n; ++i)
          snprintf(hex + i * 3, 4, "%02x ", static_cast<unsigned char>(inband[i]));
        uint64_t s0 = scalars.size() > 0 ? scalars[0] : 0;
        uint64_t s1 = scalars.size() > 1 ? scalars[1] : 0;
        logf("ikernel: vSEP AppleKeyStore(%s pid %d) type=%u sel=%u sc_in=%zu(0x%llx,0x%llx) in=%zu sc_out=%u out=%u ool_out=%llu hex=[%s]",
             prog_base(g_exe_path), proc::self_pid(), conn_type, selector, scalars.size(),
             static_cast<unsigned long long>(s0), static_cast<unsigned long long>(s1),
             inband.size(), scalar_out, *inband_out,
             static_cast<unsigned long long>(ool_out), hex);
      }
      return true;
    }
  }
}

bool fairplay_or_sep_method(const std::string& cls, uint32_t conn_type, uint32_t selector,
                            const std::vector<uint64_t>& scalars, const std::string& inband,
                            uint32_t scalar_out, uint32_t* inband_out, uint64_t ool_addr,
                            uint64_t ool_out, uint64_t* ool_written,
                            std::vector<uint64_t>& oscal, std::vector<uint8_t>& obytes,
                            int32_t* ret_out) {
  *ret_out = kIOReturnSuccess;
  (void)oscal;
  (void)obytes;
  (void)ool_addr;
  (void)ool_written;
  uint32_t cnt = g_sep ? g_sep->trace_count.fetch_add(1, std::memory_order_relaxed) : 0;
  if (log_on(Log::kMissing) || cnt < 128) {
    char hex[385] = {};
    size_t n = inband.size() < 128 ? inband.size() : 128;
    for (size_t i = 0; i < n; ++i)
      snprintf(hex + i * 3, 4, "%02x ", static_cast<unsigned char>(inband[i]));
    uint64_t s0 = scalars.size() > 0 ? scalars[0] : 0;
    uint64_t s1 = scalars.size() > 1 ? scalars[1] : 0;
    logf("ikernel: vSEP %s(%s pid %d) type=%u sel=%u sc_in=%zu(0x%llx,0x%llx) in=%zu sc_out=%u out=%u ool_out=%llu hex=[%s]",
         cls.c_str(), prog_base(g_exe_path), proc::self_pid(), conn_type, selector,
         scalars.size(), static_cast<unsigned long long>(s0), static_cast<unsigned long long>(s1),
         inband.size(), scalar_out, *inband_out, static_cast<unsigned long long>(ool_out), hex);
  }
  return true;
}

}  // namespace idroid::sep
