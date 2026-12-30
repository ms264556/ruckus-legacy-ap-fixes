// SPDX-License-Identifier: MIT
//
// rootfs-repair - apply one byte correction to one file in the root filesystem
// of a Ruckus AP firmware image, on the AP itself, and prove nothing else changed.
//
//   rootfs-repair info    IMAGE
//   rootfs-repair repair  STOCK OUT [PATH OFFSET OLDHEX NEWHEX]
//   rootfs-repair verify  STOCK OUT [PATH OFFSET OLDHEX NEWHEX]
//
// IMAGE is a .bl7: a 160-byte big-endian RCKS header, the kernel padded to a
// 64 KiB boundary, a squashfs 4.0 (xz) root filesystem, and on signed builds a
// trailer. The layout is described in github.com/ms264556/ruckus_ap_firmware_mod
// (src/ruckus-fw.h); this is an independent implementation.
//
// Nothing is unpacked. The file is found by walking the squashfs metadata, the
// one data block that holds the bytes is decoded, checked against OLDHEX,
// changed, and encoded again to exactly the length of the stock block, so no
// other byte of the root filesystem moves. OUT is STOCK with that block, the
// payload MD5 and the header checksum redone, image_type 0 and no trailer.
// Without a correction, repair only does the header part.
//
// repair refuses unless the bytes at OFFSET equal OLDHEX. verify compares the
// two images byte for byte and passes only if they differ in the header fields
// above and inside that block, and the block's content differs only by the
// correction.
//
// Exit status: 0 ok, 1 verification failed, 2 refused or bad input.

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef __wasi__
#include <sys/mman.h>
#endif
#include <sys/stat.h>
#include <unistd.h>

#include <lzma.h>

#define HDR_LEN 160
#define OFF_NEXT_IMAGE 0x04
#define OFF_HDR_LEN 0x09
#define OFF_BINL7_LEN 0x10
#define OFF_MD5 0x18
#define OFF_CKSUM 0x2A
#define OFF_VERSION 0x2C
#define OFF_IMAGE_TYPE 0x84
#define OFF_TAIL_OFFSET 0x88

#define SQFS_METADATA 8192
#define SQFS_UNCOMPRESSED_BLOCK (1u << 24)
#define SQFS_NO_FRAGMENT 0xFFFFFFFFu
#define MAX_CORRECTION 256
#define MAX_BLOCKS 2 // a correction may straddle one block boundary

static void refuse(const char *fmt, ...) __attribute__((noreturn, format(printf, 1, 2)));
static void refuse(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fputs("error: ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
    exit(2);
}

static uint16_t le16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static uint32_t le32(const uint8_t *p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t le64(const uint8_t *p) { return le32(p) | (uint64_t)le32(p + 4) << 32; }
static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }
static void put_be32(uint8_t *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }

// ------------------------------------------------------------------ MD5 ----
// RFC 1321.

struct md5 { uint32_t s[4]; uint64_t len; uint8_t buf[64]; };

static void md5_block(uint32_t s[4], const uint8_t *p)
{
    static const uint8_t r[64] = {
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21};
    static const uint32_t k[64] = {
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391};
    uint32_t a = s[0], b = s[1], c = s[2], d = s[3], w[16];
    for (int i = 0; i < 16; i++)
        w[i] = le32(p + 4 * i);
    for (int i = 0; i < 64; i++) {
        uint32_t f, g;
        if (i < 16) { f = (b & c) | (~b & d); g = i; }
        else if (i < 32) { f = (d & b) | (~d & c); g = (5 * i + 1) & 15; }
        else if (i < 48) { f = b ^ c ^ d; g = (3 * i + 5) & 15; }
        else { f = c ^ (b | ~d); g = (7 * i) & 15; }
        f += a + k[i] + w[g];
        a = d; d = c; c = b;
        b += f << r[i] | f >> (32 - r[i]);
    }
    s[0] += a; s[1] += b; s[2] += c; s[3] += d;
}

static void md5_init(struct md5 *m)
{
    m->s[0] = 0x67452301; m->s[1] = 0xefcdab89; m->s[2] = 0x98badcfe; m->s[3] = 0x10325476;
    m->len = 0;
}

static void md5_update(struct md5 *m, const uint8_t *p, size_t n)
{
    size_t have = m->len & 63;
    m->len += n;
    if (have) {
        size_t take = 64 - have < n ? 64 - have : n;
        memcpy(m->buf + have, p, take);
        p += take; n -= take;
        if (have + take < 64)
            return;
        md5_block(m->s, m->buf);
    }
    for (; n >= 64; p += 64, n -= 64)
        md5_block(m->s, p);
    memcpy(m->buf, p, n);
}

static void md5_final(struct md5 *m, uint8_t out[16])
{
    uint64_t bits = m->len * 8;
    uint8_t pad[72] = {0x80}, lenb[8];
    for (int i = 0; i < 8; i++)
        lenb[i] = bits >> (8 * i);
    md5_update(m, pad, ((119 - (m->len & 63)) & 63) + 1);
    md5_update(m, lenb, 8);
    for (int i = 0; i < 16; i++)
        out[i] = m->s[i / 4] >> (8 * (i & 3));
}

static void md5_of(const uint8_t *p, size_t n, uint8_t out[16])
{
    struct md5 m;
    md5_init(&m);
    md5_update(&m, p, n);
    md5_final(&m, out);
}

static const char *hex(const uint8_t *p, size_t n)
{
    static char buf[4][2 * MAX_CORRECTION + 1];
    static int slot;
    char *s = buf[slot++ & 3];
    for (size_t i = 0; i < n && i < MAX_CORRECTION; i++)
        sprintf(s + 2 * i, "%02x", p[i]);
    if (!n)
        s[0] = 0;
    return s;
}

// ---------------------------------------------------------------- image ----

struct image {
    const char *path;
    const uint8_t *data; // whole file
    size_t size;
    uint32_t next_image, binl7_len, image_type, tail_offset;
    uint16_t cksum, cksum_calc;
    uint8_t md5_calc[16];
    const uint8_t *rootfs;
    size_t rootfs_len, trailer_len;
};

// RFC 1071 checksum of the header with the checksum field zeroed.
static uint16_t hdr_cksum(const uint8_t *hdr)
{
    uint32_t s = 0;
    for (int i = 0; i < HDR_LEN; i += 2)
        if (i != OFF_CKSUM)
            s += (uint32_t)hdr[i] << 8 | hdr[i + 1];
    while (s >> 16)
        s = (s & 0xFFFF) + (s >> 16);
    return (uint16_t)~s;
}

static void image_open(struct image *im, const char *path)
{
    struct stat st;
    int fd = open(path, O_RDONLY);
    if (fd < 0 || fstat(fd, &st) < 0)
        refuse("%s: %s", path, strerror(errno));
    memset(im, 0, sizeof *im);
    im->path = path;
    im->size = (size_t)st.st_size;
    if (im->size < HDR_LEN + 96)
        refuse("%s: too short to be an image", path);
#ifdef __wasi__ // no mmap there
    uint8_t *buf = malloc(im->size);
    if (!buf)
        refuse("out of memory");
    for (size_t got = 0; got < im->size;) {
        ssize_t r = read(fd, buf + got, im->size - got);
        if (r <= 0)
            refuse("%s: read: %s", path, r ? strerror(errno) : "short file");
        got += (size_t)r;
    }
    im->data = buf;
#else
    im->data = mmap(NULL, im->size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (im->data == MAP_FAILED)
        refuse("%s: mmap: %s", path, strerror(errno));
#endif
    close(fd);

    const uint8_t *h = im->data;
    if (memcmp(h, "RCKS", 4) || h[OFF_HDR_LEN] != HDR_LEN)
        refuse("%s: not an RCKS image with a %d-byte header", path, HDR_LEN);
    im->next_image = be32(h + OFF_NEXT_IMAGE);
    im->binl7_len = be32(h + OFF_BINL7_LEN);
    im->image_type = be32(h + OFF_IMAGE_TYPE);
    im->tail_offset = be32(h + OFF_TAIL_OFFSET);
    im->cksum = (uint16_t)(h[OFF_CKSUM] << 8 | h[OFF_CKSUM + 1]);
    im->cksum_calc = hdr_cksum(h);
    uint64_t end = (uint64_t)HDR_LEN + im->binl7_len;
    if (im->next_image <= HDR_LEN || (uint64_t)im->next_image + 96 > end || end > im->size)
        refuse("%s: header offsets do not fit the file", path);
    md5_of(h + HDR_LEN, im->binl7_len, im->md5_calc);
    im->rootfs = h + im->next_image;
    im->rootfs_len = (size_t)(end - im->next_image);
    im->trailer_len = im->size - (size_t)end;
    if (memcmp(im->rootfs, "hsqs", 4))
        refuse("%s: no squashfs at next_image (0x%X)", path, im->next_image);
}

static int image_intact(const struct image *im)
{
    return im->cksum == im->cksum_calc && !memcmp(im->data + OFF_MD5, im->md5_calc, 16);
}

static void image_require_intact(const struct image *im)
{
    if (im->cksum != im->cksum_calc)
        refuse("%s: header checksum 0x%04X, computed 0x%04X", im->path, im->cksum, im->cksum_calc);
    if (memcmp(im->data + OFF_MD5, im->md5_calc, 16))
        refuse("%s: payload MD5 %s, computed %s", im->path, hex(im->data + OFF_MD5, 16), hex(im->md5_calc, 16));
    if (im->image_type != 0 && im->image_type != 2)
        refuse("%s: image_type %u is not supported (0 or 2)", im->path, im->image_type);
}

// ------------------------------------------------------------- squashfs ----

struct sqfs {
    const uint8_t *d;
    size_t len;
    uint32_t block_size, inodes;
    uint16_t comp;
    uint64_t root, bytes_used, inode_table, dir_table;
};

static void sqfs_open(struct sqfs *fs, const uint8_t *d, size_t len)
{
    fs->d = d;
    fs->len = len;
    fs->inodes = le32(d + 4);
    fs->block_size = le32(d + 12);
    fs->comp = le16(d + 20);
    fs->root = le64(d + 32);
    fs->bytes_used = le64(d + 40);
    fs->inode_table = le64(d + 64);
    fs->dir_table = le64(d + 72);
    if (le16(d + 28) != 4 || le16(d + 30) != 0)
        refuse("squashfs %u.%u is not supported (need 4.0)", le16(d + 28), le16(d + 30));
    if (fs->comp != 4)
        refuse("squashfs compression id %u is not supported (need xz, 4)", fs->comp);
    if (fs->block_size < 4096 || fs->block_size > 1048576 || (fs->block_size & (fs->block_size - 1)))
        refuse("squashfs block size %u is not valid", fs->block_size);
    if (fs->bytes_used > len || fs->inode_table >= fs->bytes_used || fs->dir_table >= fs->bytes_used)
        refuse("squashfs tables lie outside the image");
}

static size_t xz_decode(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap)
{
    uint64_t memlimit = 64u << 20;
    size_t in_pos = 0, out_pos = 0;
    lzma_ret r = lzma_stream_buffer_decode(&memlimit, 0, NULL, in, &in_pos, in_len, out, &out_pos, out_cap);
    if (r != LZMA_OK || in_pos != in_len)
        refuse("xz block does not decode (liblzma %d)", (int)r);
    return out_pos;
}

// A cursor over a metadata table: a chain of blocks of up to 8 KiB each.
struct cursor {
    const struct sqfs *fs;
    uint64_t next; // position of the next block in the image
    uint8_t buf[SQFS_METADATA];
    size_t len, off;
};

static void cursor_load(struct cursor *c)
{
    const struct sqfs *fs = c->fs;
    if (c->next + 2 > fs->bytes_used)
        refuse("squashfs metadata runs past the end of the filesystem");
    uint16_t h = le16(fs->d + c->next);
    size_t n = h & 0x7FFF;
    if (n == 0 || n > SQFS_METADATA || c->next + 2 + n > fs->bytes_used)
        refuse("squashfs metadata block at 0x%llX is not valid", (unsigned long long)c->next);
    const uint8_t *raw = fs->d + c->next + 2;
    if (h & 0x8000) {
        memcpy(c->buf, raw, n);
        c->len = n;
    } else {
        c->len = xz_decode(raw, n, c->buf, sizeof c->buf);
    }
    c->next += 2 + n;
    c->off = 0;
}

static void cursor_at(struct cursor *c, const struct sqfs *fs, uint64_t table, uint64_t block, size_t off)
{
    c->fs = fs;
    c->next = table + block;
    cursor_load(c);
    if (off > c->len)
        refuse("squashfs reference points past its metadata block");
    c->off = off;
}

static void cursor_read(struct cursor *c, uint8_t *out, size_t n)
{
    while (n) {
        if (c->off == c->len)
            cursor_load(c);
        size_t take = c->len - c->off < n ? c->len - c->off : n;
        memcpy(out, c->buf + c->off, take);
        c->off += take;
        out += take;
        n -= take;
    }
}

// The inode reference of NAME in the directory at DIR_REF.
static uint64_t dir_lookup(const struct sqfs *fs, uint64_t dir_ref, const char *name, size_t name_len)
{
    struct cursor c;
    uint8_t b[40];
    uint32_t start, size;
    uint16_t off;

    cursor_at(&c, fs, fs->inode_table, dir_ref >> 16, dir_ref & 0xFFFF);
    cursor_read(&c, b, 16);
    uint16_t type = le16(b);
    if (type == 1) {
        cursor_read(&c, b, 16);
        start = le32(b); size = le16(b + 8); off = le16(b + 10);
    } else if (type == 8) {
        cursor_read(&c, b, 24);
        size = le32(b + 4); start = le32(b + 8); off = le16(b + 18);
    } else {
        return UINT64_MAX; // not a directory
    }

    cursor_at(&c, fs, fs->dir_table, start, off);
    for (int64_t left = (int64_t)size - 3; left > 0;) {
        cursor_read(&c, b, 12);
        left -= 12;
        uint32_t count = le32(b) + 1, inode_block = le32(b + 4);
        if (count > 256)
            refuse("squashfs directory header is not valid");
        while (count--) {
            uint8_t nm[256];
            cursor_read(&c, b, 8);
            size_t nl = (size_t)le16(b + 6) + 1;
            if (nl > sizeof nm)
                refuse("squashfs directory entry is not valid");
            cursor_read(&c, nm, nl);
            left -= 8 + (int64_t)nl;
            if (nl == name_len && !memcmp(nm, name, nl))
                return (uint64_t)inode_block << 16 | le16(b);
        }
    }
    return UINT64_MAX;
}

// A data block, in the rootfs: LEN bytes at POS that hold PLAIN bytes of the file from FILE_OFF.
struct span { uint64_t pos; uint32_t len, plain; int stored; uint64_t file_off; };

struct target {
    uint64_t file_size;
    int nspan;
    struct span span[MAX_BLOCKS]; // the blocks that hold [offset, offset + n)
};

// mksquashfs stores identical files once: several inodes then point at the same
// data blocks, and rewriting one would change every such file. Refuse if any
// inode other than OWNER has a data block that overlaps one of T's.
static void require_unshared(const struct sqfs *fs, const struct target *t, uint32_t owner, const char *path)
{
    struct cursor c;
    uint8_t b[40], skip[256];
    cursor_at(&c, fs, fs->inode_table, 0, 0);
    for (uint32_t i = 0; i < fs->inodes; i++) {
        cursor_read(&c, b, 16);
        uint16_t type = le16(b);
        uint32_t number = le32(b + 12);
        uint64_t start, size, extra;
        uint32_t frag;
        switch (type) {
        case 2:
            cursor_read(&c, b, 16);
            start = le32(b); frag = le32(b + 4); size = le32(b + 12);
            break;
        case 9:
            cursor_read(&c, b, 40);
            start = le64(b); size = le64(b + 8); frag = le32(b + 28);
            break;
        case 1: cursor_read(&c, b, 16); continue;
        case 8:
            cursor_read(&c, b, 24);
            for (uint32_t n = le16(b + 16); n--;) { // directory index entries
                cursor_read(&c, b, 12);
                if (le32(b + 8) > 255)
                    refuse("squashfs directory index is not valid");
                cursor_read(&c, skip, (size_t)le32(b + 8) + 1);
            }
            continue;
        case 3: case 10:
            cursor_read(&c, b, 8);
            for (extra = (uint64_t)le32(b + 4) + (type == 10 ? 4 : 0); extra;) {
                size_t n = extra < sizeof skip ? (size_t)extra : sizeof skip;
                cursor_read(&c, skip, n);
                extra -= n;
            }
            continue;
        case 4: case 5: cursor_read(&c, b, 8); continue;
        case 6: case 7: cursor_read(&c, b, 4); continue;
        case 11: case 12: cursor_read(&c, b, 12); continue;
        case 13: case 14: cursor_read(&c, b, 8); continue;
        default: refuse("squashfs inode type %u is not known", type);
        }
        uint64_t nblocks = frag == SQFS_NO_FRAGMENT ? (size + fs->block_size - 1) / fs->block_size : size / fs->block_size;
        for (uint64_t k = 0, pos = start; k < nblocks; k++) {
            cursor_read(&c, b, 4);
            uint32_t len = le32(b) & (SQFS_UNCOMPRESSED_BLOCK - 1);
            for (int j = 0; number != owner && len && j < t->nspan; j++)
                if (pos < t->span[j].pos + t->span[j].len && t->span[j].pos < pos + len)
                    refuse("correction: the block of %s that holds those bytes is shared with another file "
                           "(inode %u), which the change would also alter", path, number);
            pos += len;
        }
    }
}

// Find the data blocks of PATH that hold N bytes at OFFSET.
static void locate(const struct sqfs *fs, const char *path, uint64_t offset, size_t n, struct target *t)
{
    uint64_t ref = fs->root;
    const char *p = path;
    while (*p == '/')
        p++;
    if (!*p)
        refuse("correction: empty path");
    while (*p) {
        const char *e = strchr(p, '/');
        size_t len = e ? (size_t)(e - p) : strlen(p);
        if ((len == 1 && p[0] == '.') || (len == 2 && p[0] == '.' && p[1] == '.'))
            refuse("correction: path %s has a . or .. component", path);
        ref = dir_lookup(fs, ref, p, len);
        if (ref == UINT64_MAX)
            refuse("correction: %s is not in this image (stopped at %.*s)", path, (int)len, p);
        p += len;
        while (*p == '/')
            p++;
    }

    struct cursor c;
    uint8_t b[40];
    uint64_t start;
    uint32_t frag;
    cursor_at(&c, fs, fs->inode_table, ref >> 16, ref & 0xFFFF);
    cursor_read(&c, b, 16);
    uint16_t type = le16(b);
    uint32_t number = le32(b + 12);
    if (type == 2) {
        cursor_read(&c, b, 16);
        start = le32(b); frag = le32(b + 4); t->file_size = le32(b + 12);
    } else if (type == 9) {
        cursor_read(&c, b, 40);
        start = le64(b); t->file_size = le64(b + 8); frag = le32(b + 28);
        if (le32(b + 24) != 1)
            refuse("correction: %s has hard links", path);
    } else {
        refuse("correction: %s is not a regular file in this image", path);
    }
    if (offset > t->file_size || n > t->file_size - offset)
        refuse("correction: offset %llu + %zu bytes is past the end of %s (%llu bytes)",
               (unsigned long long)offset, n, path, (unsigned long long)t->file_size);

    uint64_t nblocks = frag == SQFS_NO_FRAGMENT ? (t->file_size + fs->block_size - 1) / fs->block_size
                                                 : t->file_size / fs->block_size;
    uint64_t first = offset / fs->block_size, last = (offset + n - 1) / fs->block_size;
    if (last >= nblocks)
        refuse("correction: those bytes of %s are in a shared fragment block, which is not supported", path);
    if (last - first + 1 > MAX_BLOCKS)
        refuse("correction: spans more than %d blocks", MAX_BLOCKS);

    uint64_t pos = start;
    t->nspan = 0;
    for (uint64_t i = 0; i <= last; i++) {
        cursor_read(&c, b, 4);
        uint32_t word = le32(b), len = word & (SQFS_UNCOMPRESSED_BLOCK - 1);
        if (i >= first) {
            if (len == 0)
                refuse("correction: those bytes of %s are in a sparse block", path);
            if (pos < 96 || pos > fs->inode_table || len > fs->inode_table - pos)
                refuse("squashfs data block of %s lies outside the data area", path);
            struct span *s = &t->span[t->nspan++];
            s->pos = pos; s->len = len; s->stored = !!(word & SQFS_UNCOMPRESSED_BLOCK);
            s->file_off = i * fs->block_size;
            s->plain = t->file_size - s->file_off < fs->block_size ? (uint32_t)(t->file_size - s->file_off) : fs->block_size;
            if (s->stored && s->len != s->plain)
                refuse("squashfs stored block of %s is %u bytes, the file has %u bytes there", path, s->len, s->plain);
        }
        pos += len;
    }
    require_unshared(fs, t, number, path);
}

static size_t span_plain(const struct sqfs *fs, const struct span *s, uint8_t *out)
{
    if (s->stored) {
        memcpy(out, fs->d + s->pos, s->len);
        return s->len;
    }
    size_t n = xz_decode(fs->d + s->pos, s->len, out, fs->block_size);
    if (n != s->plain)
        refuse("squashfs block decodes to %zu bytes, the file has %u bytes there", n, s->plain);
    return n;
}

// --------------------------------------------------------------- encode ----

struct coder { int bcj; uint32_t dict; int lc, lp, pb, nice; lzma_check check; };

static void coder_filters(const struct coder *cd, lzma_options_lzma *opt, lzma_filter f[3])
{
    int n = 0;
    if (lzma_lzma_preset(opt, 9 | LZMA_PRESET_EXTREME))
        refuse("liblzma has no preset 9");
    opt->dict_size = cd->dict;
    opt->lc = (uint32_t)cd->lc; opt->lp = (uint32_t)cd->lp; opt->pb = (uint32_t)cd->pb;
    opt->nice_len = (uint32_t)cd->nice;
    if (cd->bcj)
        f[n++] = (lzma_filter){.id = LZMA_FILTER_ARMTHUMB, .options = NULL};
    f[n++] = (lzma_filter){.id = LZMA_FILTER_LZMA2, .options = opt};
    f[n] = (lzma_filter){.id = LZMA_VLI_UNKNOWN, .options = NULL};
}

// Wrap filtered data COMP in one .xz stream exactly WANT bytes long. The spare
// bytes go into the block header's own padding, which every xz reader accepts;
// nothing follows the stream footer. Returns WANT, or 0 with *SHORT_BY set to how
// far a stream with the smallest header is from WANT (negative: too long).
static size_t xz_wrap_exact(const struct coder *cd, const uint8_t *comp, size_t clen, const uint8_t *plain,
                            size_t plain_len, uint8_t *out, size_t want, long *short_by)
{
    lzma_options_lzma opt;
    lzma_filter filters[3];
    coder_filters(cd, &opt, filters);
    lzma_block block = {.version = 0, .check = cd->check, .filters = filters,
                        .compressed_size = clen, .uncompressed_size = plain_len};
    if (lzma_block_header_size(&block) != LZMA_OK)
        refuse("liblzma refused the block header");
    size_t check_len = lzma_check_size(cd->check), pad = (4 - clen % 4) % 4, result = 0;
    lzma_index *idx = NULL;
    // Stream header 12, block header, data, padding to 4, check, index, footer 12.
    for (int first = 1;; block.header_size += 4, first = 0) {
        lzma_index_end(idx, NULL);
        idx = lzma_index_init(NULL);
        if (!idx || lzma_index_append(idx, NULL, block.header_size + clen + check_len, plain_len) != LZMA_OK)
            refuse("liblzma refused the index");
        size_t total = 12 + block.header_size + clen + pad + check_len + (size_t)lzma_index_size(idx) + 12;
        if (first)
            *short_by = (long)want - (long)total;
        if (total > want || block.header_size > LZMA_BLOCK_HEADER_SIZE_MAX)
            break;
        if (total < want)
            continue;

        lzma_stream_flags sf = {.version = 0, .check = cd->check, .backward_size = lzma_index_size(idx)};
        uint8_t *o = out;
        size_t ipos = 0;
        if (lzma_stream_header_encode(&sf, o) != LZMA_OK || lzma_block_header_encode(&block, o + 12) != LZMA_OK)
            refuse("liblzma refused the stream header");
        o += 12 + block.header_size;
        memcpy(o, comp, clen);
        o += clen;
        memset(o, 0, pad);
        o += pad;
        if (cd->check == LZMA_CHECK_CRC32) {
            uint32_t crc = lzma_crc32(plain, plain_len, 0);
            for (int i = 0; i < 4; i++)
                *o++ = (uint8_t)(crc >> (8 * i));
        }
        if (lzma_index_buffer_encode(idx, o, &ipos, (size_t)lzma_index_size(idx)) != LZMA_OK ||
            lzma_stream_footer_encode(&sf, o + ipos) != LZMA_OK)
            refuse("liblzma refused the stream footer");
        result = want;
        break;
    }
    lzma_index_end(idx, NULL);
    return result;
}

// LZMA2 (after the branch filter, if any) of PLAIN[0, SPLIT) compressed and the
// rest stored in uncompressed chunks. SPLIT = PLAIN_LEN is plain compression.
static size_t raw_encode(const struct coder *cd, const uint8_t *plain, size_t plain_len, size_t split,
                         uint8_t *comp, size_t cap)
{
    lzma_options_lzma opt;
    lzma_filter filters[3];
    size_t clen = 0;
    coder_filters(cd, &opt, filters);
    if (split) {
        if (lzma_raw_buffer_encode(filters, NULL, plain, split, comp, &clen, cap) != LZMA_OK)
            return 0;
        if (split == plain_len)
            return clen;
        clen--; // drop the end marker: more chunks follow
    }
    for (size_t pos = split; pos < plain_len;) {
        size_t n = plain_len - pos < 65536 ? plain_len - pos : 65536;
        if (clen + 3 + n + 1 > cap)
            return 0;
        comp[clen++] = pos == 0 ? 1 : 2; // stored chunk; the first chunk of a stream resets the dictionary
        comp[clen++] = (uint8_t)((n - 1) >> 8);
        comp[clen++] = (uint8_t)(n - 1);
        memcpy(comp + clen, plain + pos, n);
        clen += n;
        pos += n;
    }
    comp[clen++] = 0;
    return clen;
}

// Does the stock stream use the ARM-Thumb branch filter? Its block header starts
// at byte 12: size, flags (low two bits: filter count - 1).
static int stream_uses_bcj(const uint8_t *xz, size_t len)
{
    return len > 14 && (xz[13] & 3) != 0;
}

// Encode PLAIN into exactly WANT bytes. The stock encoder's settings are tried
// first, then their neighbours, always with the branch filter as the stock block
// has it. If every one comes out too short for the header
// padding to make up, the tail of the block is stored uncompressed, as much of it
// as brings the stream to WANT. Returns 0 if the block cannot be made to fit.
static size_t encode_to_fit(const uint8_t *plain, size_t plain_len, uint8_t *out, size_t want, uint32_t dict, int stock_bcj)
{
    static const int lclppb[][3] = {{0, 2, 2}, {1, 2, 2}, {0, 2, 1}, {0, 2, 3}, {2, 2, 2}, {0, 1, 2}, {3, 0, 2},
                                    {0, 2, 0}, {1, 1, 2}, {0, 3, 2}, {1, 3, 2}, {0, 2, 4}, {2, 1, 1}, {0, 0, 2}};
    static const int nice[] = {64, 273, 128, 96, 48, 32, 200, 80, 112, 160};
    static const lzma_check checks[] = {LZMA_CHECK_CRC32, LZMA_CHECK_NONE};
    size_t cap = plain_len + plain_len / 2 + 1024;
    uint8_t *comp = malloc(cap);
    if (!comp)
        refuse("out of memory");
    int tries = 0, any_short = 0;
    long short_by = 0;
    for (size_t k = 0; k < sizeof checks / sizeof *checks; k++)
        for (size_t n = 0; n < sizeof nice / sizeof *nice; n++)
                for (size_t l = 0; l < sizeof lclppb / sizeof *lclppb; l++) {
                    struct coder cd = {stock_bcj, dict, lclppb[l][0], lclppb[l][1], lclppb[l][2],
                                       nice[n], checks[k]};
                    size_t clen = raw_encode(&cd, plain, plain_len, plain_len, comp, cap);
                    tries++;
                    if (clen && xz_wrap_exact(&cd, comp, clen, plain, plain_len, out, want, &short_by)) {
                        printf("encoded      %zu bytes, try %d (%s, lc%d lp%d pb%d, nice %d, %s)\n", want, tries,
                               cd.bcj ? "armthumb" : "no filter", cd.lc, cd.lp, cd.pb, cd.nice,
                               cd.check == LZMA_CHECK_CRC32 ? "crc32" : "no check");
                        free(comp);
                        return want;
                    }
                    any_short |= clen && short_by > 0;
                    // Far too short with the stock settings: no neighbour will land in the padding range.
                    if (tries == 1 && short_by > 4096)
                        goto store_tail;
                }
    if (!any_short) {
        free(comp);
        return 0;
    }
store_tail:;
    // Storing more of the tail makes the stream longer, a few bytes at a time.
    struct coder cd = {0, dict, 0, 2, 2, 64, LZMA_CHECK_CRC32};
    size_t lo = 0, hi = plain_len; // the stream is too long at lo (or lo is 0), short enough at hi
    while (hi - lo > 1) {
        size_t mid = lo + (hi - lo) / 2, clen = raw_encode(&cd, plain, plain_len, mid, comp, cap);
        if (clen && xz_wrap_exact(&cd, comp, clen, plain, plain_len, out, want, &short_by))
            goto stored;
        if (!clen || short_by < 0)
            lo = mid;
        else
            hi = mid;
    }
    for (size_t split = hi; split <= plain_len && split < hi + 4096; split++) {
        size_t clen = raw_encode(&cd, plain, plain_len, split, comp, cap);
        if (clen && xz_wrap_exact(&cd, comp, clen, plain, plain_len, out, want, &short_by)) {
            hi = split;
            goto stored;
        }
    }
    free(comp);
    return 0;
stored:
    printf("encoded      %zu bytes, with the last part of the block stored uncompressed\n", want);
    free(comp);
    return want;
}

// ----------------------------------------------------------- correction ----

struct correction {
    int given;
    const char *path;
    uint64_t offset;
    size_t n;
    uint8_t old[MAX_CORRECTION], new[MAX_CORRECTION];
};

static size_t parse_hex(const char *s, uint8_t *out, const char *what)
{
    size_t n = strlen(s);
    if (n == 0 || n % 2 || n / 2 > MAX_CORRECTION)
        refuse("correction: %s must be 1 to %d bytes of hex", what, MAX_CORRECTION);
    for (size_t i = 0; i < n; i += 2) {
        unsigned v;
        char pair[3] = {s[i], s[i + 1], 0}, *end;
        v = (unsigned)strtoul(pair, &end, 16);
        if (*end || pair[0] == '+' || pair[0] == '-' || pair[0] == ' ')
            refuse("correction: %s is not hex", what);
        out[i / 2] = (uint8_t)v;
    }
    return n / 2;
}

static void parse_correction(struct correction *c, int argc, char **argv)
{
    memset(c, 0, sizeof *c);
    if (argc == 0)
        return;
    if (argc != 4)
        refuse("a correction is four values: PATH OFFSET OLDHEX NEWHEX");
    char *end;
    c->given = 1;
    c->path = argv[0];
    errno = 0;
    int hexa = argv[1][0] == '0' && (argv[1][1] == 'x' || argv[1][1] == 'X');
    c->offset = strtoull(argv[1], &end, hexa ? 16 : 10);
    if (errno || *end || argv[1][0] < '0' || argv[1][0] > '9')
        refuse("correction: offset %s is not a number", argv[1]);
    c->n = parse_hex(argv[2], c->old, "OLDHEX");
    if (parse_hex(argv[3], c->new, "NEWHEX") != c->n)
        refuse("correction: OLDHEX and NEWHEX must be the same length");
    if (!memcmp(c->old, c->new, c->n))
        refuse("correction: OLDHEX and NEWHEX are equal");
}

// ------------------------------------------------------------- commands ----

static int cmd_info(const char *path)
{
    struct image im;
    struct sqfs fs;
    image_open(&im, path);
    sqfs_open(&fs, im.rootfs, im.rootfs_len);
    printf("image        %s\n", path);
    printf("version      %.16s\n", (const char *)im.data + OFF_VERSION);
    printf("image_type   %u\n", im.image_type);
    printf("next_image   0x%X\n", im.next_image);
    printf("binl7_len    0x%X\n", im.binl7_len);
    printf("hdr_cksum    0x%04X  %s\n", im.cksum, im.cksum == im.cksum_calc ? "ok" : "BAD");
    printf("payload MD5  %s  %s\n", hex(im.data + OFF_MD5, 16), !memcmp(im.data + OFF_MD5, im.md5_calc, 16) ? "ok" : "BAD");
    printf("trailer      %zu bytes\n", im.trailer_len);
    printf("rootfs       %zu bytes, squashfs 4.0 xz, block %u, %u inodes\n", im.rootfs_len, fs.block_size, fs.inodes);
    return image_intact(&im) ? 0 : 2;
}

static void write_all(int fd, const uint8_t *p, size_t n, const char *path)
{
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            unlink(path);
            refuse("%s: %s", path, strerror(errno));
        }
        p += w;
        n -= (size_t)w;
    }
}

static int cmd_repair(const char *stock_path, const char *out_path, struct correction *c)
{
    struct image im;
    struct sqfs fs;
    struct target t = {0};
    struct stat a, b;
    uint8_t *enc[MAX_BLOCKS] = {0};

    image_open(&im, stock_path);
    image_require_intact(&im);
    sqfs_open(&fs, im.rootfs, im.rootfs_len);
    char tmp[4096];
    if (snprintf(tmp, sizeof tmp, "%s.part", out_path) >= (int)sizeof tmp)
        refuse("output path is too long");
    if (stat(stock_path, &a) != 0)
        refuse("%s: %s", stock_path, strerror(errno));
    for (int i = 0; i < 2; i++)
        if (stat(i ? tmp : out_path, &b) == 0 && a.st_dev == b.st_dev && a.st_ino == b.st_ino)
            refuse("output %s is the input image", i ? tmp : out_path);

    if (c->given) {
        locate(&fs, c->path, c->offset, c->n, &t);
        uint8_t *plain = malloc(fs.block_size);
        if (!plain)
            refuse("out of memory");
        // Check every byte against OLDHEX before anything is encoded or written.
        for (int i = 0; i < t.nspan; i++) {
            size_t len = span_plain(&fs, &t.span[i], plain);
            for (size_t k = 0; k < c->n; k++) {
                uint64_t fo = c->offset + k;
                if (fo < t.span[i].file_off || fo >= t.span[i].file_off + len)
                    continue;
                if (plain[fo - t.span[i].file_off] != c->old[k]) {
                    uint8_t cur[MAX_CORRECTION];
                    size_t have = 0;
                    for (size_t j = 0; j < c->n; j++) {
                        uint64_t o = c->offset + j;
                        if (o >= t.span[i].file_off && o < t.span[i].file_off + len)
                            cur[have++] = plain[o - t.span[i].file_off];
                    }
                    refuse("correction refused: %s at offset %llu holds %s (in this block), expected %s",
                           c->path, (unsigned long long)c->offset, hex(cur, have), hex(c->old, c->n));
                }
            }
        }
        for (int i = 0; i < t.nspan; i++) {
            struct span *s = &t.span[i];
            size_t len = span_plain(&fs, s, plain);
            for (size_t k = 0; k < c->n; k++) {
                uint64_t fo = c->offset + k;
                if (fo >= s->file_off && fo < s->file_off + len)
                    plain[fo - s->file_off] = c->new[k];
            }
            enc[i] = malloc(s->len);
            if (!enc[i])
                refuse("out of memory");
            if (s->stored) {
                memcpy(enc[i], plain, s->len);
            } else if (!encode_to_fit(plain, len, enc[i], s->len, fs.block_size,
                                      stream_uses_bcj(fs.d + s->pos, s->len))) {
                refuse("the corrected block does not encode into the %u bytes of the stock block; nothing written", s->len);
            }
            // The new block must decode to exactly what was intended.
            uint8_t *back = malloc(fs.block_size);
            if (!back)
                refuse("out of memory");
            size_t blen = s->stored ? s->len : xz_decode(enc[i], s->len, back, fs.block_size);
            if (s->stored)
                memcpy(back, enc[i], s->len);
            if (blen != len || memcmp(back, plain, len))
                refuse("internal: the encoded block does not decode to the corrected content");
            free(back);
        }
        free(plain);
    }

    // OUT = header + payload with the blocks replaced. No trailer.
    uint8_t hdr[HDR_LEN];
    struct md5 m;
    md5_init(&m);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0)
        refuse("%s: %s", tmp, strerror(errno));
    memcpy(hdr, im.data, HDR_LEN);
    write_all(fd, hdr, HDR_LEN, tmp);

    const uint8_t *payload = im.data + HDR_LEN;
    size_t pos = 0, end = im.binl7_len;
    for (int i = 0; i <= t.nspan; i++) {
        size_t upto = i < t.nspan ? (size_t)(im.next_image - HDR_LEN + t.span[i].pos) : end;
        md5_update(&m, payload + pos, upto - pos);
        write_all(fd, payload + pos, upto - pos, tmp);
        pos = upto;
        if (i < t.nspan) {
            md5_update(&m, enc[i], t.span[i].len);
            write_all(fd, enc[i], t.span[i].len, tmp);
            pos += t.span[i].len;
        }
    }
    md5_final(&m, hdr + OFF_MD5);
    put_be32(hdr + OFF_IMAGE_TYPE, 0);
    put_be32(hdr + OFF_TAIL_OFFSET, 0);
    uint16_t ck = hdr_cksum(hdr);
    hdr[OFF_CKSUM] = (uint8_t)(ck >> 8);
    hdr[OFF_CKSUM + 1] = (uint8_t)ck;
    if (lseek(fd, 0, SEEK_SET) != 0)
        refuse("%s: %s", tmp, strerror(errno));
    write_all(fd, hdr, HDR_LEN, tmp);
    if (close(fd) < 0 || rename(tmp, out_path) < 0) {
        unlink(tmp);
        refuse("%s: %s", out_path, strerror(errno));
    }

    if (c->given)
        printf("corrected    %s offset %llu: %s -> %s\n", c->path, (unsigned long long)c->offset,
               hex(c->old, c->n), hex(c->new, c->n));
    else
        printf("corrected    nothing\n");
    for (int i = 0; i < t.nspan; i++)
        printf("block        rootfs 0x%llX, %u bytes, same length as stock\n", (unsigned long long)t.span[i].pos, t.span[i].len);
    printf("wrote        %s  %u bytes, image_type 0, MD5 %s, cksum 0x%04X\n", out_path, HDR_LEN + im.binl7_len,
           hex(hdr + OFF_MD5, 16), ck);
    return 0;
}

static int fails;
static void fail(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void fail(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    if (fails++ < 20) {
        fputs("FAIL         ", stdout);
        vprintf(fmt, ap);
        putchar('\n');
    }
    va_end(ap);
}

static int cmd_verify(const char *stock_path, const char *out_path, struct correction *c)
{
    struct image st, rp;
    struct sqfs fs;
    struct target t = {0};

    image_open(&st, stock_path);
    image_require_intact(&st);
    image_open(&rp, out_path);
    sqfs_open(&fs, st.rootfs, st.rootfs_len);
    if (c->given)
        locate(&fs, c->path, c->offset, c->n, &t);

    // Header: recomputes, unsigned, nothing after the payload, and equal to stock
    // outside the fields a rebuild must change.
    if (rp.cksum != rp.cksum_calc)
        fail("header checksum 0x%04X, computed 0x%04X", rp.cksum, rp.cksum_calc);
    if (memcmp(rp.data + OFF_MD5, rp.md5_calc, 16))
        fail("payload MD5 %s, computed %s", hex(rp.data + OFF_MD5, 16), hex(rp.md5_calc, 16));
    if (rp.image_type != 0 || rp.tail_offset != 0)
        fail("image_type %u, tail_offset %u (want 0, 0)", rp.image_type, rp.tail_offset);
    if (rp.trailer_len)
        fail("%zu bytes after the payload (want none)", rp.trailer_len);
    for (int i = 0; i < HDR_LEN; i++) {
        int rebuilt = (i >= OFF_MD5 && i < OFF_MD5 + 16) || (i >= OFF_CKSUM && i < OFF_CKSUM + 2) ||
                      (i >= OFF_IMAGE_TYPE && i < OFF_TAIL_OFFSET + 4);
        if (!rebuilt && st.data[i] != rp.data[i])
            fail("header byte 0x%02X differs from stock", i);
    }
    printf("header       cksum 0x%04X, MD5 %s, image_type %u, trailer %zu bytes\n", rp.cksum,
           hex(rp.data + OFF_MD5, 16), rp.image_type, rp.trailer_len);

    // Payload: every byte equal to stock, except inside the blocks of the correction.
    if (rp.binl7_len != st.binl7_len) {
        fail("payload is %u bytes, stock is %u", rp.binl7_len, st.binl7_len);
    } else {
        const uint8_t *a = st.data + HDR_LEN, *b = rp.data + HDR_LEN;
        size_t n = st.binl7_len, differing = 0, outside = 0, first_outside = 0;
        for (size_t i = 0; i < n; i++) {
            if (a[i] == b[i])
                continue;
            differing++;
            int inside = 0;
            for (int k = 0; k < t.nspan; k++) {
                size_t s = st.next_image - HDR_LEN + (size_t)t.span[k].pos;
                inside |= i >= s && i < s + t.span[k].len;
            }
            if (!inside && !outside++)
                first_outside = i;
        }
        printf("payload      %zu bytes, %zu differ from stock\n", n, differing);
        if (outside)
            fail("%zu payload byte(s) differ outside the corrected block, first at image offset 0x%zX",
                 outside, first_outside + HDR_LEN);
        if (!c->given && differing)
            fail("no correction given, but the payload differs from stock");
        if (c->given && !differing)
            fail("a correction was given, but the payload equals stock");
    }

    // The block's content: differs from stock only by the correction.
    if (c->given && rp.binl7_len == st.binl7_len && rp.next_image == st.next_image) {
        struct sqfs rfs;
        sqfs_open(&rfs, rp.rootfs, rp.rootfs_len);
        uint8_t *pa = malloc(fs.block_size), *pb = malloc(fs.block_size);
        if (!pa || !pb)
            refuse("out of memory");
        size_t changed = 0;
        for (int i = 0; i < t.nspan; i++) {
            size_t la = span_plain(&fs, &t.span[i], pa), lb = span_plain(&rfs, &t.span[i], pb);
            if (la != lb) {
                fail("corrected block decodes to %zu bytes, stock to %zu", lb, la);
                continue;
            }
            for (size_t k = 0; k < la; k++) {
                uint64_t fo = t.span[i].file_off + k;
                int in = fo >= c->offset && fo < c->offset + c->n;
                if (in) {
                    size_t j = (size_t)(fo - c->offset);
                    if (pa[k] != c->old[j])
                        fail("stock byte at file offset %llu is %02x, correction says %02x", (unsigned long long)fo, pa[k], c->old[j]);
                    if (pb[k] != c->new[j])
                        fail("repaired byte at file offset %llu is %02x, correction says %02x", (unsigned long long)fo, pb[k], c->new[j]);
                    changed += pa[k] != pb[k];
                } else if (pa[k] != pb[k]) {
                    fail("file offset %llu changed (%02x -> %02x) outside the correction", (unsigned long long)fo, pa[k], pb[k]);
                }
            }
        }
        printf("changed      %s: %zu byte(s) at offset %llu: %s -> %s\n", c->path, changed,
               (unsigned long long)c->offset, hex(c->old, c->n), hex(c->new, c->n));
        free(pa);
        free(pb);
    } else if (!c->given) {
        printf("changed      nothing\n");
    }

    if (fails) {
        if (fails > 20)
            printf("FAIL         ... and %d more\n", fails - 20);
        return 1;
    }
    puts("OK");
    return 0;
}

int main(int argc, char **argv)
{
    struct correction c;
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc == 3 && !strcmp(argv[1], "info"))
        return cmd_info(argv[2]);
    if (argc >= 4 && !strcmp(argv[1], "repair")) {
        parse_correction(&c, argc - 4, argv + 4);
        return cmd_repair(argv[2], argv[3], &c);
    }
    if (argc >= 4 && !strcmp(argv[1], "verify")) {
        parse_correction(&c, argc - 4, argv + 4);
        return cmd_verify(argv[2], argv[3], &c);
    }
    fputs("usage: rootfs-repair info   IMAGE\n"
          "       rootfs-repair repair STOCK OUT [PATH OFFSET OLDHEX NEWHEX]\n"
          "       rootfs-repair verify STOCK OUT [PATH OFFSET OLDHEX NEWHEX]\n", stderr);
    return 2;
}
