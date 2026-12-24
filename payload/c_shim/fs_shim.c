/*
 * C POSIX/FreeBSD shim for ps5-fsd (PS5 Filesystem MCP Server).
 * Strictly enforces safe path boundaries, blocks pin.txt, performs atomic
 * temp+rename writes, and exposes bounded directory listing/search/stat/read.
 */
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

typedef struct {
    uint8_t is_dir;
    uint8_t _pad[7];
    uint64_t size_bytes;
    int64_t mtime_sec;
    uint32_t mode;
    uint32_t _pad2;
    char name[64];
} Ps5FsEntry;

typedef struct {
    char path[192];
    uint8_t is_dir;
    uint8_t _pad[7];
    uint64_t size_bytes;
} Ps5FsMatch;

static int str_contains_ci(const char *hay, const char *needle) {
    if (!needle || !needle[0]) return 1;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nlen && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return 1;
    }
    return 0;
}

static int is_safe_entry(const char *name) {
    if (!name || !name[0] || name[0] == '.') return 0;
    if (strcasecmp(name, "pin.txt") == 0) return 0;
    size_t len = strlen(name);
    if (len >= 64) return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)name[i];
        if (c == '/' || c == '\\') return 0;
        if (c == '.' && i + 1 < len && name[i + 1] == '.') return 0;
        if (!isalnum(c) && c != '.' && c != '-' && c != '_' && c != ' ') return 0;
    }
    return 1;
}

int32_t ps5_fs_disk_free(const char *path, uint64_t *avail_out, uint64_t *total_out) {
    struct statvfs vfs;
    if (statvfs(path, &vfs) != 0) return -errno;
    if (avail_out) *avail_out = (uint64_t)vfs.f_bavail * (uint64_t)vfs.f_frsize;
    if (total_out) *total_out = (uint64_t)vfs.f_blocks * (uint64_t)vfs.f_frsize;
    return 0;
}

int32_t ps5_fs_stat_path(const char *full_path,
                         uint8_t *is_dir_out,
                         uint64_t *size_out,
                         int64_t *mtime_out,
                         uint32_t *mode_out) {
    struct stat st;
    if (stat(full_path, &st) != 0) return -errno;
    if (is_dir_out) *is_dir_out = S_ISDIR(st.st_mode) ? 1 : 0;
    if (size_out) *size_out = (uint64_t)st.st_size;
    if (mtime_out) *mtime_out = (int64_t)st.st_mtime;
    if (mode_out) *mode_out = (uint32_t)(st.st_mode & 07777);
    return 0;
}

int32_t ps5_fs_list_dir(const char *full_path,
                        const char *search,
                        Ps5FsEntry *out,
                        uint32_t max_out,
                        uint32_t *total_out) {
    DIR *d = opendir(full_path);
    if (!d) return -errno;

    uint32_t count = 0;
    uint32_t total = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!is_safe_entry(de->d_name)) continue;
        if (search && search[0] && !str_contains_ci(de->d_name, search)) continue;

        char child[320];
        int n = snprintf(child, sizeof(child), "%s/%s", full_path, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(child)) continue;

        struct stat st;
        if (stat(child, &st) != 0) continue;
        total++;
        if (out && count < max_out) {
            memset(&out[count], 0, sizeof(out[count]));
            out[count].is_dir = S_ISDIR(st.st_mode) ? 1 : 0;
            out[count].size_bytes = (uint64_t)st.st_size;
            out[count].mtime_sec = (int64_t)st.st_mtime;
            out[count].mode = (uint32_t)(st.st_mode & 07777);
            strncpy(out[count].name, de->d_name, sizeof(out[count].name) - 1);
            count++;
        }
    }
    closedir(d);
    if (total_out) *total_out = total;
    return (int32_t)count;
}

int32_t ps5_fs_read_slice(const char *full_path,
                          uint64_t offset,
                          uint8_t *out_buf,
                          uint32_t max_bytes,
                          uint64_t *file_size_out) {
    int fd = open(full_path, O_RDONLY | O_NONBLOCK);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    if (file_size_out) *file_size_out = (uint64_t)st.st_size;
    if (offset >= (uint64_t)st.st_size) {
        close(fd);
        return 0;
    }
    if (lseek(fd, (off_t)offset, SEEK_SET) < 0) {
        int e = errno;
        close(fd);
        return -e;
    }
    uint32_t total = 0;
    while (total < max_bytes) {
        ssize_t r = read(fd, out_buf + total, max_bytes - total);
        if (r > 0) {
            total += (uint32_t)r;
        } else if (r == 0) {
            break;
        } else {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            int e = errno;
            close(fd);
            return total > 0 ? (int32_t)total : -e;
        }
    }
    close(fd);
    return (int32_t)total;
}

static void mkdir_parents(const char *full_path) {
    char tmp[320];
    size_t len = strlen(full_path);
    if (len >= sizeof(tmp)) return;
    memcpy(tmp, full_path, len + 1);
    for (size_t i = 1; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            (void)mkdir(tmp, 0755);
            tmp[i] = '/';
        }
    }
}

int32_t ps5_fs_write_atomic(const char *full_path,
                            const uint8_t *data,
                            uint32_t data_len,
                            uint8_t create_dirs) {
    if (create_dirs) {
        mkdir_parents(full_path);
    }
    char tmp_path[352];
    int n = snprintf(tmp_path, sizeof(tmp_path), "%s.ps5fs.tmp", full_path);
    if (n <= 0 || (size_t)n >= sizeof(tmp_path)) return -ENAMETOOLONG;

    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -errno;

    uint32_t written = 0;
    while (written < data_len) {
        ssize_t w = write(fd, data + written, data_len - written);
        if (w > 0) {
            written += (uint32_t)w;
        } else if (w < 0 && errno == EINTR) {
            continue;
        } else {
            int e = errno ? errno : EIO;
            close(fd);
            unlink(tmp_path);
            return -e;
        }
    }
    (void)fsync(fd);
    close(fd);

    if (rename(tmp_path, full_path) != 0) {
        int e = errno;
        unlink(tmp_path);
        return -e;
    }
    return (int32_t)written;
}

int32_t ps5_fs_unlink_file(const char *full_path) {
    struct stat st;
    if (stat(full_path, &st) != 0) return -errno;
    if (!S_ISREG(st.st_mode)) return -EISDIR;
    if (unlink(full_path) != 0) return -errno;
    return 0;
}

static void search_walk(const char *real_dir,
                        const char *logical_dir,
                        const char *pattern,
                        int depth,
                        Ps5FsMatch *out,
                        uint32_t max_out,
                        uint32_t *count) {
    if (depth <= 0 || *count >= max_out) return;
    DIR *d = opendir(real_dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL && *count < max_out) {
        if (!is_safe_entry(de->d_name)) continue;

        char next_real[320];
        char next_logical[192];
        int nr = snprintf(next_real, sizeof(next_real), "%s/%s", real_dir, de->d_name);
        int nl = snprintf(next_logical, sizeof(next_logical), "%s/%s", logical_dir, de->d_name);
        if (nr <= 0 || (size_t)nr >= sizeof(next_real) ||
            nl <= 0 || (size_t)nl >= sizeof(next_logical)) {
            continue;
        }
        struct stat st;
        if (stat(next_real, &st) != 0) continue;
        uint8_t is_dir = S_ISDIR(st.st_mode) ? 1 : 0;

        if (str_contains_ci(de->d_name, pattern)) {
            memset(&out[*count], 0, sizeof(out[*count]));
            strncpy(out[*count].path, next_logical, sizeof(out[*count].path) - 1);
            out[*count].is_dir = is_dir;
            out[*count].size_bytes = (uint64_t)st.st_size;
            (*count)++;
        }
        if (is_dir && depth > 1) {
            search_walk(next_real, next_logical, pattern, depth - 1, out, max_out, count);
        }
    }
    closedir(d);
}

uint32_t ps5_fs_search_dir(const char *real_dir,
                           const char *logical_dir,
                           const char *pattern,
                           Ps5FsMatch *out,
                           uint32_t max_out) {
    uint32_t count = 0;
    search_walk(real_dir, logical_dir, pattern, 3, out, max_out, &count);
    return count;
}
