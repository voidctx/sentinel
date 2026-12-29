#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <linux/bpf.h>

#include "sentinel_bpf_common.h"

#ifndef BPF_FS_MAGIC
#define BPF_FS_MAGIC 0xcafe4a11L
#endif

static int bpf_sys(enum bpf_cmd cmd, union bpf_attr *attr, size_t size) {
    return (int)syscall(__NR_bpf, cmd, attr, size);
}

static int bpf_create_map(enum bpf_cmd cmd, __u32 map_type, __u32 key_size,
                          __u32 val_size, __u32 max_entries, const char *name) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_type = map_type;
    attr.key_size = key_size;
    attr.value_size = val_size;
    attr.max_entries = max_entries;
    if (name) {
        strncpy(attr.map_name, name, sizeof(attr.map_name) - 1);
    }
    return bpf_sys(cmd, &attr, sizeof(attr));
}

static int bpf_obj_pin(int fd, const char *pathname) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.pathname = (unsigned long)pathname;
    attr.bpf_fd = (unsigned int)fd;
    return bpf_sys(BPF_OBJ_PIN, &attr, sizeof(attr));
}

static int bpf_obj_get(const char *pathname) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.pathname = (unsigned long)pathname;
    return bpf_sys(BPF_OBJ_GET, &attr, sizeof(attr));
}

static int bpf_map_update(int fd, const void *key, const void *val) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = (unsigned int)fd;
    attr.key = (unsigned long)key;
    attr.value = (unsigned long)val;
    attr.flags = BPF_ANY;
    return bpf_sys(BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr));
}

static int bpf_map_lookup(int fd, const void *key, void *val) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = (unsigned int)fd;
    attr.key = (unsigned long)key;
    attr.value = (unsigned long)val;
    return bpf_sys(BPF_MAP_LOOKUP_ELEM, &attr, sizeof(attr));
}

static int bpf_map_delete(int fd, const void *key) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = (unsigned int)fd;
    attr.key = (unsigned long)key;
    return bpf_sys(BPF_MAP_DELETE_ELEM, &attr, sizeof(attr));
}

static int ensure_pinned_map(const char *path, __u32 map_type, __u32 key_size,
                             __u32 val_size, __u32 max_entries, const char *name) {
    int fd = bpf_obj_get(path);
    if (fd >= 0) {
        close(fd);
        return 0;
    }
    fd = bpf_create_map(BPF_MAP_CREATE, map_type, key_size, val_size, max_entries, name);
    if (fd < 0) {
        fprintf(stderr, "map_create %s failed: %s\n", name, strerror(errno));
        return -errno;
    }
    if (bpf_obj_pin(fd, path) < 0) {
        int e = errno;
        fprintf(stderr, "obj_pin %s failed: %s\n", path, strerror(e));
        close(fd);
        return -e;
    }
    close(fd);
    return 0;
}

static int cmd_probe(void) {
    struct statfs st;
    int bpffs_ok = (statfs("/sys/fs/bpf", &st) == 0 && (long)st.f_type == BPF_FS_MAGIC);
    int fd = bpf_create_map(BPF_MAP_CREATE, BPF_MAP_TYPE_ARRAY, 4, 4, 1, "sentinel_probe");
    int syscall_ok = (fd >= 0);
    int syscall_errno = syscall_ok ? 0 : errno;
    if (fd >= 0) close(fd);

    char lsm[512] = "";
    int lfd = open("/sys/kernel/security/lsm", O_RDONLY | O_CLOEXEC);
    if (lfd >= 0) {
        ssize_t n = read(lfd, lsm, sizeof(lsm) - 1);
        if (n > 0) {
            lsm[n] = '\0';
            while (n > 0 && (lsm[n - 1] == '\n' || lsm[n - 1] == '\r')) lsm[--n] = '\0';
        }
        close(lfd);
    }
    int bpf_lsm = strstr(lsm, "bpf") != NULL;

    printf("BPF_SYSCALL=%d;BPF_ERRNO=%d;BPFFS=%d;BPF_LSM=%d;LSM=%s\n",
           syscall_ok, syscall_errno, bpffs_ok, bpf_lsm, lsm);
    return syscall_ok ? 0 : 1;
}

static int cmd_init_maps(void) {
    if (mkdir(SENTINEL_BPFFS_DIR, 0700) < 0 && errno != EEXIST) {
        fprintf(stderr, "mkdir %s failed: %s\n", SENTINEL_BPFFS_DIR, strerror(errno));
        return 1;
    }
    int rc = 0;
    rc |= ensure_pinned_map(SENTINEL_MAP_NET_UID, BPF_MAP_TYPE_HASH,
                            sizeof(__u32), sizeof(struct sentinel_uid_entry),
                            SENTINEL_MAX_UID_ENTRIES, "sent_net_uid");
    rc |= ensure_pinned_map(SENTINEL_MAP_EXEC_UID, BPF_MAP_TYPE_HASH,
                            sizeof(__u32), sizeof(struct sentinel_uid_entry),
                            SENTINEL_MAX_UID_ENTRIES, "sent_exec_uid");
    rc |= ensure_pinned_map(SENTINEL_MAP_CONFIG, BPF_MAP_TYPE_ARRAY,
                            sizeof(__u32), sizeof(__u32),
                            SENTINEL_CFG_MAX_KEYS, "sent_cfg");
    rc |= ensure_pinned_map(SENTINEL_MAP_IFACE, BPF_MAP_TYPE_HASH,
                            sizeof(__u32), sizeof(struct sentinel_iface_entry),
                            SENTINEL_MAX_IFACE_ENTRIES, "sent_iface");
    rc |= ensure_pinned_map(SENTINEL_MAP_COUNTERS, BPF_MAP_TYPE_ARRAY,
                            sizeof(__u32), sizeof(__u64),
                            SENTINEL_CNT_MAX_KEYS, "sent_cnt");
    if (rc != 0) return 1;
    printf("MAPS_OK\n");
    return 0;
}

static int cmd_set_cfg(const char *kstr, const char *vstr) {
    char *end = NULL;
    unsigned long k = strtoul(kstr, &end, 10);
    if (!end || *end != '\0' || k >= SENTINEL_CFG_MAX_KEYS) return 2;
    unsigned long v = strtoul(vstr, &end, 10);
    if (!end || *end != '\0') return 2;

    int fd = bpf_obj_get(SENTINEL_MAP_CONFIG);
    if (fd < 0) return 1;
    __u32 key = (__u32)k;
    __u32 val = (__u32)v;
    int rc = bpf_map_update(fd, &key, &val);
    close(fd);
    return rc == 0 ? 0 : 1;
}

static int cmd_set_uid_map(const char *path, const char *ustr, const char *fstr) {
    char *end = NULL;
    unsigned long uid_l = strtoul(ustr, &end, 10);
    if (!end || *end != '\0' || uid_l > 0xFFFFFFFFUL) return 2;
    unsigned long flags_l = strtoul(fstr, &end, 10);
    if (!end || *end != '\0') return 2;

    int fd = bpf_obj_get(path);
    if (fd < 0) return 1;
    __u32 uid = (__u32)uid_l;
    struct sentinel_uid_entry entry = {
        .flags = (unsigned int)flags_l,
        .expires_epoch_s = 0u
    };
    int rc = bpf_map_update(fd, &uid, &entry);
    close(fd);
    return rc == 0 ? 0 : 1;
}

static int cmd_del_uid_map(const char *path, const char *ustr) {
    char *end = NULL;
    unsigned long uid_l = strtoul(ustr, &end, 10);
    if (!end || *end != '\0' || uid_l > 0xFFFFFFFFUL) return 2;

    int fd = bpf_obj_get(path);
    if (fd < 0) return 1;
    __u32 uid = (__u32)uid_l;
    int rc = bpf_map_delete(fd, &uid);
    close(fd);
    return (rc == 0 || errno == ENOENT) ? 0 : 1;
}

static int cmd_set_iface(const char *istr, const char *astr) {
    char *end = NULL;
    unsigned long ifi_l = strtoul(istr, &end, 10);
    if (!end || *end != '\0' || ifi_l == 0UL) return 2;
    unsigned long act_l = strtoul(astr, &end, 10);
    if (!end || *end != '\0') return 2;

    int fd = bpf_obj_get(SENTINEL_MAP_IFACE);
    if (fd < 0) return 1;
    __u32 ifindex = (__u32)ifi_l;
    struct sentinel_iface_entry entry = {
        .action = (unsigned int)act_l,
        .reserved = 0u
    };
    int rc = bpf_map_update(fd, &ifindex, &entry);
    close(fd);
    return rc == 0 ? 0 : 1;
}

static int cmd_status(void) {
    int net = access(SENTINEL_MAP_NET_UID, F_OK) == 0;
    int exec = access(SENTINEL_MAP_EXEC_UID, F_OK) == 0;
    int cfg = access(SENTINEL_MAP_CONFIG, F_OK) == 0;
    int iface = access(SENTINEL_MAP_IFACE, F_OK) == 0;
    int cnt = access(SENTINEL_MAP_COUNTERS, F_OK) == 0;

    unsigned long long c_net_allow = 0, c_net_deny = 0;
    unsigned long long c_exec_allow = 0, c_exec_deny = 0;
    if (cnt) {
        int fd = bpf_obj_get(SENTINEL_MAP_COUNTERS);
        if (fd >= 0) {
            __u32 k0 = SENTINEL_CNT_NET_ALLOWED;
            __u32 k1 = SENTINEL_CNT_NET_DENIED;
            __u32 k2 = SENTINEL_CNT_EXEC_ALLOWED;
            __u32 k3 = SENTINEL_CNT_EXEC_DENIED;
            bpf_map_lookup(fd, &k0, &c_net_allow);
            bpf_map_lookup(fd, &k1, &c_net_deny);
            bpf_map_lookup(fd, &k2, &c_exec_allow);
            bpf_map_lookup(fd, &k3, &c_exec_deny);
            close(fd);
        }
    }

    printf("NET_UID=%d;EXEC_UID=%d;CFG=%d;IFACE=%d;COUNTERS=%d;"
           "NET_ALLOW=%llu;NET_DENY=%llu;EXEC_ALLOW=%llu;EXEC_DENY=%llu\n",
           net, exec, cfg, iface, cnt,
           c_net_allow, c_net_deny, c_exec_allow, c_exec_deny);
    return 0;
}

static int cmd_detach(void) {
    unlink(SENTINEL_MAP_NET_UID);
    unlink(SENTINEL_MAP_EXEC_UID);
    unlink(SENTINEL_MAP_CONFIG);
    unlink(SENTINEL_MAP_IFACE);
    unlink(SENTINEL_MAP_COUNTERS);
    unlink(SENTINEL_MAP_SOCK_UID);
    rmdir(SENTINEL_BPFFS_DIR);
    printf("DETACHED\n");
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: sentinel_bpfloader <probe|init-maps|set-cfg|set-uid|del-uid|set-exec-uid|del-exec-uid|set-iface|status|detach>\n");
        return 2;
    }
    const char *cmd = argv[1];
    if (strcmp(cmd, "probe") == 0) return cmd_probe();
    if (strcmp(cmd, "init-maps") == 0) return cmd_init_maps();
    if (strcmp(cmd, "status") == 0) return cmd_status();
    if (strcmp(cmd, "detach") == 0) return cmd_detach();
    if (strcmp(cmd, "set-cfg") == 0 && argc == 4) return cmd_set_cfg(argv[2], argv[3]);
    if (strcmp(cmd, "set-uid") == 0 && argc == 4) return cmd_set_uid_map(SENTINEL_MAP_NET_UID, argv[2], argv[3]);
    if (strcmp(cmd, "del-uid") == 0 && argc == 3) return cmd_del_uid_map(SENTINEL_MAP_NET_UID, argv[2]);
    if (strcmp(cmd, "set-exec-uid") == 0 && argc == 4) return cmd_set_uid_map(SENTINEL_MAP_EXEC_UID, argv[2], argv[3]);
    if (strcmp(cmd, "del-exec-uid") == 0 && argc == 3) return cmd_del_uid_map(SENTINEL_MAP_EXEC_UID, argv[2]);
    if (strcmp(cmd, "set-iface") == 0 && argc == 4) return cmd_set_iface(argv[2], argv[3]);
    fprintf(stderr, "invalid command or arguments\n");
    return 2;
}
