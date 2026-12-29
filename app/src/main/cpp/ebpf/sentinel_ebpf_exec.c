#include "sentinel_bpf_common.h"

typedef unsigned int __u32;
typedef unsigned long long __u64;

#define SEC(name) __attribute__((section(name), used))
#define __always_inline inline __attribute__((always_inline))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

#define BPF_MAP_TYPE_HASH  1
#define BPF_MAP_TYPE_ARRAY 2
#define EPERM              1

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static __u64 (*bpf_get_current_uid_gid)(void) = (void *)15;

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, SENTINEL_MAX_UID_ENTRIES);
    __type(key, __u32);
    __type(value, struct sentinel_uid_entry);
} uid_exec_policy SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, SENTINEL_CFG_MAX_KEYS);
    __type(key, __u32);
    __type(value, __u32);
} global_cfg SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, SENTINEL_CNT_MAX_KEYS);
    __type(key, __u32);
    __type(value, __u64);
} counters SEC(".maps");

static __always_inline void cnt_inc(__u32 key) {
    __u64 *val = bpf_map_lookup_elem(&counters, &key);
    if (val) {
        __sync_fetch_and_add(val, 1);
    }
}

static __always_inline int is_kernel_critical_uid(__u32 uid) {
    return uid == 0u || uid == 1000u || uid == 1001u || uid == 1002u ||
           uid == 1010u || uid == 1036u || uid == 1041u || uid == 1051u ||
           uid == 1053u || uid == 1073u;
}

SEC("lsm/bprm_check_security")
int sentinel_bprm_check(unsigned long long *ctx) {
    (void)ctx;
    __u32 key = SENTINEL_CFG_EXEC_DEFAULT_DENY;
    __u32 *default_deny = bpf_map_lookup_elem(&global_cfg, &key);
    if (!default_deny || *default_deny == 0u) {
        return 0;
    }

    __u32 uid = (__u32)(bpf_get_current_uid_gid() & 0xFFFFFFFFu);
    if (is_kernel_critical_uid(uid)) {
        cnt_inc(SENTINEL_CNT_EXEC_ALLOWED);
        return 0;
    }

    struct sentinel_uid_entry *entry = bpf_map_lookup_elem(&uid_exec_policy, &uid);
    if (entry) {
        if (entry->flags & SENTINEL_UID_CRITICAL) {
            cnt_inc(SENTINEL_CNT_EXEC_ALLOWED);
            return 0;
        }
        if ((entry->flags & SENTINEL_UID_ALLOW_EXEC) &&
            !(entry->flags & SENTINEL_UID_DENY_EXPLICIT)) {
            cnt_inc(SENTINEL_CNT_EXEC_ALLOWED);
            return 0;
        }
    }

    cnt_inc(SENTINEL_CNT_EXEC_DENIED);
    return -EPERM;
}

char _license[] SEC("license") = "GPL";
