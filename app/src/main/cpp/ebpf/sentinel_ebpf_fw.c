#include "sentinel_bpf_common.h"

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;

#define SEC(name) __attribute__((section(name), used))
#define __always_inline inline __attribute__((always_inline))

#define BPF_MAP_TYPE_HASH  1
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_ANY            0
#define TC_ACT_OK          0
#define TC_ACT_SHOT        2
#define SK_DROP            0
#define SK_PASS            1

#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

struct __sk_buff {
    __u32 len;
    __u32 pkt_type;
    __u32 mark;
    __u32 queue_mapping;
    __u32 protocol;
    __u32 vlan_present;
    __u32 vlan_tci;
    __u32 vlan_proto;
    __u32 priority;
    __u32 ingress_ifindex;
    __u32 ifindex;
    __u32 tc_index;
    __u32 cb[5];
    __u32 hash;
    __u32 tc_classid;
    __u32 data;
    __u32 data_end;
    __u32 napi_id;
    __u32 family;
    __u32 remote_ip4;
    __u32 local_ip4;
    __u32 remote_ip6[4];
    __u32 local_ip6[4];
    __u32 remote_port;
    __u32 local_port;
};

struct bpf_sock_addr {
    __u32 user_family;
    __u32 user_ip4;
    __u32 user_ip6[4];
    __u32 user_port;
    __u32 family;
    __u32 type;
    __u32 protocol;
    __u32 msg_src_ip4;
    __u32 msg_src_ip6[4];
};

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *val, __u64 flags) = (void *)2;
static __u64 (*bpf_get_current_uid_gid)(void) = (void *)15;
static __u64 (*bpf_get_socket_cookie)(void *ctx) = (void *)46;
static __u32 (*bpf_get_socket_uid)(struct __sk_buff *skb) = (void *)47;
static long (*bpf_skb_load_bytes)(const struct __sk_buff *skb, __u32 offset, void *to, __u32 len) = (void *)26;

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, SENTINEL_MAX_UID_ENTRIES);
    __type(key, __u32);
    __type(value, struct sentinel_uid_entry);
} uid_net_policy SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, SENTINEL_CFG_MAX_KEYS);
    __type(key, __u32);
    __type(value, __u32);
} global_cfg SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, SENTINEL_MAX_IFACE_ENTRIES);
    __type(key, __u32);
    __type(value, struct sentinel_iface_entry);
} iface_policy SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, SENTINEL_MAX_SOCK_UID_ENTRIES);
    __type(key, __u64);
    __type(value, __u32);
} sock_uid_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, SENTINEL_CNT_MAX_KEYS);
    __type(key, __u32);
    __type(value, __u64);
} counters SEC(".maps");

static __always_inline __u32 cfg_get(__u32 key, __u32 fallback) {
    __u32 *val = bpf_map_lookup_elem(&global_cfg, &key);
    return val ? *val : fallback;
}

static __always_inline void cnt_inc(__u32 key) {
    __u64 *val = bpf_map_lookup_elem(&counters, &key);
    if (val) {
        __sync_fetch_and_add(val, 1);
    }
}

static __always_inline int is_proto_allowed(__u32 proto) {
    if (proto == SENTINEL_IPPROTO_TCP) {
        return cfg_get(SENTINEL_CFG_NET_ALLOW_TCP, 1u) != 0u;
    }
    if (proto == SENTINEL_IPPROTO_UDP) {
        return cfg_get(SENTINEL_CFG_NET_ALLOW_UDP, 1u) != 0u;
    }
    if (proto == SENTINEL_IPPROTO_ICMP || proto == SENTINEL_IPPROTO_ICMPV6) {
        return cfg_get(SENTINEL_CFG_NET_ALLOW_ICMP, 1u) != 0u;
    }
    return 1;
}

static __always_inline int is_uid_allowed(__u32 uid) {
    struct sentinel_uid_entry *entry = bpf_map_lookup_elem(&uid_net_policy, &uid);
    if (entry) {
        if (entry->flags & SENTINEL_UID_DENY_EXPLICIT) {
            return 0;
        }
        if (entry->flags & SENTINEL_UID_ALLOW_NET) {
            return 1;
        }
    }
    return cfg_get(SENTINEL_CFG_NET_DEFAULT_DENY, 1u) == 0u;
}

static __always_inline int is_iface_blocked(__u32 ifindex) {
    if (ifindex == 0u) {
        return 0;
    }
    struct sentinel_iface_entry *ie = bpf_map_lookup_elem(&iface_policy, &ifindex);
    return ie && ie->action == SENTINEL_IFACE_DENY;
}

static __always_inline __u32 extract_ip_proto(struct __sk_buff *skb) {
    __u16 eth_proto = (__u16)((skb->protocol >> 8) | ((skb->protocol & 0xFFu) << 8));
    __u8 proto = 0;
    if (eth_proto == SENTINEL_ETH_P_IP) {
        if (bpf_skb_load_bytes(skb, 9u, &proto, sizeof(proto)) == 0) {
            return proto;
        }
    } else if (eth_proto == SENTINEL_ETH_P_IPV6) {
        if (bpf_skb_load_bytes(skb, 6u, &proto, sizeof(proto)) == 0) {
            return proto;
        }
    }
    return 0u;
}

static __always_inline int eval_skb_policy(struct __sk_buff *skb) {
    __u16 eth_proto = (__u16)((skb->protocol >> 8) | ((skb->protocol & 0xFFu) << 8));

    if (is_iface_blocked(skb->ifindex)) {
        cnt_inc(SENTINEL_CNT_NET_DENIED);
        return 0;
    }

    if (eth_proto == SENTINEL_ETH_P_IP && cfg_get(SENTINEL_CFG_NET_ALLOW_IPV4, 1u) == 0u) {
        cnt_inc(SENTINEL_CNT_NET_DENIED);
        return 0;
    }
    if (eth_proto == SENTINEL_ETH_P_IPV6 && cfg_get(SENTINEL_CFG_NET_ALLOW_IPV6, 1u) == 0u) {
        cnt_inc(SENTINEL_CNT_NET_DENIED);
        return 0;
    }

    __u32 ip_proto = extract_ip_proto(skb);
    if (ip_proto != 0u && !is_proto_allowed(ip_proto)) {
        cnt_inc(SENTINEL_CNT_NET_DENIED);
        return 0;
    }

    __u32 uid = bpf_get_socket_uid(skb);
    __u64 cookie = bpf_get_socket_cookie(skb);
    if (cookie != 0u) {
        __u32 *mapped = bpf_map_lookup_elem(&sock_uid_map, &cookie);
        if (mapped && *mapped != 0u) {
            uid = *mapped;
        } else if (uid != 0u) {
            bpf_map_update_elem(&sock_uid_map, &cookie, &uid, BPF_ANY);
        }
    }

    if (!is_uid_allowed(uid)) {
        cnt_inc(SENTINEL_CNT_NET_DENIED);
        return 0;
    }

    cnt_inc(SENTINEL_CNT_NET_ALLOWED);
    return 1;
}

SEC("cgroup_skb/egress")
int sentinel_cg_egress(struct __sk_buff *skb) {
    return eval_skb_policy(skb) ? SK_PASS : SK_DROP;
}

SEC("cgroup_skb/ingress")
int sentinel_cg_ingress(struct __sk_buff *skb) {
    return eval_skb_policy(skb) ? SK_PASS : SK_DROP;
}

SEC("cgroup/connect4")
int sentinel_cg_connect4(struct bpf_sock_addr *ctx) {
    __u32 uid = (__u32)(bpf_get_current_uid_gid() & 0xFFFFFFFFu);
    __u64 cookie = bpf_get_socket_cookie(ctx);
    if (cookie != 0u) {
        bpf_map_update_elem(&sock_uid_map, &cookie, &uid, BPF_ANY);
    }
    if (cfg_get(SENTINEL_CFG_NET_ALLOW_IPV4, 1u) == 0u ||
        !is_proto_allowed(ctx->protocol) ||
        !is_uid_allowed(uid)) {
        cnt_inc(SENTINEL_CNT_NET_DENIED);
        return 0;
    }
    cnt_inc(SENTINEL_CNT_NET_ALLOWED);
    return 1;
}

SEC("cgroup/connect6")
int sentinel_cg_connect6(struct bpf_sock_addr *ctx) {
    __u32 uid = (__u32)(bpf_get_current_uid_gid() & 0xFFFFFFFFu);
    __u64 cookie = bpf_get_socket_cookie(ctx);
    if (cookie != 0u) {
        bpf_map_update_elem(&sock_uid_map, &cookie, &uid, BPF_ANY);
    }
    if (cfg_get(SENTINEL_CFG_NET_ALLOW_IPV6, 1u) == 0u ||
        !is_proto_allowed(ctx->protocol) ||
        !is_uid_allowed(uid)) {
        cnt_inc(SENTINEL_CNT_NET_DENIED);
        return 0;
    }
    cnt_inc(SENTINEL_CNT_NET_ALLOWED);
    return 1;
}

SEC("tc")
int sentinel_tc_egress(struct __sk_buff *skb) {
    if (is_iface_blocked(skb->ifindex)) {
        cnt_inc(SENTINEL_CNT_NET_DENIED);
        return TC_ACT_SHOT;
    }
    __u64 cookie = bpf_get_socket_cookie(skb);
    if (cookie != 0u) {
        __u32 *mapped = bpf_map_lookup_elem(&sock_uid_map, &cookie);
        if (mapped && !is_uid_allowed(*mapped)) {
            cnt_inc(SENTINEL_CNT_NET_DENIED);
            return TC_ACT_SHOT;
        }
    }
    return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
