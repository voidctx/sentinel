#ifndef SENTINEL_BPF_COMMON_H
#define SENTINEL_BPF_COMMON_H

#define SENTINEL_BPFFS_DIR "/sys/fs/bpf/sentinel"
#define SENTINEL_MAP_NET_UID "/sys/fs/bpf/sentinel/uid_net_policy"
#define SENTINEL_MAP_EXEC_UID "/sys/fs/bpf/sentinel/uid_exec_policy"
#define SENTINEL_MAP_CONFIG "/sys/fs/bpf/sentinel/global_cfg"
#define SENTINEL_MAP_IFACE "/sys/fs/bpf/sentinel/iface_policy"
#define SENTINEL_MAP_COUNTERS "/sys/fs/bpf/sentinel/counters"
#define SENTINEL_MAP_SOCK_UID "/sys/fs/bpf/sentinel/sock_uid_map"

#define SENTINEL_CFG_NET_DEFAULT_DENY  0u
#define SENTINEL_CFG_NET_ALLOW_IPV4    1u
#define SENTINEL_CFG_NET_ALLOW_IPV6    2u
#define SENTINEL_CFG_NET_ALLOW_TCP     3u
#define SENTINEL_CFG_NET_ALLOW_UDP     4u
#define SENTINEL_CFG_NET_ALLOW_ICMP    5u
#define SENTINEL_CFG_EXEC_DEFAULT_DENY 6u
#define SENTINEL_CFG_MAX_KEYS          8u
#define SENTINEL_CNT_NET_ALLOWED       0u
#define SENTINEL_CNT_NET_DENIED        1u
#define SENTINEL_CNT_EXEC_ALLOWED      2u
#define SENTINEL_CNT_EXEC_DENIED       3u
#define SENTINEL_CNT_MAX_KEYS          4u
#define SENTINEL_UID_ALLOW_NET         (1u << 0)
#define SENTINEL_UID_ALLOW_WIFI        (1u << 1)
#define SENTINEL_UID_ALLOW_CELLULAR    (1u << 2)
#define SENTINEL_UID_ALLOW_EXEC        (1u << 3)
#define SENTINEL_UID_CRITICAL          (1u << 4)
#define SENTINEL_UID_DENY_EXPLICIT     (1u << 31)
#define SENTINEL_IFACE_ALLOW           1u
#define SENTINEL_IFACE_DENY            2u
#define SENTINEL_MAX_UID_ENTRIES       4096u
#define SENTINEL_MAX_IFACE_ENTRIES     64u
#define SENTINEL_MAX_SOCK_UID_ENTRIES  16384u
#define SENTINEL_IPPROTO_ICMP          1u
#define SENTINEL_IPPROTO_TCP           6u
#define SENTINEL_IPPROTO_UDP           17u
#define SENTINEL_IPPROTO_ICMPV6        58u
#define SENTINEL_ETH_P_IP              0x0800u
#define SENTINEL_ETH_P_IPV6            0x86DDu

struct sentinel_uid_entry {
    unsigned int flags;
    unsigned int expires_epoch_s;
};

struct sentinel_iface_entry {
    unsigned int action;
    unsigned int reserved;
};

#endif
