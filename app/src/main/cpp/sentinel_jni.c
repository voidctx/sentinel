#include <jni.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <unistd.h>
#include <zlib.h>
#include <linux/bpf.h>

#include "sentinel_bpf_common.h"

#ifndef BPF_FS_MAGIC
#define BPF_FS_MAGIC 0xcafe4a11L
#endif

static jstring to_jstring(JNIEnv *env, const char *s) {
    return (*env)->NewStringUTF(env, s ? s : "");
}

static int read_small_file(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    ssize_t n = read(fd, buf, cap - 1);
    int saved_errno = errno;
    close(fd);
    if (n < 0) return -saved_errno;
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ')) {
        buf[--n] = '\0';
    }
    return (int)n;
}

JNIEXPORT jstring JNICALL
Java_dev_voidctx_sentinel_enforcement_ebpf_EbpfBridge_nativeReadKernelVersion(
    JNIEnv *env, jclass clazz) {
    (void)clazz;
    struct utsname uts;
    if (uname(&uts) != 0) {
        return to_jstring(env, "unknown");
    }
    char out[256];
    snprintf(out, sizeof(out), "%s %s (%s)", uts.sysname, uts.release, uts.machine);
    return to_jstring(env, out);
}

JNIEXPORT jstring JNICALL
Java_dev_voidctx_sentinel_enforcement_ebpf_EbpfBridge_nativeProbeBpfSyscall(
    JNIEnv *env, jclass clazz) {
    (void)clazz;
#ifdef __NR_bpf
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_type = BPF_MAP_TYPE_ARRAY;
    attr.key_size = sizeof(unsigned int);
    attr.value_size = sizeof(unsigned int);
    attr.max_entries = 1;

    long fd = syscall(__NR_bpf, BPF_MAP_CREATE, &attr, sizeof(attr));
    if (fd >= 0) {
        close((int)fd);
        return to_jstring(env, "OK");
    }
    int e = errno;
    if (e == EPERM) return to_jstring(env, "EPERM");
    if (e == EACCES) return to_jstring(env, "EACCES");
    if (e == ENOSYS) return to_jstring(env, "ENOSYS");
    char buf[64];
    snprintf(buf, sizeof(buf), "ERRNO:%d:%s", e, strerror(e));
    return to_jstring(env, buf);
#else
    return to_jstring(env, "ENOSYS");
#endif
}

JNIEXPORT jstring JNICALL
Java_dev_voidctx_sentinel_enforcement_ebpf_EbpfBridge_nativeCheckBpffs(
    JNIEnv *env, jclass clazz) {
    (void)clazz;
    struct statfs st;
    if (statfs("/sys/fs/bpf", &st) != 0) {
        char buf[64];
        snprintf(buf, sizeof(buf), "UNAVAILABLE:%d", errno);
        return to_jstring(env, buf);
    }
    int is_bpffs = (long)st.f_type == BPF_FS_MAGIC;
    int can_access = access("/sys/fs/bpf", R_OK | X_OK) == 0;
    int has_sentinel_dir = access(SENTINEL_BPFFS_DIR, F_OK) == 0;
    char buf[128];
    snprintf(buf, sizeof(buf), "MOUNTED=%d;ACCESS=%d;SENTINEL_DIR=%d",
             is_bpffs, can_access, has_sentinel_dir);
    return to_jstring(env, buf);
}

JNIEXPORT jstring JNICALL
Java_dev_voidctx_sentinel_enforcement_ebpf_EbpfBridge_nativeReadSelinuxEnforce(
    JNIEnv *env, jclass clazz) {
    (void)clazz;
    char buf[64];
    int rc = read_small_file("/sys/fs/selinux/enforce", buf, sizeof(buf));
    if (rc < 0) {
        if (-rc == EACCES || -rc == EPERM) return to_jstring(env, "RESTRICTED");
        return to_jstring(env, "UNKNOWN");
    }
    if (strcmp(buf, "1") == 0) return to_jstring(env, "ENFORCING");
    if (strcmp(buf, "0") == 0) return to_jstring(env, "PERMISSIVE");
    return to_jstring(env, buf);
}

JNIEXPORT jstring JNICALL
Java_dev_voidctx_sentinel_enforcement_ebpf_EbpfBridge_nativeReadActiveLsms(
    JNIEnv *env, jclass clazz) {
    (void)clazz;
    char buf[512];
    int rc = read_small_file("/sys/kernel/security/lsm", buf, sizeof(buf));
    if (rc < 0) {
        return to_jstring(env, "");
    }
    return to_jstring(env, buf);
}

JNIEXPORT jstring JNICALL
Java_dev_voidctx_sentinel_enforcement_ebpf_EbpfBridge_nativeReadBpfKernelConfig(
    JNIEnv *env, jclass clazz) {
    (void)clazz;
    gzFile gz = gzopen("/proc/config.gz", "rb");
    if (!gz) {
        return to_jstring(env, "UNREADABLE");
    }
    const char *keys[] = {
        "CONFIG_BPF=",
        "CONFIG_BPF_SYSCALL=",
        "CONFIG_BPF_JIT=",
        "CONFIG_CGROUP_BPF=",
        "CONFIG_BPF_LSM=",
        "CONFIG_NET_CLS_BPF=",
        "CONFIG_NET_CLS_ACT=",
        "CONFIG_NET_SCH_INGRESS=",
        "CONFIG_NF_TABLES=",
        "CONFIG_IP_NF_IPTABLES=",
        "CONFIG_IP6_NF_IPTABLES=",
        "CONFIG_NETFILTER_XT_MATCH_OWNER="
    };
    const size_t nkeys = sizeof(keys) / sizeof(keys[0]);

    char line[512];
    char out[2048];
    out[0] = '\0';
    size_t used = 0;

    while (gzgets(gz, line, sizeof(line)) != NULL) {
        for (size_t i = 0; i < nkeys; i++) {
            size_t klen = strlen(keys[i]);
            if (strncmp(line, keys[i], klen) == 0) {
                size_t llen = strlen(line);
                while (llen > 0 && (line[llen - 1] == '\n' || line[llen - 1] == '\r')) {
                    line[--llen] = '\0';
                }
                int written = snprintf(out + used, sizeof(out) - used,
                                       "%s%s", used > 0 ? ";" : "", line);
                if (written > 0 && (size_t)written < sizeof(out) - used) {
                    used += (size_t)written;
                }
                break;
            }
        }
    }
    gzclose(gz);
    return to_jstring(env, used > 0 ? out : "EMPTY");
}

JNIEXPORT jstring JNICALL
Java_dev_voidctx_sentinel_enforcement_ebpf_EbpfBridge_nativeReadPinnedMapStatus(
    JNIEnv *env, jclass clazz) {
    (void)clazz;
    char out[512];
    int net = access(SENTINEL_MAP_NET_UID, F_OK) == 0;
    int exec = access(SENTINEL_MAP_EXEC_UID, F_OK) == 0;
    int cfg = access(SENTINEL_MAP_CONFIG, F_OK) == 0;
    int iface = access(SENTINEL_MAP_IFACE, F_OK) == 0;
    int cnt = access(SENTINEL_MAP_COUNTERS, F_OK) == 0;
    snprintf(out, sizeof(out), "NET_UID=%d;EXEC_UID=%d;CFG=%d;IFACE=%d;COUNTERS=%d",
             net, exec, cfg, iface, cnt);
    return to_jstring(env, out);
}
