#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/version.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <linux/skbuff.h>
#include <linux/cred.h>
#include <linux/sockptr.h>
#include <linux/hashtable.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>
#include <net/sock.h>

#define SENTINEL_KMI_VERSION "0.1.0"
#define SENTINEL_MAX_PROC_BUF 64

struct uid_node {
    uid_t uid;
    struct hlist_node node;
};

static DEFINE_HASHTABLE(allowed_uids, 10);
static DEFINE_SPINLOCK(policy_lock);
static bool default_deny = false;
static atomic64_t pkt_allowed = ATOMIC64_INIT(0);
static atomic64_t pkt_denied = ATOMIC64_INIT(0);

static struct proc_dir_entry *proc_dir;

static bool is_uid_allowed_locked(uid_t uid)
{
    struct uid_node *entry;
    if (uid == 0 || uid == 1000 || uid == 1051 || uid == 1073)
        return true;
    hash_for_each_possible(allowed_uids, entry, node, uid) {
        if (entry->uid == uid)
            return true;
    }
    return !default_deny;
}

static unsigned int sentinel_nf_hook(void *priv,
                                     struct sk_buff *skb,
                                     const struct nf_hook_state *state)
{
    uid_t uid = 0;
    bool allow;
    unsigned long flags;

    (void)priv;
    (void)state;

    if (!default_deny) {
        atomic64_inc(&pkt_allowed);
        return NF_ACCEPT;
    }

    if (skb && skb->sk && skb->sk->sk_socket && skb->sk->sk_socket->file) {
        const struct cred *cred = skb->sk->sk_socket->file->f_cred;
        if (cred)
            uid = from_kuid(&init_user_ns, cred->uid);
    }

    spin_lock_irqsave(&policy_lock, flags);
    allow = is_uid_allowed_locked(uid);
    spin_unlock_irqrestore(&policy_lock, flags);

    if (allow) {
        atomic64_inc(&pkt_allowed);
        return NF_ACCEPT;
    }

    atomic64_inc(&pkt_denied);
    return NF_DROP;
}

static struct nf_hook_ops sentinel_nf_ops[] = {
    {
        .hook = sentinel_nf_hook,
        .pf = NFPROTO_IPV4,
        .hooknum = NF_INET_LOCAL_OUT,
        .priority = NF_IP_PRI_FIRST,
    },
    {
        .hook = sentinel_nf_hook,
        .pf = NFPROTO_IPV6,
        .hooknum = NF_INET_LOCAL_OUT,
        .priority = NF_IP6_PRI_FIRST,
    },
};

static int status_show(struct seq_file *m, void *v)
{
    (void)v;
    seq_printf(m, "VERSION=%s;DEFAULT_DENY=%d;ALLOWED=%lld;DENIED=%lld\n",
               SENTINEL_KMI_VERSION,
               default_deny ? 1 : 0,
               (long long)atomic64_read(&pkt_allowed),
               (long long)atomic64_read(&pkt_denied));
    return 0;
}

static int status_open(struct inode *inode, struct file *file)
{
    (void)inode;
    return single_open(file, status_show, NULL);
}

static ssize_t net_deny_write(struct file *file, const char __user *ubuf,
                              size_t count, loff_t *ppos)
{
    char buf[SENTINEL_MAX_PROC_BUF];
    size_t len = min(count, sizeof(buf) - 1);
    (void)file;
    (void)ppos;
    if (copy_from_user(buf, ubuf, len))
        return -EFAULT;
    buf[len] = '\0';
    default_deny = (buf[0] == '1');
    return count;
}

static ssize_t uid_allow_write(struct file *file, const char __user *ubuf,
                               size_t count, loff_t *ppos)
{
    char buf[SENTINEL_MAX_PROC_BUF];
    size_t len = min(count, sizeof(buf) - 1);
    long parsed = 0;
    unsigned long flags;
    struct uid_node *entry;
    struct hlist_node *tmp;
    bool remove = false;

    (void)file;
    (void)ppos;
    if (copy_from_user(buf, ubuf, len))
        return -EFAULT;
    buf[len] = '\0';

    if (buf[0] == '-') {
        remove = true;
        if (kstrtol(buf + 1, 10, &parsed) != 0 || parsed < 0)
            return -EINVAL;
    } else {
        if (kstrtol(buf, 10, &parsed) != 0 || parsed < 0)
            return -EINVAL;
    }

    spin_lock_irqsave(&policy_lock, flags);
    hash_for_each_possible_safe(allowed_uids, entry, tmp, node, (uid_t)parsed) {
        if (entry->uid == (uid_t)parsed) {
            if (remove) {
                hash_del(&entry->node);
                kfree(entry);
            }
            spin_unlock_irqrestore(&policy_lock, flags);
            return count;
        }
    }
    spin_unlock_irqrestore(&policy_lock, flags);

    if (!remove) {
        entry = kmalloc(sizeof(*entry), GFP_KERNEL);
        if (!entry)
            return -ENOMEM;
        entry->uid = (uid_t)parsed;
        spin_lock_irqsave(&policy_lock, flags);
        hash_add(allowed_uids, &entry->node, entry->uid);
        spin_unlock_irqrestore(&policy_lock, flags);
    }
    return count;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 6, 0)
static const struct proc_ops status_fops = {
    .proc_open = status_open,
    .proc_read = seq_read,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};
static const struct proc_ops net_deny_fops = {
    .proc_write = net_deny_write,
};
static const struct proc_ops uid_allow_fops = {
    .proc_write = uid_allow_write,
};
#else
static const struct file_operations status_fops = {
    .open = status_open,
    .read = seq_read,
    .llseek = seq_lseek,
    .release = single_release,
};
static const struct file_operations net_deny_fops = {
    .write = net_deny_write,
};
static const struct file_operations uid_allow_fops = {
    .write = uid_allow_write,
};
#endif

static int __init sentinel_kmi_init(void)
{
    int ret;
    ret = nf_register_net_hooks(&init_net, sentinel_nf_ops, ARRAY_SIZE(sentinel_nf_ops));
    if (ret) {
        pr_err("sentinel_kmi: failed to register nf hooks: %d\n", ret);
        return ret;
    }

    proc_dir = proc_mkdir("sentinel_kmi", NULL);
    if (proc_dir) {
        proc_create("status", 0400, proc_dir, &status_fops);
        proc_create("net_deny", 0200, proc_dir, &net_deny_fops);
        proc_create("uid_allow", 0200, proc_dir, &uid_allow_fops);
    }

    pr_info("sentinel_kmi %s loaded (KMI target)\n", SENTINEL_KMI_VERSION);
    return 0;
}

static void __exit sentinel_kmi_exit(void)
{
    struct uid_node *entry;
    struct hlist_node *tmp;
    int bkt;
    unsigned long flags;

    nf_unregister_net_hooks(&init_net, sentinel_nf_ops, ARRAY_SIZE(sentinel_nf_ops));
    if (proc_dir) {
        remove_proc_entry("status", proc_dir);
        remove_proc_entry("net_deny", proc_dir);
        remove_proc_entry("uid_allow", proc_dir);
        remove_proc_entry("sentinel_kmi", NULL);
    }

    spin_lock_irqsave(&policy_lock, flags);
    hash_for_each_safe(allowed_uids, bkt, tmp, entry, node) {
        hash_del(&entry->node);
        kfree(entry);
    }
    spin_unlock_irqrestore(&policy_lock, flags);

    pr_info("sentinel_kmi unloaded\n");
}

module_init(sentinel_kmi_init);
module_exit(sentinel_kmi_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("voidctx");
MODULE_DESCRIPTION("Sentinel network enforcement LKM");
MODULE_VERSION(SENTINEL_KMI_VERSION);
