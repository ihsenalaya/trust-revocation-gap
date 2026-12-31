// SPDX-License-Identifier: GPL-2.0-only
// One bound probe socket in this single-process leaf. No wildcard loopback.
struct {
    int (*type)[1]; // HASH, no pre-existing entry
    int (*max_entries)[1];
    int (*map_flags)[128]; // BPF_F_RDONLY_PROG
    u32 *key; // bound client port, host order
    u64 *value; // hard CLOCK_BOOTTIME deadline
} trg32_health SEC(".maps");

INLINE int health(struct __sk_buff *skb, const struct lease *d) {
    u8 ip[20], tcp[20];
    if (!d || d->version != 31 || !d->generation || d->child <= 1 ||
        d->parent != d->child || d->pending || d->grant > 1 ||
        d->child != socket_cgroup(skb)) return 0;
    if (header(skb,0,ip,sizeof(ip),1) || ip[0] != 0x45 || ip[9] != 6 ||
        (ip[6] & 0xbf) || ip[7] ||
        ip[12] != 127 || ip[13] || ip[14] || ip[15] != 1 ||
        ip[16] != 127 || ip[17] || ip[18] || ip[19] != 1 ||
        header(skb,20,tcp,sizeof(tcp),1)) return 0;
    u32 total = ((u32)ip[2]<<8)|ip[3], off = (tcp[12]>>4)*4;
    if (off < 20 || total < 20 + off) return 0;
    u32 src = ((u32)tcp[0]<<8)|tcp[1], dst = ((u32)tcp[2]<<8)|tcp[3];
    // Both hooks see the request and its reverse on the same host.
    if (src != 8080 && dst != 8080) return 0;
    u32 port = src == 8080 ? dst : src;
    if (port < 1024 || port == 8080) return 0;
    u64 *limit = lookup(&trg32_health,&port);
    if (!limit) return 0;
    u64 end = *limit, now = boot_ns();
    return now < end && end - now <= 180000000ULL;
}
