//go:build ignore

// SPDX-License-Identifier: GPL-2.0-only
// One collection per Pod. Only cgroup_skb hooks, no payload capture.
typedef unsigned int u32;
typedef unsigned long long u64;
typedef unsigned char u8;
#define SEC(n) __attribute__((section(n),used))
#define INLINE __attribute__((always_inline)) static inline
struct __sk_buff;
struct lease {
    u64 version, parent, child, generation, deadline, issued, expires, active_lo, grant, requested, received, pending;
    u8 scope[32], runtime[32], proof[32], image[32];
    u8 boot[40], pod[40], assessment[40], workload[40], decision[40], anchor[40];
};
_Static_assert(sizeof(struct lease)==464, "ABI");
struct counts { u64 drops, passes, syn, payload, unclassified; };
// HASH, replaced by one update. No BPF-side writes to grants.
struct {
    int (*type)[1];
    int (*max_entries)[1];
    int (*map_flags)[128]; // BPF_F_RDONLY_PROG
    u32 *key;
    struct lease *value;
} trg31_lease SEC(".maps");
// ARRAY, one slot per direction. No userspace writes.
struct {
    int (*type)[2];
    int (*max_entries)[2];
    int (*map_flags)[8]; // BPF_F_RDONLY
    u32 *key;
    struct counts *value;
} trg31_counts SEC(".maps");
static void *(*lookup)(void *,const void *)=(void *)1;
static u64 (*boot_ns)(void)=(void *)125;
static u64 (*socket_cgroup)(struct __sk_buff *)=(void *)79;
static long (*header)(struct __sk_buff *,u32,void *,u32,u32)=(void *)68;
#define INC(x) __sync_fetch_and_add(&(x),1)
INLINE void classify(struct __sk_buff *skb, struct counts *c) {
    u8 ip[20], tcp[20];
    // BPF_HDR_START_NET. Classification has no influence on the decision.
    if (header(skb,0,ip,sizeof(ip),1) || (ip[0]>>4)!=4 || ip[9]!=6 ||
        (ip[6]&63) || ip[7]) goto unknown;
    u32 ihl=(ip[0]&15)*4, total=((u32)ip[2]<<8)|ip[3];
    if (ihl<20 || total<ihl+20 || header(skb,ihl,tcp,sizeof(tcp),1)) goto unknown;
    u32 off=(tcp[12]>>4)*4;
    if (off<20 || total<ihl+off) goto unknown;
    if ((tcp[13]&0x12)==0x02) INC(c->syn);
    if (total>ihl+off) INC(c->payload);
    return;
unknown:
    INC(c->unclassified);
}
INLINE int guard(struct __sk_buff *skb,u32 direction) {
    u32 zero=0;
    struct lease *d=lookup(&trg31_lease,&zero);
    struct counts *c=lookup(&trg31_counts,&direction);
    if (!c) return 0;
    if (d && d->version==31 && d->parent && d->child && d->generation &&
        d->grant==1 && d->child==socket_cgroup(skb) && boot_ns()<d->deadline) {
        INC(c->passes);
        return 1;
    }
    INC(c->drops);
    classify(skb,c);
    return 0;
}
SEC("cgroup_skb/ingress") int trg31_ingress(struct __sk_buff *skb) {return guard(skb,0);}
SEC("cgroup_skb/egress") int trg31_egress(struct __sk_buff *skb) {return guard(skb,1);}
char _license[] SEC("license")="GPL";
