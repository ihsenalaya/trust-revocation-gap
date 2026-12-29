//go:build ignore

// SPDX-License-Identifier: GPL-2.0-only
// One collection per Blue Pod. The observer build never returns a drop.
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
    u64 withdrawn, until, blue, proxy, backend, peers_until;
    u8 peers[32], proxy_uid[40], backend_uid[40];
};
_Static_assert(sizeof(struct lease)==624, "ABI");
struct counts { u64 drops, passes, syn, payload, unclassified, simulated, first_ns, last_ns, frozen; };
struct {
    int (*type)[1];
    int (*max_entries)[1];
    int (*map_flags)[128]; // BPF_F_RDONLY_PROG
    u32 *key;
    struct lease *value;
} trg31_lease SEC(".maps");
// Three phases x two directions x four classes.
struct {
    int (*type)[2];
    int (*max_entries)[24];
    int (*map_flags)[8];
    u32 *key;
    struct counts *value;
} trg31_counts SEC(".maps");
static void *(*lookup)(void *,const void *)=(void *)1;
static u64 (*boot_ns)(void)=(void *)125;
static u64 (*mono_ns)(void)=(void *)5;
static u64 (*socket_cgroup)(struct __sk_buff *)=(void *)79;
static long (*header)(struct __sk_buff *,u32,void *,u32,u32)=(void *)68;
#define INC(x) __sync_fetch_and_add(&(x),1)
#ifdef OBSERVER
#define BLOCK 1
#else
#define BLOCK 0
#endif
enum path { OTHER, WEBHOOK, PROXY, BACKEND };
struct packet { u32 sa,da,sp,dp,flags,content; };
#define PAIR(a,i) (((u32)(a)[i]<<8)|(a)[(i)+1])
#define ADDRESS(a,i) ((PAIR(a,i)<<16)|PAIR(a,(i)+2))
INLINE int parse(struct __sk_buff *skb, struct packet *p) {
    u8 ip[20], tcp[20];
    // Single-stack, no fragments, options in TCP only. Never read payload.
    if (header(skb,0,ip,sizeof(ip),1) || ip[0]!=0x45 || ip[9]!=6 ||
        (ip[6]&0xbf) || ip[7] || header(skb,20,tcp,sizeof(tcp),1)) return 0;
    u32 total=PAIR(ip,2), off=(tcp[12]>>4)*4;
    if (off<20 || total<20+off) return 0;
    p->sa=ADDRESS(ip,12);
    p->da=ADDRESS(ip,16);
    p->sp=PAIR(tcp,0);
    p->dp=PAIR(tcp,2);
    p->flags=tcp[13];
    p->content=total>20+off;
    return p->sp && p->dp;
}
INLINE u32 classify(struct packet *p, struct lease *d, u32 out) {
    u32 here=out?p->sa:p->da, remote=out?p->da:p->sa;
    u32 local=out?p->sp:p->dp, peer=out?p->dp:p->sp;
    if (local==8443) return WEBHOOK;
    if (!d || d->blue!=here || !here || !remote || here==remote || d->proxy==d->backend) return OTHER;
    // Do not admit a reverse opening SYN disguised as a server reply.
    int opening=(p->flags&0x12)==0x02;
    if (remote==d->proxy && local==443 && peer>1023 && !(out && opening)) return PROXY;
    if (remote==d->backend && peer==8080 && local>1023 && !(!out && opening)) return BACKEND;
    return OTHER;
}
INLINE int guard(struct __sk_buff *skb,u32 direction) {
    u32 zero=0;
    struct lease *d=lookup(&trg31_lease,&zero);
    struct packet p={};
    int valid=parse(skb,&p);
    u32 path=valid?classify(&p,d,direction):OTHER;
    u64 now=boot_ns();
    int bound=d && d->version==3102 && d->parent && d->child && d->generation &&
              d->child==socket_cgroup(skb);
    // Once a packet observes a drain timeout, even a racing late userspace
    // heartbeat cannot admit a later packet on this pinned collection.
    struct counts *control=lookup(&trg31_counts,&zero);
    if (!control) return BLOCK;
    if (d && d->withdrawn && (d->grant!=2 || now>=d->deadline || now>=d->peers_until))
        __sync_val_compare_and_swap(&control->frozen,0,1);
    int drain=bound && d->withdrawn && d->grant==2 && !control->frozen &&
              now<d->deadline && now<d->peers_until;
    int pass=bound && !control->frozen && !d->withdrawn && d->grant==1 && now<d->deadline;
    if (drain && (path==PROXY || path==BACKEND)) pass=1;
    u32 phase=(!d || !d->withdrawn)?0:(drain?1:2);
    u32 key=phase*8+direction*4+path;
    struct counts *c=lookup(&trg31_counts,&key);
    if (!c) return BLOCK;
    if (pass) { INC(c->passes); return 1; }
    u64 t=mono_ns();
    __sync_val_compare_and_swap(&c->first_ns,0,t);
    c->last_ns=t; // diagnostic only, concurrent writers may race
#ifdef OBSERVER
    INC(c->simulated);
#else
    INC(c->drops);
#endif
    if (!valid) INC(c->unclassified);
    if ((p.flags&0x12)==0x02) INC(c->syn);
    if (p.content) INC(c->payload);
    return BLOCK;
}
SEC("cgroup_skb/ingress") int trg31_ingress(struct __sk_buff *skb) {return guard(skb,0);}
SEC("cgroup_skb/egress") int trg31_egress(struct __sk_buff *skb) {return guard(skb,1);}
char _license[] SEC("license")="GPL";
