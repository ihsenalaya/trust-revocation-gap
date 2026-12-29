//go:build ignore
#include <assert.h>
#include <string.h>
#include "guard.c"
struct __sk_buff {u8 data[64];u64 sock;};
static struct lease state;
static struct counts stats[24];
static u64 ticks;
static int missing;
static void *fake_lookup(void *m,const void *k) {
    u32 key=*(const u32*)k;
    if (m==&trg31_counts) {assert(key<24); return &stats[key];}
    assert(m==&trg31_lease && key==0);
    return missing?0:&state;
}
static u64 time_mock(void){return ticks;}
static u64 socket_mock(struct __sk_buff *skb){return skb->sock;}
static long read_header(struct __sk_buff *skb,u32 start,void *dst,u32 len,u32 origin){
    assert(origin==1);
    if(start+len>64)return -1;
    memcpy(dst,&skb->data[start],len);
    return 0;
}
static struct __sk_buff tcp(u8 a, u8 b,u32 src,u32 dst,u8 flags){
 struct __sk_buff p={.sock=7};
 p.data[0]=0x45;p.data[3]=48;p.data[9]=6;p.data[32]=0x50;p.data[33]=flags;
 p.data[15]=a;p.data[19]=b;
 p.data[20]=src>>8;p.data[21]=src&255;p.data[22]=dst>>8;p.data[23]=dst&255;
 return p;
}
int main(void){
    lookup=fake_lookup;boot_ns=time_mock;mono_ns=time_mock;socket_cgroup=socket_mock;header=read_header;
    struct __sk_buff hook=tcp(4,1,34567,8443,0x18);
    struct __sk_buff reply=tcp(1,4,8443,34567,0x18);
    struct __sk_buff proxy=tcp(2,1,41001,443,2);
    struct __sk_buff ok=tcp(1,2,443,41001,0x12);
    struct __sk_buff back=tcp(1,3,42002,8080,2);
    struct __sk_buff data=tcp(3,1,8080,42002,0x18);
    struct __sk_buff other=tcp(4,1,33000,443,0x18);
    missing=1;
    assert(trg31_ingress(&hook)==BLOCK);
    missing=0;
    state=(struct lease){.parent=6,.child=7,.version=3102,.grant=1,.deadline=100,.generation=1,.blue=1,.proxy=2,.backend=3,.peers_until=95};
    ticks=77;
    assert(trg31_ingress(&hook)==1 && trg31_egress(&reply)==1);
    state.grant=2;state.withdrawn=1;
    assert(trg31_ingress(&hook)==BLOCK && trg31_egress(&reply)==BLOCK);
    ticks=78;
    hook.data[33]=2;
    assert(trg31_ingress(&hook)==BLOCK);
    assert(stats[9].first_ns==77 && stats[9].syn==1 && stats[9].payload==2);
#ifdef OBSERVER
    assert(stats[9].simulated==2 && !stats[9].drops);
#else
    assert(stats[9].drops==2 && !stats[9].simulated);
#endif
    assert(trg31_ingress(&proxy)==1 && trg31_egress(&ok)==1);
    assert(trg31_ingress(&data)==1 && trg31_egress(&back)==1);
    assert(trg31_ingress(&other)==BLOCK);
    data.data[33]=2;
    assert(trg31_ingress(&data)==BLOCK);
    ok.data[33]=2;
    assert(trg31_egress(&ok)==BLOCK);
    proxy.sock=8;
    assert(trg31_ingress(&proxy)==BLOCK);
    proxy.sock=7;
    proxy.data[6]=0x20;
    assert(trg31_ingress(&proxy)==BLOCK);
    proxy.data[6]=0;
    ticks=95;
    assert(trg31_ingress(&proxy)==BLOCK);
    state.peers_until=200;
    assert(stats[0].frozen==1 && trg31_ingress(&proxy)==BLOCK);
    ticks=100;
    assert(trg31_ingress(&proxy)==BLOCK);
    assert(trg31_egress(&back)==BLOCK);
    state.grant=0;
    assert(trg31_ingress(&hook)==BLOCK && stats[17].first_ns==100);
    state.grant=1;state.deadline=300;
    assert(trg31_ingress(&hook)==BLOCK);
    return 0;
}
