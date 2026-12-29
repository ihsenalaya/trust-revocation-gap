//go:build ignore

// Native execution of the very same C branches, substituting only helper functions.
#include <assert.h>
#include <string.h>
#include "guard.c"
struct __sk_buff {u8 data[64];u64 sock;};
static struct lease state;
static struct counts stats[2];
static u64 ticks;
static int missing;
static void *fake_lookup(void *m,const void *k) {
    u32 key=*(const u32*)k;
    if (m==&trg31_counts) {assert(key<2); return &stats[key];}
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
int main(void){
    lookup=fake_lookup;boot_ns=time_mock;socket_cgroup=socket_mock;header=read_header;
    struct __sk_buff p={.sock=7};
    p.data[0]=0x45;p.data[3]=40;p.data[9]=6;p.data[32]=0x50;p.data[33]=2;
    missing=1;
    assert(trg31_ingress(&p)==0 && stats[0].syn==1);
    missing=0;
    state=(struct lease){.parent=6,.child=7,.version=31,.grant=1,.deadline=100,.generation=1};
    ticks=99;
    assert(trg31_ingress(&p)==1 && trg31_egress(&p)==1);
    p.sock=8;
    assert(trg31_egress(&p)==0 && stats[1].syn==1);
    p.sock=7;
    p.data[33]=0x18;p.data[3]=48;
    assert(trg31_ingress(&p)==1);
    ticks=100; // same socket, no further transition
    assert(trg31_ingress(&p)==0 && stats[0].payload==1);
    state.deadline=200;
    assert(trg31_egress(&p)==1);
    state.grant=0;
    assert(trg31_egress(&p)==0 && stats[1].payload==1);
    p.data[0]=0x60;
    assert(trg31_ingress(&p)==0 && stats[0].unclassified==1);
    assert(stats[0].passes==2 && stats[1].passes==2);
    return 0;
}
