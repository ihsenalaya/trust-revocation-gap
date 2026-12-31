// SPDX-License-Identifier: GPL-2.0-only
// Exercise both hooks against the exact object source with the helper fixtures.
static void denied(struct __sk_buff *p) {
    assert(!trg31_ingress(p) && !trg31_egress(p));
}
static void health_checks(void) {
    struct __sk_buff p={.sock=7,.data={
        0x45,0,0,40,0,1,0x40,0,64,6,0,0,127,0,0,1,127,0,0,1,
        0xc3,0x50,0x1f,0x90,0,0,0,0,0,0,0,0,0x50,2}};
    state=(struct lease){.parent=7,.child=7,.version=31,.generation=1};
    ticks=1000;
    limit=0;
    denied(&p);
    limit=ticks+180000000;
    assert(trg31_ingress(&p) && trg31_egress(&p));
    p.data[33]=0x18; p.data[3]=48;
    assert(trg31_ingress(&p) && trg31_egress(&p));
    p.data[20]=0x1f; p.data[21]=0x90; p.data[22]=0xc3; p.data[23]=0x50;
    assert(trg31_ingress(&p) && trg31_egress(&p));
    const u8 offsets[]={0,6,7,9,12,13,14,15,16,17,18,19,20,21,22,23};
    for (unsigned i=0;i<sizeof(offsets);++i) {
        struct __sk_buff v=p;
        v.data[offsets[i]]^=1;
        denied(&v);
    }
    p.data[6]=0x20; denied(&p); p.data[6]=0x40;
    p.data[0]=0x60; denied(&p); p.data[0]=0x45;
    p.data[9]=17; denied(&p); p.data[9]=6;
    p.data[32]=0x40; denied(&p); p.data[32]=0x50;
    p.data[3]=39; denied(&p); p.data[3]=48;
    p.sock=9; denied(&p); p.sock=7;
    missing=1; denied(&p); missing=0;
    state.pending=1; denied(&p); state.pending=0;
    state.generation=0; denied(&p); state.generation=1;
    state.parent=6; denied(&p); state.parent=7;
    state.grant=1; state.deadline=ticks;
    assert(trg31_ingress(&p) && trg31_egress(&p));
    p.data[12]=10; denied(&p); p.data[12]=127;
    limit=ticks+180000001; denied(&p);
    limit=ticks; denied(&p);
    limit=ticks-1; denied(&p);
}
