    if not r['completed']:
        STAGE='initial'
        need(out['sha']=='c77b09e6cfd955ba8f35790a53ce19a877703dbe34c1e97f59116b566634ec8a' and not r['attempted'] and r['error']=='initial_state')
        initial=decisions.group(marks,initial=True)
        a,b=entries('transition')
        need(len(initial)==1 and initial[0]==a and a['state']=='TRUSTED')
        p,=entries('publication')
        record=p['statement']
        verified=signature(p["key"],record['signature_b64'],base64.b64decode(record['payload_b64'],validate=True))
        need(verified)
        rejected=[]
        for fld in ['assessmentRV','workloadUID','assessmentUID','state','generation','image','mono_after_ns']:
            invalid=decode(json.dumps(marks))
            d=[x['item'] for x in invalid if x['label']=='transition'][1]
            d[fld]=d[fld]+'x' if isinstance(d[fld],str) else d[fld]+999999999999
            try:decisions.group(invalid,initial=True)
            except decisions.Invalid:rejected.append(fld)
        need(len(rejected)==7)
        out.update(original='INCONCLUSIVE',qualification=False,signature=verified,raw=2,groups=1,
                   delta_ns=[b['mono_before_ns']-a['mono_after_ns'],b['mono_after_ns']-a['mono_before_ns']],rejected=rejected)
        return out
