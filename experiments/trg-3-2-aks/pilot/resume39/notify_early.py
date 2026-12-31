"""Separate use of a verified active link from persistence of its AFTER report.

Apply to the already formatted 391 agent. No change to a map update, durable
decision, access check, journal, report or packet filter. The route notice is
signed only after readback and cannot release traffic. For the final grant the
deferred report runs even on a failed notification.
"""
from pathlib import Path
import hashlib

p = Path('native.go')
if Path.cwd().name!='isolated' or 'resume39' not in Path.cwd().parts:
    raise ValueError('use a disposable build')
src = p.read_text()
if hashlib.sha256(src.encode()).hexdigest() != 'd03283c00bbc35acdfa30fe4174fa1e2b381f9dc9d29f316862f5207cb564644':
    raise ValueError('391 agent changed')
old = '''		must(store.Put(rec, os.Stdout))
		var raw fence32.Record
		must(json.Unmarshal([]byte(r.Record), &raw))
		checkRV(raw.Binding.AssessmentUID == b.Assessment && raw.Binding.WorkloadUID == dep)
		hint39.activation(active, hi, fence32.SHA(r.Record))'''
new = '''		if active.Grant == 1 && hint39.denied != 0 {
			// Authorization is already active. Advertise the verified route
			// without waiting for the receipt's two durable writes.
			func() {
				defer func() { must(store.Put(rec, os.Stdout)) }()
				var raw fence32.Record
				must(json.Unmarshal([]byte(r.Record), &raw))
				checkRV(raw.Binding.AssessmentUID == b.Assessment && raw.Binding.WorkloadUID == dep)
				hint39.activation(active, hi, fence32.SHA(r.Record))
			}()
		} else {
''' + '\n'.join('\t'+line for line in old.splitlines()) + '''
		}'''
if src.count(old) != 1:
    raise ValueError('391 activation missing')
p.write_text(src.replace(old,new))
