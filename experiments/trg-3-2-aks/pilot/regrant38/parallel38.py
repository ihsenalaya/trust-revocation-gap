"""Join the two native batches also on a signed transition out of denial."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from stage import edit


edit('native.go', ('ctx, pods, e := s.select36(ctx, hint != 0 && current.Grant == 1)',
     '''if current.Generation != 0 && current.Grant == 0 && current.Pending == 0 {
            ctx = context.WithValue(ctx, recheck38{}, true)
        }
        ctx, pods, e := s.select36(ctx, hint != 0 && current.Grant == 1)'''))

edit('parallel.go',
     ('// Scope this path to a withdrawal already authenticated by service.notice.',
      '''type recheck38 struct{}
// Authentication by service.notice must precede any use of this path.'''),
     ('return a.decision(ctx)', '''if record.State == "TRUSTED" && ctx.Value(recheck38{}) == true {
            return a.consistent38(ctx,a.read32,"TRUSTED")
        }
        return a.decision(ctx)'''),
     ('func (a *api) withdraw34(ctx context.Context, get getter34) (assessment, response, error) {',
      '''func (a *api) withdraw34(ctx context.Context, get getter34) (assessment, response, error) {
        return a.consistent38(ctx, get, "REVOKED")
    }

    // No reads straddle the barriers. The second version-matched pair,
    // the closing journal read and every gate on the map write still apply.
    func (a *api) consistent38(ctx context.Context, get getter34, state string) (assessment, response, error) {'''),
     ('m.Data["state"] != "REVOKED"', 'm.Data["state"] != state'))

test = Path("parallel_test.go").read_text().split("func TestWithdraw34", 1)[1]
test = test.replace('"REVOKED"', '"_swap_"').replace('"TRUSTED"', '"REVOKED"').replace('"_swap_"', '"TRUSTED"')
test = test.replace('a.withdraw34(ctx, read)', 'a.consistent38(ctx, read,"TRUSTED")')
if 'a.consistent38(ctx' not in test:
    raise ValueError('test projection')
with Path("parallel_test.go").open('a') as f:
    f.write('\nfunc TestGrant38'+test)
