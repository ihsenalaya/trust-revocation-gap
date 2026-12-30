"""Run in the existing ACR disposable module, after the audited P14fix patch."""
from pathlib import Path
import sys
import shutil

sys.path.insert(0, "/controller32")
import overlay

if Path.cwd() != Path("/parent/operator"):
    raise ValueError("isolated module required")
effect = Path("internal/controller/trg31_effects.go")
if effect.read_text().count("c.afterScale31(ctx, f, &observed)") != 1:
    raise ValueError("missing ReplicaSet barrier")
Path(".private-stage").touch(exist_ok=False)
sys.argv[1:] = ["stage"]
overlay.stage()
# The original Go unit fixture creates an already-idle Deployment at generation
# one. The fake Kubernetes API has no Deployment controller to reflect it. Set
# only the fixture's initial observedGeneration. TestP14Fence independently
# exercises lag, inconsistent ownership and unobserved ReplicaSets.
overlay.replace(Path("internal/controller/trg31_test.go"), [
    ('d := &apps.Deployment{ObjectMeta:', 'd := &apps.Deployment{Status: apps.DeploymentStatus{ObservedGeneration:1}, ObjectMeta:')])
overlay.replace(Path("internal/controller/state32.go"),
                [('os.ReadFile("/trg32-decision/seed")', "readP14Seed32()")])
# The HC module may contain legacy inventory wiring. This image accepts only
# the single assessment, with no transfer to the multitrust scheduler.
overlay.replace(Path("internal/controller/trg31.go"), [
    ('return setupMany(mgr, mode, workers, path)',
     'return errors.New("P14 requires one workload, plan rejected: "+path)')])
shutil.copyfile("/extension/seed32.go", "internal/controller/seed32.go")

