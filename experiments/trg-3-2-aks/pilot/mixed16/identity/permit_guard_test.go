package main

import "testing"

func TestTRG32PermitPath(t *testing.T) {
	f := fixtureFor("C")
	if !f.g.checkPod(f.p.Spec) {
		t.Fatal("valid test Pod")
	}
	for _, bad := range []string{"wrongkey", "foreign", "write", "subpath", "misplaced"} {
		p := f.p.Spec.DeepCopy()
		a := &p.Containers[0]
		switch bad {
		case "wrongkey":
			a.Env[6].Value = "other"
		case "foreign":
			p.Volumes[2].HostPath.Path += "-other"
		case "write":
			a.VolumeMounts[1].ReadOnly = false
		case "subpath":
			a.VolumeMounts[1].SubPath = "secret"
		case "misplaced":
			a.VolumeMounts[1].MountPath = "/plan"
		}
		if f.g.checkPod(*p) {
			t.Fatal(bad)
		}
	}
}
