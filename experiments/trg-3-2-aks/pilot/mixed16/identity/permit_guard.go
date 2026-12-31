// SPDX-License-Identifier: Apache-2.0
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	v "k8s.io/api/core/v1"
	"reflect"
)

// Extract exactly the new read-only channel and the pinned public key. All
// prior checks still run on the other fields, including every old mount.
func (g *guard) checkPod(s v.PodSpec) bool {
	if g.mode != "C" {
		return g.checkBase(s)
	}
	key, e := base64.StdEncoding.Strict().DecodeString(g.agentPublic)
	if e != nil || len(key) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(key) != g.agentPublic ||
		len(s.Containers) != 1 || len(s.Volumes) != 3 || len(s.Containers[0].VolumeMounts) != 2 || len(s.Containers[0].Env) != 7 {
		return false
	}
	typ := v.HostPathDirectoryOrCreate
	vol := v.Volume{Name: "auth", VolumeSource: v.VolumeSource{HostPath: &v.HostPathVolumeSource{Path: g.gateSource + "-auth", Type: &typ}}}
	mount := v.VolumeMount{Name: "auth", ReadOnly: true, MountPath: "/app-auth"}
	env := v.EnvVar{Name: "TRG32_AGENT_PUBLIC", Value: g.agentPublic}
	p := s.DeepCopy()
	p.Volumes = nil
	a := &p.Containers[0]
	a.VolumeMounts = nil
	a.Env = nil
	for _, x := range s.Volumes {
		if !reflect.DeepEqual(x, vol) {
			p.Volumes = append(p.Volumes, x)
		}
	}
	for _, x := range s.Containers[0].VolumeMounts {
		if !reflect.DeepEqual(x, mount) {
			a.VolumeMounts = append(a.VolumeMounts, x)
		}
	}
	for _, x := range s.Containers[0].Env {
		if !reflect.DeepEqual(x, env) {
			a.Env = append(a.Env, x)
		}
	}
	return g.checkBase(*p)
}
