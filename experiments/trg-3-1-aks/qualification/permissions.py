# SPDX-License-Identifier: Apache-2.0
"""Input to a separate authorization review. Does not grant any permission."""
import argparse
import json

PREFIX = "Microsoft.ContainerService/managedClusters/"
RB = "rbac.authorization.k8s.io/"
ST = "storage.k8s.io/"
READ = (
    "namespaces", "nodes", "persistentvolumes", "persistentvolumeclaims", "pods",
    "replicationcontrollers", "apps/deployments", "apps/statefulsets", "apps/replicasets",
    "apps/daemonsets", "batch/jobs", "batch/cronjobs", ST+"storageclasses", ST+"csidrivers",
    RB+"clusterroles", RB+"clusterrolebindings",
)
MORE_READ = ("serviceaccounts", RB+"roles", RB+"rolebindings")
CREATE = ("namespaces", "serviceaccounts", "pods", "persistentvolumeclaims", ST+"storageclasses",
          RB+"roles", RB+"rolebindings", RB+"clusterroles", RB+"clusterrolebindings")
REMOVE = (RB+"rolebindings", RB+"clusterrolebindings")
LOCAL = {"serviceaccounts", "pods", "persistentvolumeclaims", RB+"roles", RB+"rolebindings"}


def actions(names, verb):
    return [PREFIX + name + "/" + verb for name in names]


def required():
    return dict(actions=[PREFIX + v for v in ("read", "runcommand/action", "commandResults/read")],
                read=actions(READ, "read"),
                additional=actions(MORE_READ, "read") + actions(CREATE, "write") + actions(REMOVE, "delete"))


def scopes():
    # Keep inventory at cluster scope. Only rights added for namespaced
    # resources belong under the dedicated child scope during qualification.
    values = required()
    groups = ((MORE_READ, "read"), (CREATE, "write"), (REMOVE, "delete"))
    local = [PREFIX + name + "/" + verb for names, verb in groups for name in names if name in LOCAL]
    values["additional"] = [s for s in values["additional"] if s not in local]
    values.update(namespace="trg-aks-system", namespace_additional=local)
    return values


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("--scopes", action="store_true")
    print(json.dumps(scopes() if cli.parse_args().scopes else required(), sort_keys=True))
