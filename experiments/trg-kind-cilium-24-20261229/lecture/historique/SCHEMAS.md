# Cilium 1.20.6 · Contrat de lecture du pilote historique

[Diagnostic et limites](DIAGNOSTIC.md) · [Version officielle 1.20.6](https://github.com/cilium/cilium/releases/tag/v1.20.6)

Le relevé historique atteste que les quatre lectures ci-dessous ont produit des résultats. Les commandes indiquent le format demandé par `p2_live.observe`. Elles ne constituent pas une nouvelle interrogation du cluster. Le lecteur hors ligne se limite à leurs réponses conservées.

| Lecture historique | Structure effectivement lue | Source officielle versionnée |
|---|---|---|
| `GET /apis/cilium.io/v2/namespaces/{ns}/ciliumendpoints/{pod}` | Objet CEP, `metadata.ownerReferences`, `status.id`, `status.identity.id`, `status.networking.addressing`, `status.networking.node` et `status.state` | [CiliumEndpoint et EndpointStatus](https://github.com/cilium/cilium/blob/v1.20.6/pkg/k8s/apis/cilium.io/v2/types.go#L20-L104) |
| `cilium-dbg policy get -o json` | `revision` entière et `policy` chaîne contenant un tableau JSON. Décoder cette chaîne avant de compter les règles. Cette commande est marquée dépréciée dans cette version. | [Commande](https://github.com/cilium/cilium/blob/v1.20.6/cilium-dbg/cmd/policy_get.go#L13-L32) · [Modèle Policy](https://github.com/cilium/cilium/blob/v1.20.6/api/v1/models/policy.go#L15-L27) |
| `cilium-dbg endpoint get {id} -o json` | Tableau d’un objet, même avec l’ID local unique. Le code reprend l’ID lu sur le CEP. | [Construction du tableau](https://github.com/cilium/cilium/blob/v1.20.6/cilium-dbg/cmd/endpoint_get.go#L27-L54) · [Status](https://github.com/cilium/cilium/blob/v1.20.6/api/v1/models/endpoint_status.go#L18-L53) |
| `hubble observe --from-pod {ns}/{client} --to-pod {ns}/{cible} --protocol tcp --last 4095 -o jsonpb` | Une réponse JSON par ligne. Exiger l’enveloppe `flow` pour les événements utiles et contrôler le temps de l’enveloppe. Le protobuf prévoit aussi des messages de statut ou de perte. | [Options](https://github.com/cilium/cilium/blob/v1.20.6/hubble/cmd/observe/observe.go#L56-L121) · [Filtres](https://github.com/cilium/cilium/blob/v1.20.6/hubble/cmd/observe/flows.go#L425-L451) · [GetFlowsResponse](https://github.com/cilium/cilium/blob/v1.20.6/api/v1/observer/observer.proto#L125-L146) |

## Nom de Pod et identifiants

Le chemin `endpoint[0].status.external-identifiers` est correct. `k8s-pod-name`, `pod-name` et `k8s-namespace` existent dans le [modèle EndpointIdentifiers](https://github.com/cilium/cilium/blob/v1.20.6/api/v1/models/endpoint_identifiers.go#L18-L43) avec `omitempty`. Le [constructeur de l’agent](https://github.com/cilium/cilium/blob/v1.20.6/pkg/endpoint/api.go#L147-L153), [utilisé dans la réponse](https://github.com/cilium/cilium/blob/v1.20.6/pkg/endpoint/api.go#L208-L224), affecte seulement `CniAttachmentID`. C’est la seule clé observée, également présente dans le CEP. Aucune autre clé nommant le Pod ne doit être inventée. L’[identifiant de rattachement CNI](https://github.com/cilium/cilium/blob/v1.20.6/pkg/endpoint/identifiers.go#L60-L75) ne remplace ni l’UID du Pod ni l’UID du CEP.

Dans 2.3, `independent` attendait un nom simple ou qualifié derrière l’une de ces deux clés. Son test suivant aurait utilisé le namespace attendu comme valeur de secours si `k8s-namespace` était absent. Cette valeur par défaut n’apporte aucune preuve positive. Dans `packet`, la valeur de secours pour `pod_uid` vient de l’inventaire et ne prouve pas qu’Hubble a émis cet UID.

Les exemples ci-dessous sont des **extraits de structure pseudonymisés**. Les identifiants numériques sont représentés par des alias textuels. Les champs absents des exemples ne sont pas tous absents des données.

### CEP et agent au prélèvement 3

```json
{
  "cep": {
    "metadata": {
      "name": "cible", "namespace": "NS1", "uid": "C1", "resourceVersion": "R3",
      "ownerReferences": [{"kind":"Pod","name":"cible","uid":"P1"}]
    },
    "status": {
      "id": "E1", "identity": {"id":"I2"}, "state":"ready",
      "external-identifiers": {"cni-attachment-id":"L1"},
      "networking": {"addressing":[{"ipv4":"IP-cible"}],"node":"IP-noeud"}
    }
  },
  "endpoint": [{
    "id": "E1",
    "status": {
      "external-identifiers": {"cni-attachment-id":"L1"},
      "identity": {"id":"I2"}, "state":"ready",
      "networking": {"addressing":[{"ipv4":"IP-cible"}]},
      "policy": {
        "spec": {"policy-revision":2},
        "realized": {"id":"I2","policy-revision":2,"policy-enabled":"both"}
      }
    }
  }]
}
```

L’ID de premier niveau de l’agent et `cep.status.id` identifient l’endpoint sur cet agent. `status.policy.realized.id` correspond à l’identité de sécurité, comme le montre la [construction de la politique réalisée](https://github.com/cilium/cilium/blob/v1.20.6/pkg/endpoint/api.go#L394-L456). `status.policy.realized.policy-revision` est distinct du numéro désiré `status.policy.spec.policy-revision`, de `metadata.resourceVersion`, de `build` et de la révision du proxy. Le mode réalisé décrit les directions en vigueur. L’égalité d’une révision avec celle du dépôt ne suffit pas à valider l’état du plan de données.

### Deux entrées après décodage de la chaîne de politique

Le [traducteur Kubernetes](https://github.com/cilium/cilium/blob/v1.20.6/pkg/k8s/network_policy.go#L234-L275) recopie les [labels d’origine](https://github.com/cilium/cilium/blob/v1.20.6/pkg/k8s/network_policy.go#L36-L54). Sur chacune des entrées, `Labels` contient quatre objets de forme `{"source":"k8s","key":"io.cilium.k8s.policy.uid","value":"NP1"}`. Les suffixes des quatre clés sont `derived-from`, `name`, `namespace` et `uid`. Le sujet est `Subject.matchLabels` avec les clés `k8s:io.kubernetes.pod.namespace` et `k8s:trustgap.io/quarantined`. Extrait du reste de chaque [PolicyEntry](https://github.com/cilium/cilium/blob/v1.20.6/pkg/policy/types/policyentry.go#L42-L88) observé dans le dépôt de révision 2.

```json
[
  {"Tier":200,"Priority":0,"Verdict":0,"Ingress":true,"DefaultDeny":true,"Node":false,"L3":null,"L4":null},
  {"Tier":200,"Priority":0,"Verdict":0,"Ingress":false,"DefaultDeny":true,"Node":false,"L3":null,"L4":null}
]
```

### Flux de rejet

```json
{
  "flow": {
    "uuid":"F1", "time":"T", "node_name":"N1",
    "IP":{"source":"IP-client","destination":"IP-cible"},
    "l4":{"TCP":{"source_port":"port-client","destination_port":8080}},
    "source":{"namespace":"NS1","pod_name":"client","identity":"I-client"},
    "destination":{"namespace":"NS1","pod_name":"cible","ID":"E1","identity":"I2"},
    "traffic_direction":"INGRESS","verdict":"DROPPED",
    "drop_reason_desc":"POLICY_DENIED","drop_reason":133
  },
  "time":"T"
}
```

Le [message Flow](https://github.com/cilium/cilium/blob/v1.20.6/api/v1/flow/flow.proto#L13-L137) distingue les champs `ingress_denied_by` et `egress_denied_by` du motif de rejet. Le [message Endpoint](https://github.com/cilium/cilium/blob/v1.20.6/api/v1/flow/flow.proto#L275-L288) contient le nom du Pod et ne définit aucun champ `pod_uid`. Le [message Policy](https://github.com/cilium/cilium/blob/v1.20.6/api/v1/flow/flow.proto#L520-L529) comporte nom, namespace, labels, révision et type. L’UID d’origine devrait être établi par un label disponible et vérifié ou par une preuve indépendante. Le [motif 133](https://github.com/cilium/cilium/blob/v1.20.6/api/v1/flow/flow.proto#L413-L423) ne désigne aucune NetworkPolicy particulière. L’absence de métadonnées d’attribution sur ces flux ne prouve pas leur indisponibilité générale.
