# Contrôle de connectivité AKS du 30 décembre 2026

Le contrôle initial reste inconclusif au démarrage côté client. Les deux archives sont conservées en privé. La répétition instrumentale distincte [à attente fixe de 15 s](WARM.md) a produit 15 échos autorisés sur 15, confirmés par les serveurs, et 18 expirations attendues sur 18. Pour les deux clients sous restriction, les six connexions TCP vers le service de métadonnées ont expiré sans envoyer de requête applicative. Les six vers le port témoin interdit et les six vers le service de l'autre namespace ont également expiré. Les cinq identités et les huit politiques ont été relues. La commande de contrôle initiale et celle à attente fixe sont différentes. L'écart ne désigne pas le composant responsable.

La sonde utilise une image de test inoffensive pour les cinq Pods. Le nom de couleur identifie un rôle de sonde. Aucun contrôleur ingress-nginx historique n'a été exécuté dans cette validation. Le contrôle n'établit ni l'absence de toute autre route vers l'hôte, ni une décision de Kyverno, ni une application eBPF. Aucun essai compté dans les 88.

Les deux copies du contrôle avec attente ont été relues avec le même SHA-256 `58f6a779b08ad2d0b8f04bf612bdea71f7000a6d5e9f3c34721c466e2e5c78be`. Les cinq Pods ont ensuite été retirés sous précondition d'identité. Le [rejeu public](bg31-261230-01-warm-anon.json) recalcule les flux et les politiques depuis les observations expurgées. Le [rejeu privé](bg31-261230-01-warm-verdict.json) comporte en plus le contrôle de l'identité des Pods et la somme de contrôle du relevé privé.

```sh
python3 -I -B warm.py audit --run bg31-261230-01 < bg31-261230-01-warm-control.json | diff -u bg31-261230-01-warm-anon.json -
```
