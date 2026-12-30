# HC · relecture du reçu avant démarrage

À 12 h 46 UTC le runbook initial a refusé le reçu h31/result.json au contrôle pair_encoding. Les deux lectures Blob avaient la même empreinte binaire que le reçu épinglé, puis le tri lexicographique des clés après décodage produisait une autre représentation. Le runbook de reprise b a reproduit la différence et obtenu l'identité octet à octet en conservant l'ordre des clés (wire_order, same_order vrai).

Ce correctif vérifie l'empreinte des octets originaux sur les deux comptes et compare les champs après décodage avec rejet des clés dupliquées. Les calculs de filiation du plan restent canoniques. Voir le [reçu avant démarrage](prestart.json) et le [programme initial](../hc/session.py). Le préfixe de preuve, les fenêtres, le collecteur, les deux images et les protections temporelles restent identiques. La reprise utilise exclusivement une garde active déjà armée, un cluster à l'arrêt, aucune ouverture d'essai et le contenu du premier runbook vérifié. Aucun de ces deux démarrages du script ne compte comme expérience.

Opération de lecture autorisée `./hc2/status.ps1`. La reprise initiale est à usage unique et ne doit pas être rejouée. Les vérifications des bras restent réalisées par le [lecteur indépendant](../hc/independent.py).
