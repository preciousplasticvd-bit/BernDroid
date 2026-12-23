# Éditions de BernDroid

Statut : **décidé par user le 2026-12-19** (voir « Décisions » en bas). Rien n'est bloqué dans le code,
sauf l'envoi automatique à Droidwatch, déjà grisé en édition community (« réservé aux abonnés »).

## Principe

Le code de BernDroid est sous licence Apache-2.0 : n'importe qui peut le lire, le modifier et le
redistribuer. Un abonnement ne peut donc pas « verrouiller » une fonction du dépôt ouvert. Ce qu'un
abonnement peut vendre, c'est :

1. **Du service** : des analyses en ligne (Droidwatch), des listes d'empreintes tenues à jour, de l'aide.
2. **Du temps** : l'accès anticipé aux étapes nouvelles avant qu'elles rejoignent l'édition community.
3. **Du confort** : une image Raspberry Pi prête à l'emploi (prévue, étape D10 : elle n'existe pas encore), des modèles de rapports, des procédures pour les
   ateliers.

La sécurité ne fait jamais partie de l'offre payante : les protections du moteur (`SECURITY_MODEL.md`)
sont les mêmes dans toutes les éditions.

## Répartition

| | Community (gratuit) | Supporter | Pro / atelier |
|---|---|---|---|
| Détection, identification, journal d'audit (D1) | oui | oui | oui |
| Registre, niveaux GOD / ULTRA (D2) | oui | oui | oui |
| Diagnostics et rapports (D3) | oui | oui | oui |
| Apps, fichiers, bloatware (D4) | oui | oui | oui |
| Écran et interface web (D5) | oui | oui | oui |
| Collecte anti-virus et mode manuel Droidwatch (D6.5) | oui | oui | oui |
| Firmware et flash officiel (D6) | oui | oui | oui |
| Labo réseau (`net-dest`, `net-lab`) | oui | oui | oui |
| Envoi automatique à Droidwatch, listes d'empreintes à jour | — | oui | oui |
| Paquet .deb (Debian 13 / MX Linux 25) | oui | oui | oui |
| Image Raspberry Pi (**prévue**, D10, pas encore disponible) | — | prévu | prévu |
| Outils d'atelier : appareils `client`, consentement écrit, rapports, lots multi-appareils (**prévus**, D8), dans le dépôt ouvert | oui | oui | oui |
| Accompagnement pour un atelier : mise en place, modèles de rapports à ton nom | — | — | oui |
| Aide par une vraie personne | communauté | prioritaire | prioritaire, en direct |

## Décisions (user, 2026-12-19)

1. **D6 (firmware, flash) et le labo réseau : gratuits dès maintenant**, dans l'édition community.
2. **Les outils d'atelier (`client`) restent dans le dépôt ouvert**, sous Apache-2.0 comme le reste. L'offre Pro
   vend l'accompagnement et le service, pas le code.
3. **Le paquet .deb est offert à tout le monde** (modifié le 2026-12-22). L'image Raspberry Pi, prévue
   mais pas encore faite, sera réservée aux abonnés. L'installation depuis les sources (`pip install -e`) reste libre et documentée dans le README.
