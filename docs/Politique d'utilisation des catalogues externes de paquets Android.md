# BernDroid — Politique d'utilisation des catalogues externes de paquets Android

**Objet :** Séparation des composants logiciels et des ressources de données tierces.

BernDroid utilise des catalogues externes de paquets Android afin de fournir des informations sur les applications préinstallées, leur classification de risque et les possibilités de maintenance des appareils.

Les sources actuellement utilisées sont :

1. **android-debloat-list**, publié par MuntashirAkon, sous licence AGPL-3.0.

2. **UIBloatwareRegistry**, publié par PixelCode01, sous licence MIT.

## Architecture et séparation des composants

Ces catalogues constituent des ressources de données externes. Ils ne sont pas intégrés au code source du moteur principal de BernDroid.

Leur acquisition est déclenchée par l'utilisateur au moyen de la commande `berndroid debloat-update`.

Les données sont obtenues depuis les dépôts officiels de leurs auteurs respectifs, puis stockées localement pour leur utilisation.

BernDroid ne modifie pas les fichiers originaux. Leur lecture, leur normalisation et leur fusion sont effectuées par des composants indépendants du moteur principal.

## Respect des licences

BernDroid conserve les informations de provenance, les références aux auteurs, les licences applicables et les notices requises.

Les ressources AGPL-3.0 restent soumises à leur licence respective. Leur utilisation ne constitue pas, à elle seule, une déclaration selon laquelle le code source indépendant de BernDroid serait soumis à l'AGPL-3.0.

Les ressources MIT sont utilisées conformément aux conditions de leur licence, notamment en matière de conservation des notices de copyright et de permission.

## Distribution commerciale

BernDroid est conçu pour pouvoir être distribué commercialement indépendamment des catalogues externes.

La distribution du logiciel principal ne suppose pas l'inclusion des catalogues dans son installateur.

Les utilisateurs peuvent obtenir les ressources externes séparément, depuis leurs sources respectives.

Toute distribution éventuelle de copies de ces ressources demeure assujettie aux conditions de leurs licences respectives.

## Indépendance et évolutivité

L'architecture permet de remplacer, désactiver ou ajouter des catalogues sans modifier le moteur principal de BernDroid.

Cette séparation vise à préserver l'indépendance technique et juridique du logiciel tout en permettant l'utilisation de ressources communautaires externes.

**Note :** Cette politique décrit l'architecture et les intentions de conformité du projet. Elle ne constitue pas une garantie juridique ni un avis juridique professionnel.

