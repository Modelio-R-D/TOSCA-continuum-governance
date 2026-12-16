# Politique de sécurité

[English](SECURITY.md)

## Versions suivies

Ce projet n'a pas de version étiquetée. Les corrections de sécurité portent uniquement sur le dernier commit de la branche `main`.

## Signaler une vulnérabilité

Ne publiez pas les détails dans une issue publique.

Utilisez le signalement privé de GitHub : onglet **Security**, puis **Report a vulnerability**.
Si ce bouton est absent, ouvrez une issue demandant un contact privé, sans détail technique.

Indiquez le fichier concerné, le commit, les étapes de reproduction et l'impact.
N'incluez aucune donnée d'une infrastructure privée : utilisez une topologie fictive.

Ce projet vise un accusé de réception sous 14 jours, sans garantie de délai de correction.

## Périmètre

Sont concernés, par exemple :

- exécution de code ou écriture de fichier non voulue à partir d'un fichier de topologie ;
- injection de script dans un rapport HTML généré ;
- injection de séquences de contrôle du terminal dans un rapport texte ;
- fichier de topologie construit pour épuiser la mémoire ou le temps de calcul ;
- secret ou détail sensible d'infrastructure présent dans le dépôt ou son historique.

Un résultat d'audit erroné ou manquant n'est pas une vulnérabilité : ouvrez une issue ordinaire.
Les vulnérabilités de PyYAML, pyvis ou Grid'5000 sont à signaler à leurs propres mainteneurs.

## Utiliser l'outil avec prudence

- Un audit sans résultat CRITICAL ne garantit pas qu'une infrastructure est sûre. Les règles portent surtout sur l'architecture, les ressources et la redondance.
- Les rapports texte affichent les valeurs du fichier de topologie sans les filtrer. Méfiez-vous des fichiers d'origine non fiable.
- Avec `--format html` sans `--output`, le rapport est écrit à côté du fichier d'entrée et remplace tout fichier du même nom.
- Les rapports HTML chargent des polices depuis Google Fonts : leur ouverture envoie une requête à Google.
- Les rapports et les fichiers de topologie peuvent décrire votre infrastructure en détail. Relisez-les avant de les partager.
