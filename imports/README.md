# imports/

Déposez ici vos exports de scanners pour les traiter en ligne de commande :

    docker compose run --rm app priora report imports/mon_scan.csv --inventory imports/inventaire.csv -o reports/rapport.html

Le contenu de ce dossier est ignoré par git (seul ce fichier est versionné) :
vos vrais scans ne doivent jamais être commités.
