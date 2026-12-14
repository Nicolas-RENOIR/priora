# Correspondances « CSV mappé »

L'adaptateur **CSV mappé** importe l'export CSV de n'importe quel scanner
sans écrire de code : un fichier YAML décrit quelle colonne de votre export
correspond à quel champ du modèle commun de Priora.

## Utilisation

- **Dans l'interface** (écran Importer, « Détails » du fichier) : choisissez le format
  « CSV mappé », puis une correspondance de ce dossier, ou déposez votre
  fichier YAML.
- **Reconnaissance automatique** : déposez le YAML dans `config/mappings/`
  et renseignez `detect.required_columns`. Les fichiers qui contiennent ces
  colonnes sont alors reconnus à l'import, comme un export OpenVAS.
- **En ligne de commande** : avec le YAML dans `config/mappings/`, lancez
  `priora report mon_export.csv` (ou `--adapter mapped_csv`).

## Champs

| Champ | Obligatoire | Contenu attendu |
|---|---|---|
| `host` | oui | Adresse IP (ou nom) de l'hôte |
| `title` | oui | Intitulé de la vulnérabilité |
| `cve` | non | Une ou plusieurs CVE, avec n'importe quel séparateur (`,` `;` espace) |
| `cvss` | non | Score de 0 à 10 : « 7.5 », « 7,5 » ou « 7.5 (AV:N/…) » |
| `severity` | non | Sévérité du scanner, utilisée pour les détections **sans CVE** |
| `port`, `protocol` | non | Vide = détection au niveau de l'hôte |
| `date` | non | Date de détection ; sans colonne, c'est la date d'import qui est utilisée |
| `hostname`, `finding_id`, `solution` | non | Affichage et traçabilité |
| `scan_id`, `detection_id` | non | Sinon `<name>:<fichier>` et une empreinte calculée |

## Options

| Option | Effet |
|---|---|
| `date_format` | Format `strptime`, par exemple `"%d/%m/%Y %H:%M"`. Vide = ISO 8601, puis détection souple |
| `dayfirst` | Pour la détection souple : `03/04` = 3 avril (`true`) |
| `severity_map` | Traduit vos valeurs (`"4": High`, `Élevé: High`…) en High/Medium/Low/Critical |
| `exclude_severities` | Valeurs à ignorer, par exemple `[Info]` (comme les lignes « Log » d'OpenVAS) |
| `cve_from_title` | Cherche des CVE dans le titre quand la colonne CVE est vide (`true` par défaut) |

Le séparateur (`,` ou `;`), le BOM UTF-8 et les champs entre guillemets sur
plusieurs lignes sont gérés automatiquement.

## Exemple complet

[`exemple_autre_scanner.yaml`](exemple_autre_scanner.yaml) décrit l'export
du scanner fictif « Sonde » utilisé dans
[`data/samples/autre_scanner_ardoise_2026-11-20.csv`](../../data/samples/autre_scanner_ardoise_2026-11-20.csv) :

```text
Asset;DNS Name;Port;Proto;Plugin ID;Vulnerability;CVE;CVSS v3;Risk;Last Seen;Remediation
198.51.100.6;ard-dc-02…;445;tcp;SND-3300;Netlogon Elevation of Privilege;CVE-2020-1472;10.0 (AV:N/…);Critique;20/11/2026 09:36;…
```

```yaml
name: sonde
label: "Sonde (exemple de CSV mappé)"
detect:
  required_columns: ["Asset", "Vulnerability", "Risk", "Plugin ID"]
columns:
  host: "Asset"
  title: "Vulnerability"
  cve: "CVE"
  cvss: "CVSS v3"
  severity: "Risk"
  port: "Port"
  protocol: "Proto"
  date: "Last Seen"
  hostname: "DNS Name"
  finding_id: "Plugin ID"
  solution: "Remediation"
options:
  date_format: "%d/%m/%Y %H:%M"
  severity_map: { Critique: Critical, Élevé: High, Moyen: Medium, Faible: Low }
  exclude_severities: [Info]
```

Une même CVE remontée par OpenVAS et par « Sonde » sur le même hôte est
fusionnée en une ligne dont la colonne *Scanners* indique `openvas, sonde`.
