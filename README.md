# Priora

**🇫🇷 Français** · [🇬🇧 English](#english)

Outil open-source qui transforme les exports de scanners de vulnérabilités (**OpenVAS / Greenbone**, **Nessus / Tenable**, **Qualys**, ou tout autre CSV) en une **liste priorisée de ce qu'il faut corriger en premier**. Chaque CVE est enrichie avec le catalogue **CISA KEV** (exploitation avérée) et les scores **FIRST EPSS** (probabilité d'exploitation), puis classée par une règle simple et explicable : chaque ligne dit pourquoi elle a cette priorité.

Tout tourne en local avec Docker : **aucune donnée de scan ne quitte votre machine**, seuls les flux publics KEV et EPSS sont téléchargés.

> Priora ne scanne pas : il analyse les exports de vos scanners. Les données d'exemple (« Ardoise Logistique ») sont entièrement fictives.

![Écran Résultats](docs/screenshot-results.png)

## Démarrage rapide

Prérequis : [Docker](https://docs.docker.com/get-docker/) avec Compose.

```bash
git clone https://github.com/Nicolas-RENOIR/priora
cd priora
docker compose up
```

Ouvrez <http://localhost:8501> et déposez vos exports. Pas d'export sous la main ? Le lien « Voir un exemple », sous la zone de dépôt, charge un jeu de données fictif.

- Hors ligne : `PRIORA_OFFLINE=1 docker compose up` (cache local, puis copies embarquées de KEV et EPSS).
- Seuils et délais : [`config/policy.yaml`](config/policy.yaml), ou la fenêtre ⚙ Paramètres de l'interface.
- Sans Docker (Python 3.12) : `pip install -e ".[dev]"`, puis `priora ui`.

## Trois écrans

| Écran | Ce que l'outil permet |
|---|---|
| **1 · Importer** | Plusieurs exports à la fois, format reconnu automatiquement, inventaire des hôtes facultatif (criticité de 1 à 3). |
| **2 · Résultats** | Chiffres clés, liste priorisée et filtrable avec la raison de chaque priorité, classement des hôtes, comparaison de deux scans (nouvelles, persistantes, corrigées). |
| **3 · Rapport** | Rapport HTML autonome, lisible hors ligne et imprimable, ou export CSV. Exemple : [`docs/index.html`](docs/index.html). |

![Écran Importer](docs/screenshot-import.png)

<details>
<summary>Détail d'une vulnérabilité et comparaison de deux scans</summary>

![Détail d'une vulnérabilité](docs/screenshot-detail.png)
![Comparaison de deux scans](docs/screenshot-evolution.png)

</details>

## Règle de priorité

Évaluée pour chaque couple (détection, CVE), de la plus urgente à la moins urgente :

| Priorité | Condition | Délai cible |
|---|---|---|
| **Urgente** | La CVE est dans **CISA KEV** | 7 jours |
| **Haute** | CVSS ≥ 7 **et** EPSS ≥ 0,1 · ou sans CVE, sévérité High / Critical | 30 jours |
| **Moyenne** | CVSS ≥ 7 **ou** EPSS ≥ 0,05 · ou sans CVE, sévérité Medium | 90 jours |
| **Faible** | Tout le reste | 180 jours |

- **KEV d'abord** : une CVE du catalogue est exploitée en conditions réelles, c'est le signal le plus fort.
- **CVSS et EPSS ensemble pour « Haute »** : la faille est à la fois grave et probablement exploitée.
- **Les détections sans CVE restent priorisées** (identifiants par défaut, système en fin de vie…), d'après la sévérité du scanner.
- **Un hôte critique** (criticité 3 dans l'inventaire) monte d'un niveau ; une détection prend la priorité de sa pire CVE.

Exemples de raisons affichées : `dans KEV (ajoutée le 2021-12-10), utilisée par des rançongiciels` · `CVSS 9.8 + EPSS 0.43`.

## Formats pris en charge

| Scanner | Formats |
|---|---|
| **OpenVAS / Greenbone** | CSV « Results », rapport XML |
| **Nessus / Tenable** | CSV Nessus Pro / Manager, Tenable Security Center et Tenable VM ; fichier `.nessus` |
| **Qualys VM / VMDR** | CSV « Vulnerabilities », PCI et « Scan Results » ; XML `SCAN` et `ASSET_DATA_REPORT` |
| **Tout autre scanner** | CSV, via une correspondance de colonnes en YAML ([`config/mappings/`](config/mappings/README.md)) |

Les adaptateurs sont testés sur des exports réels publiés par OWASP DefectDojo. Les XML sont lus avec defusedxml (entités et DTD externes refusées). Pour ajouter un scanner : un module décoré par `@register` dans `src/priora/adapters/` est découvert automatiquement (partir de `openvas.py`).

## Ligne de commande

```bash
docker compose run --rm app priora report --samples               # rapport d'exemple -> docs/index.html
docker compose run --rm app priora report imports/scan.csv \
    --inventory imports/inventaire.csv -o reports/rapport.html     # vos exports (imports/ est ignoré par git)
docker compose run --rm app priora update-feeds                   # rafraîchir KEV et EPSS
docker compose run --rm app pytest                                # tests
```

## Confidentialité

- Seuls deux flux publics sont téléchargés, par une requête GET sans paramètre : le catalogue CISA KEV et le fichier EPSS quotidien de FIRST. Cache de 24 h, puis repli sur les copies embarquées de `data/snapshots/`.
- Le NVD est optionnel et désactivé par défaut.
- Télémétrie Streamlit désactivée ; le port n'est exposé que sur `127.0.0.1`.

## Stack et structure

Python 3.12 · pandas · pydantic · Streamlit · Jinja2 · Docker.

```
src/priora/
  adapters/    un module par scanner (openvas, nessus, qualys, mapped_csv), découverte automatique
  enrich/      flux KEV et EPSS (cache, téléchargement, repli hors ligne)
  scoring/     règle de priorité et raison, inventaire, comparaison de scans
  report/      rapport HTML (Jinja2) et CSV
  ui/          application Streamlit, un module par écran
  cli.py       priora report | import | update-feeds | ui
config/        policy.yaml, sources.yaml, mappings/
data/          jeu d'exemple fictif, copies embarquées de KEV et EPSS
tests/         pytest, sans accès réseau
```

## Limites

- Le classement dépend de la qualité des scans importés (faux positifs et faux négatifs compris).
- L'EPSS estime une probabilité d'exploitation à 30 jours, pas un risque métier ; l'absence d'une CVE dans KEV ne prouve pas qu'elle n'est pas exploitée.
- Hôtes identifiés par leur adresse IP ; criticité saisie à la main dans un CSV, sans intégration CMDB.
- Comparaison limitée à deux ensembles de scans, sans historique long terme.
- Le CSV « Scan Results » de Qualys n'est testé que sur un exemple construit, faute d'export réel publiable.

## Licence

[MIT](LICENSE). Données : [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) et [FIRST EPSS](https://www.first.org/epss) (Jacobs, Romanosky, Edwards, Roytman, Adjerid (2021), *Exploit Prediction Scoring System*, Digital Threats: Research and Practice, 2(3)). Fixtures de tests : [OWASP DefectDojo](https://github.com/DefectDojo/django-DefectDojo), BSD 3-Clause ([texte de la licence](tests/fixtures/LICENSE-DefectDojo.txt)).

---

<a id="english"></a>

# Priora (English)

An open-source tool that turns vulnerability-scanner exports (**OpenVAS / Greenbone**, **Nessus / Tenable**, **Qualys**, or any other CSV) into a **prioritized list of what to fix first**. Each CVE is enriched with the **CISA KEV** catalog (known exploitation) and **FIRST EPSS** scores (exploitation probability), then ranked by a simple, explainable rule: every row says why it got its priority.

Everything runs locally with Docker: **no scan data ever leaves your machine**; only the public KEV and EPSS feeds are downloaded.

> Priora does not scan: it analyzes your scanners' exports. The sample data ("Ardoise Logistique") is entirely fictional. The interface is in French.

## Quick start

Requires [Docker](https://docs.docker.com/get-docker/) with Compose.

```bash
git clone https://github.com/Nicolas-RENOIR/priora
cd priora
docker compose up
```

Open <http://localhost:8501> and drop your exports. No export at hand? The « Voir un exemple » link under the drop zone loads a fictional dataset.

- Offline: `PRIORA_OFFLINE=1 docker compose up` (local cache, then the bundled KEV and EPSS snapshots).
- Thresholds and deadlines: [`config/policy.yaml`](config/policy.yaml), or the ⚙ Paramètres dialog in the UI.
- Without Docker (Python 3.12): `pip install -e ".[dev]"`, then `priora ui`.

## What it covers

1. **Import**: several exports at once, format detected automatically, optional host inventory (criticality 1 to 3).
2. **Results**: key figures, a filterable prioritized list with the reason for each priority, host ranking, and a comparison of two scans (new, persistent, fixed).
3. **Report**: a self-contained HTML report that works offline and prints cleanly, or a CSV export. Sample: [`docs/index.html`](docs/index.html).

## Priority rule

| Priority | Condition | Target |
|---|---|---|
| **Urgent** | The CVE is in **CISA KEV** | 7 days |
| **High** | CVSS ≥ 7 **and** EPSS ≥ 0.1 · or no CVE, High / Critical severity | 30 days |
| **Medium** | CVSS ≥ 7 **or** EPSS ≥ 0.05 · or no CVE, Medium severity | 90 days |
| **Low** | Everything else | 180 days |

Findings without a CVE (default credentials, end-of-life systems…) are kept and ranked by scanner severity. A critical host (criticality 3) is raised one level, and a finding takes the priority of its worst CVE.

## Supported formats

| Scanner | Formats |
|---|---|
| **OpenVAS / Greenbone** | "Results" CSV, XML report |
| **Nessus / Tenable** | Nessus Pro / Manager, Tenable Security Center and Tenable VM CSV; `.nessus` file |
| **Qualys VM / VMDR** | "Vulnerabilities", PCI and "Scan Results" CSV; `SCAN` and `ASSET_DATA_REPORT` XML |
| **Any other scanner** | CSV, through a YAML column mapping ([`config/mappings/`](config/mappings/README.md)) |

Adapters are tested against real exports published by OWASP DefectDojo. XML is parsed with defusedxml (entities and external DTDs refused).

## Privacy

Only two public feeds are downloaded, with a plain GET request: the CISA KEV catalog and FIRST's daily EPSS file. The NVD is optional and off by default. Streamlit telemetry is disabled and the port is bound to `127.0.0.1` only.

## Stack

Python 3.12 · pandas · pydantic · Streamlit · Jinja2 · Docker. Command line: `priora report | import | update-feeds | ui` (see the French section above).

## License

[MIT](LICENSE). Data: [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and [FIRST EPSS](https://www.first.org/epss). Test fixtures: [OWASP DefectDojo](https://github.com/DefectDojo/django-DefectDojo), BSD 3-Clause ([license text](tests/fixtures/LICENSE-DefectDojo.txt)).
