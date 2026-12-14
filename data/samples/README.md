# Données d'exemple (FICTIVES)

Jeu de démonstration pour l'organisation imaginaire **Ardoise Logistique**.
Tout est inventé, sauf les identifiants CVE, qui sont réels pour que
l'enrichissement KEV / EPSS ait du sens.

| Fichier | Contenu |
|---|---|
| `openvas_ardoise_2026-10-14.csv` | Scan OpenVAS n°1 (format d'export « ancien », horodatage `Z`) |
| `openvas_ardoise_2026-11-18.csv` | Scan OpenVAS n°2 (format récent : QoD, colonnes EPSS, horodatage `+01:00`) |
| `inventaire_ardoise.csv` | Inventaire : `host, role, criticality` (1 à 3) |

Caractéristiques utiles aux tests et à la démo :

- 21 hôtes en `192.0.2.0/24` et `198.51.100.0/24` (plages de documentation, RFC 5737),
  noms en `*.ardoise.example` (RFC 2606) ;
- CVE présentes dans le catalogue CISA KEV (Log4Shell, Citrix Bleed, Zerologon…) ;
- détections à plusieurs CVE, dont un correctif cumulatif Windows à 93 CVE ;
- doublons (même CVE sur deux ports, contrôle actif + contrôle de version) ;
- détections sans CVE (identifiants par défaut, OS en fin de vie…) ;
- lignes « Log » ;
- `198.51.100.60` n'est présent que dans le 1er scan (non rescanné),
  `198.51.100.99` que dans le 2e et il est absent de l'inventaire.

Les OID OpenVAS (`1.3.6.1.4.1.25623.1.0.99xxxx`), Result ID et Task ID sont
fictifs. Régénération déterministe : `python scripts/generate_samples.py`.
