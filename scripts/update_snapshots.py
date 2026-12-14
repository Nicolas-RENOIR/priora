#!/usr/bin/env python3
"""Met à jour les copies embarquées de data/snapshots/ (fonctionnement hors ligne).

* ``kev.json`` : copie intégrale du catalogue CISA KEV ;
* ``epss_extract.csv.gz`` : extrait EPSS (format FIRST) limité aux CVE du
  catalogue KEV et à celles présentes dans data/samples/, tests/fixtures/ et
  examples/ — le fichier complet (~300 000 CVE) reste téléchargé à la demande.

Usage :
    python scripts/update_snapshots.py                 # télécharge les flux
    python scripts/update_snapshots.py --kev K.json --epss E.csv.gz   # fichiers locaux
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from priora.config import load_sources  # noqa: E402
from priora.enrich.epss import EpssScores, parse_epss, write_epss  # noqa: E402
from priora.enrich.feeds import http_get  # noqa: E402
from priora.enrich.kev import parse_kev  # noqa: E402
from priora.models import extract_cves  # noqa: E402


def local_cves() -> set[str]:
    cves: set[str] = set()
    for folder in ("data/samples", "tests/fixtures", "examples"):
        for path in (ROOT / folder).rglob("*.csv"):
            cves.update(extract_cves(path.read_text(encoding="utf-8-sig", errors="replace")))
    return cves


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--kev", type=Path, help="fichier KEV JSON local (sinon téléchargement)")
    parser.add_argument("--epss", type=Path,
                        help="fichier EPSS csv(.gz) local (sinon téléchargement)")
    args = parser.parse_args()
    sources = load_sources(ROOT / "config" / "sources.yaml")
    timeout = sources.network.timeout_seconds

    kev_raw = args.kev.read_bytes() if args.kev else http_get(sources.kev.url, timeout)
    kev = parse_kev(json.loads(kev_raw))
    epss_raw = args.epss.read_bytes() if args.epss else http_get(sources.epss.url, timeout)
    epss = parse_epss(epss_raw)

    out = ROOT / "data" / "snapshots"
    out.mkdir(parents=True, exist_ok=True)
    (out / "kev.json").write_bytes(kev_raw)

    wanted = set(kev.entries) | local_cves()
    extract = EpssScores(
        scores={c: s for c, s in epss.scores.items() if c in wanted},
        model_version=epss.model_version,
        score_date=epss.score_date,
    )
    write_epss(extract, out / "epss_extract.csv.gz")
    print(f"KEV {kev.version} ({kev.released}) : {len(kev)} CVE")
    print(f"EPSS {epss.model_version} ({epss.score_date}) : extrait de {len(extract)} CVE "
          f"sur {len(epss)}")


if __name__ == "__main__":
    main()
