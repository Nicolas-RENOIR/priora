"""Interface en ligne de commande.

    priora report --samples                 # rapport d'exemple -> docs/index.html
    priora report scan1.csv scan2.csv --inventory inv.csv -o rapport.html
    priora import scan.csv                  # aperçu de la normalisation
    priora update-feeds                     # télécharge KEV et EPSS
    priora ui                               # lance l'interface Streamlit
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from datetime import date
from pathlib import Path

from priora import __version__
from priora.adapters import available_adapters, import_file
from priora.enrich import load_enrichment
from priora.paths import project_home
from priora.pipeline import analyze, load_samples
from priora.report import available_reports, get_report
from priora.scoring.inventory import load_inventory
from priora.scoring.policy import load_policy
from priora.texts import t


def _print_import(result) -> None:
    status = "ERREUR" if not result.ok else f"{len(result.detections)} détection(s)"
    print(f"- {result.source_name} [{result.adapter or '?'}] : {status}")
    if result.error:
        print(f"    {result.error}")
    for key, count in result.skipped.items():
        print(f"    ignoré : {count} {t(f'skip_reason.{key}')}")
    for warning in result.warnings:
        print(f"    avertissement : {warning}")


SCAN_DATE_HELP = "date du scan (AAAA-MM-JJ) pour les exports qui n'en ont pas (CSV Nessus, Qualys)"


def cmd_report(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    if args.samples:
        results, inventory = load_samples()
        organization = args.organization or "Ardoise Logistique (exemple fictif)"
        default_out = project_home() / "docs" / "index.html"
    else:
        if not args.files:
            print("Indiquez des exports (CSV, .nessus, XML) ou --samples.", file=sys.stderr)
            return 2
        results = [import_file(f, adapter=args.adapter, **_import_options(args))
                   for f in args.files]
        inventory = load_inventory(args.inventory) if args.inventory else None
        organization = args.organization or ""
        default_out = Path("reports") / f"priora-{date.today().isoformat()}"
    for result in results:
        _print_import(result)
    if inventory is not None:
        for warning in inventory.warnings:
            print(f"    inventaire : {warning}")
    enrichment = load_enrichment(force_download=args.update_feeds)
    for status in enrichment.statuses.values():
        print(f"  {status.describe()}" + (f" — {status.error}" if status.error else ""))
    reference = date.fromisoformat(args.reference_date) if args.reference_date else None
    analysis = analyze(results, policy, enrichment, inventory, reference)

    report = get_report(args.format)
    out = Path(args.output) if args.output else default_out
    if out.suffix.lstrip(".") != report.extension:
        out = out.with_suffix(f".{report.extension}") if not args.output else out
    out.parent.mkdir(parents=True, exist_ok=True)
    options = ({"organization": organization, "fictitious": bool(args.samples)}
               if report.name == "html" else {})
    out.write_bytes(report.render(analysis, **options))
    counts = ", ".join(f"{t(f'priority.{k}')} {v}" for k, v in analysis.priority_counts.items())
    print(f"Rapport écrit : {out}  ({len(analysis.detections)} détections : {counts})")
    return 0


def _import_options(args: argparse.Namespace) -> dict:
    options: dict = {"keep_log": args.keep_log}
    if args.scan_date:
        options["scan_date"] = date.fromisoformat(args.scan_date)
    return options


def cmd_import(args: argparse.Namespace) -> int:
    code = 0
    for f in args.files:
        result = import_file(f, adapter=args.adapter, **_import_options(args))
        _print_import(result)
        code = code or (0 if result.ok else 1)
        for det in result.detections[: args.limit]:
            port = f"{det.port}/{det.protocol}" if det.port else "hôte"
            print(f"    {det.host:15} {port:10} {det.cvss_score!s:>4} {det.scanner_severity:7} "
                  f"{len(det.cves):3} CVE  {det.title[:70]}")
    return code


def cmd_update_feeds(args: argparse.Namespace) -> int:
    enrichment = load_enrichment(force_download=True)
    failed = False
    for status in enrichment.statuses.values():
        print(status.describe())
        if status.error:
            failed = True
            print(f"  {status.error}")
    return 1 if failed else 0


def cmd_ui(args: argparse.Namespace) -> int:
    app = Path(__file__).with_name("ui") / "app.py"
    command = [sys.executable, "-m", "streamlit", "run", str(app),
               "--server.port", str(args.port), "--browser.gatherUsageStats", "false"]
    return subprocess.call(command)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="priora", description=t("app.tagline"))
    parser.add_argument("--version", action="version", version=f"priora {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    adapters = sorted(available_adapters())
    rep = sub.add_parser("report", help="génère un rapport (HTML par défaut)")
    rep.add_argument("files", nargs="*", help="exports de scanners (CSV, .nessus, XML)")
    rep.add_argument("--samples", action="store_true", help="utiliser le jeu d'exemple fictif")
    rep.add_argument("--inventory", help="inventaire CSV (host, role, criticality)")
    rep.add_argument("-o", "--output", help="fichier de sortie")
    rep.add_argument("--format", default="html", choices=sorted(available_reports()))
    rep.add_argument("--adapter", choices=adapters, help="forcer un adaptateur")
    rep.add_argument("--keep-log", action="store_true",
                     help="garder les lignes informatives (« Log », « Info »)")
    rep.add_argument("--scan-date", help=SCAN_DATE_HELP)
    rep.add_argument("--policy", help="fichier de politique (défaut : config/policy.yaml)")
    rep.add_argument("--reference-date", help="date de référence des délais (AAAA-MM-JJ)")
    rep.add_argument("--organization", help="nom du périmètre affiché dans le rapport")
    rep.add_argument("--update-feeds", action="store_true",
                     help="forcer le téléchargement KEV/EPSS")
    rep.set_defaults(func=cmd_report)

    imp = sub.add_parser("import", help="aperçu de la normalisation d'exports")
    imp.add_argument("files", nargs="+")
    imp.add_argument("--adapter", choices=adapters)
    imp.add_argument("--keep-log", action="store_true")
    imp.add_argument("--scan-date", help=SCAN_DATE_HELP)
    imp.add_argument("--limit", type=int, default=10, help="lignes affichées par fichier")
    imp.set_defaults(func=cmd_import)

    upd = sub.add_parser("update-feeds", help="télécharger KEV et EPSS dans le cache")
    upd.set_defaults(func=cmd_update_feeds)

    ui = sub.add_parser("ui", help="lancer l'interface web (Streamlit)")
    ui.add_argument("--port", type=int, default=8501)
    ui.set_defaults(func=cmd_ui)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
