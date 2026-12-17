# AGENTS.md

Mini-SOC Python : `src/mini_soc/` contient le pipeline de détection/réponse et
`dashboard/` un dashboard Flask autonome qui le consomme sans modifier `src/` ni
`tests/`.

## Règles du dépôt

- Ne pas exécuter de commande git (pas de commit, push, checkout, etc.).
- Pour le dashboard : ne modifier aucun fichier dans `src/` ni `tests/`.
- Le dashboard ne doit jamais utiliser `src/mini_soc/collectors/windows_collector.py`
  (collecteur réel nécessitant des droits admin) ; il doit tourner sans ceux-ci.
- Documentation du dashboard : `dashboard/README.md`. Ne pas modifier le
  `README.md` racine pour le dashboard.
- `requirements.txt` ne contient que Flask ; ne pas y ajouter pytest.
- Le dashboard doit garder le bandeau visible
  « Données de démonstration (logs et IoCs synthétiques) ».

## Commandes (depuis la racine, chemins `data/...` relatifs)

```powershell
pip install -r requirements.txt
$env:PYTHONPATH="src"; python dashboard/app.py   # http://127.0.0.1:5000
$env:PYTHONPATH="src"; python -m pytest tests --ignore=tests/test_windows_pipeline.py
```

- `tests/test_windows_pipeline.py` exécute le collecteur Windows réel dès
  l'import (tente `Get-WinEvent`, nécessite Windows/admin, capture l'erreur) :
  l'ignorer pour une vérification sans droits admin.
- pytest n'est pas dans `requirements.txt` ; l'installer séparément pour les tests.
- Le dashboard ancre ses chemins à la racine du dépôt, mais les tests existants
  ouvrent `data/ioc/sample_iocs.json` en relatif : lancer depuis la racine.

## Architecture vérifiée

- Flux : `SecurityEvent` -> `DetectionEngine` (6 détecteurs `SOC-001`..`SOC-006`,
  enrichissement CTI optionnel) -> `SecurityAlert` (dicts) ->
  `IncidentResponseEngine` -> `Incident` (dicts).
- `MiniSOCPipeline.process_events(events: list[SecurityEvent])` attend des objets
  `SecurityEvent`, pas des dicts, et retourne `events_analyzed`,
  `alerts_generated`, `incidents_created`, `alerts`, `incidents`.
- Le dashboard convertit les logs en `SecurityEvent` dans
  `dashboard/data_service.py` et passe `DetectionEngine(ioc_matcher=IOCMatcher(store))`
  au pipeline (sinon aucun enrichissement CTI).
- `IOCMatcher._build_match()` cherche toujours le type `"ip"` et ne matche que
  `source_ip`/`destination_ip` présents dans `evidence` de l'alerte. Les IoCs
  domaine/SHA256 sont chargés mais ne matchent pas dans le code actuel ; c'est un
  comportement existant de `src/`, à ne pas corriger depuis le dashboard.
- Création d'incidents (`response/engine.py`) : `SOC-002`/`SOC-005` ->
  `admin_compromise` (`PB-003`), `SOC-003` -> `phishing_payload` (`PB-002`),
  `SOC-006` -> `ransomware` (`PB-001`) ; `SOC-001`/`SOC-004` ne créent aucun
  incident. Statut par défaut : `open`.
- Données de démo : `data/sample-logs/sample_events.json` (34 événements
  déclenchant les 6 règles et les playbooks PB-001/002/003) et
  `data/ioc/sample_iocs.json` (`IOC-001` correspond à `185.220.101.1`).
