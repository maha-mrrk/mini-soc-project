# Mini SOC — Dashboard web

Dashboard Flask autonome qui exécute le `MiniSOCPipeline` existant sur des logs
de démonstration et les IoCs du dépôt. Il fonctionne **sans droits
administrateur** et n'utilise jamais le collecteur Windows réel
(`src/mini_soc/collectors/windows_collector.py`).

## Prérequis

- Python 3.10+
- Flask : `pip install -r requirements.txt`

Le frontend charge Chart.js depuis un CDN (`cdn.jsdelivr.net`), une connexion
Internet est donc nécessaire dans le navigateur pour afficher les graphiques.

## Lancement (PowerShell)

Depuis la racine du dépôt :

```powershell
$env:PYTHONPATH="src"; python dashboard/app.py
```

Ouvrir ensuite <http://127.0.0.1:5000>.

## Architecture en mémoire

`dashboard/services/soc_service.py` expose `SOCService`, une couche
d'orchestration qui réutilise les vrais composants de `src/mini_soc` :

- `SecurityEvent` via le chargeur de `dashboard/data_service.py` ;
- `IOCStore`, `IOCMatcher` ;
- `DetectionEngine` et `MiniSOCPipeline` ;
- `IncidentResponseEngine` et les instances `Incident` réelles ;
- `build_playbooks()` ;
- `IncidentResponseExecutor` pour la simulation de réponse.

Le pipeline est exécuté **une seule fois** par session serveur : les événements,
alertes, incidents, IoCs et playbooks sont conservés en mémoire dans un
singleton. Les identifiants d'alertes et d'incidents restent donc stables entre
les requêtes, et une simulation de réponse modifie le même objet `Incident`
pendant toute la durée de vie du processus.

### Limite importante : pas de persistance

Les données vivent **uniquement en mémoire** :

- un **redémarrage du serveur Flask** réinitialise l'état, recrée les incidents
  avec de nouveaux identifiants et remet tous les statuts à `open` ;
- aucune base de données n'est utilisée dans cette phase ;
- plusieurs processus Flask ne partageraient pas le même état.

## Données affichées

- **Logs** : tous les fichiers `.json` / `.jsonl` de `data/sample-logs/`
  (événements normalisés ou événements Windows bruts passés par
  `WindowsEventNormalizer`, sans collecteur).
- **IoCs** : `data/ioc/sample_iocs.json`, chargés dans `IOCStore` et utilisés par
  `IOCMatcher` pour enrichir les alertes.
- Ces logs et IoCs sont **synthétiques** et clairement signalés par le bandeau
  permanent : **« Données de démonstration (logs et IoCs synthétiques) »**.

Comportements attendus sans modification de `src/` :

- seuls les IoCs de type `ip` sont mis en correspondance par `IOCMatcher`
  (`IOC-001` / `185.220.101.1`) ; les IoCs domaine et SHA-256 sont chargés,
  visibles dans Threat Intelligence, mais restent non matchés ;
- `SOC-001` (brute-force) et `SOC-004` (password spraying) ne créent pas
  d'incident ; seuls `SOC-002`, `SOC-003`, `SOC-005` et `SOC-006` déclenchent
  les playbooks `PB-001`, `PB-002` et `PB-003`.

## Pages du frontend

Navigation par onglets (hash URL) :

1. **Overview** (`#overview`) : KPI, graphiques sévérité/règles, hôtes,
   utilisateurs, IoCs matchés, incidents ouverts et table des alertes ;
2. **Events Explorer** (`#events`) : liste paginée, recherche et filtres,
   détail événement avec `raw_data` ;
3. **Alerts Management** (`#alerts`) : filtres règle/sévérité/hôte/CTI,
   détail complet avec preuve et correspondances CTI ;
4. **Threat Intelligence** (`#threat-intelligence`) : catalogue complet des
   IoCs, filtres, statut matché/non matché et détail ;
5. **Incident Management** (`#incidents`) : tous les statuts, filtres, détail
   avec étapes et timeline ;
6. **Playbooks** (`#playbooks`) : `PB-001`, `PB-002`, `PB-003` avec phases et
   étapes issus de `build_playbooks()` ;
7. **Response Center** (`#response`) : simulation de playbook, approbation
   humaine explicite du containment et journal des actions.

## API Flask

- `GET /api/health` : état du service, mode démo, persistance mémoire, compteurs.
- `GET /api/overview` : agrégats de l'overview.
- `GET /api/dashboard` : **alias de compatibilité** de l'overview.
- `GET /api/events` : filtres `q`, `host`, `username`, `source_ip`,
  `event_type`, `source`, `severity`, `event_id`, `start`, `end`, `limit`,
  `offset`.
- `GET /api/events/<event_uid>` : détail d'un événement.
- `GET /api/alerts` : filtres `q`, `rule_id`, `severity`, `host`, `username`,
  `source_ip`, `has_cti`, `start`, `end`, `limit`, `offset`.
- `GET /api/alerts/<alert_id>` : détail d'une alerte.
- `GET /api/iocs` : filtres `q`, `type`, `source`, `threat_type`,
  `min_confidence`, `matched`, `limit`, `offset`.
- `GET /api/iocs/<ioc_id>` : détail d'un IoC.
- `GET /api/incidents` : filtres `q`, `status`, `severity`, `incident_type`,
  `playbook_id`, `start`, `end`, `limit`, `offset`.
- `GET /api/incidents/<incident_id>` : détail d'un incident.
- `GET /api/playbooks` : liste des playbooks et de leurs étapes.
- `GET /api/playbooks/<playbook_id>` : détail d'un playbook.
- `GET /api/response` : incidents, état de simulation et journal des actions.
- `POST /api/incidents/<incident_id>/response/simulate` : lance la simulation ;
  le containment reste en attente d'approbation (`awaiting_approval`).
- `POST /api/incidents/<incident_id>/response/approve` : exige un corps JSON
  `{"approved": true, "analyst": "...", "reason": "..."}`.

## Response Center — simulation uniquement

Toutes les actions utilisent `IncidentResponseExecutor` et restent
**strictement simulées** :

- `SIMULATION ONLY` est inscrit dans les résultats d'étapes ;
- aucune isolation réseau, suppression de malware, désactivation de compte ou
  restauration réelle n'est effectuée ;
- le containment nécessite une approbation humaine explicite (`approved: true`
  + confirmation dans l'interface) ;
- les décisions sont journalisées en mémoire dans `/api/response` ;
- ces changements sont conservés pendant la session serveur, puis perdus au
  redémarrage.

## Fichiers

- `dashboard/app.py` : application Flask (`/`, `/api/dashboard` et routes API).
- `dashboard/services/soc_service.py` : service d'orchestration et état mémoire.
- `dashboard/data_service.py` : chargement des logs et compatibilité
  `build_dashboard_data()`.
- `dashboard/templates/index.html`, `dashboard/static/style.css`,
  `dashboard/static/app.js` : interface, navigation et graphiques.

Le dashboard ne modifie aucun fichier de `src/` ni de `tests/`.
