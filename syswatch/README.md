# SysWatch-API — Supervision système, processus & santé applicative

Chaîne d'observabilité légère pour **Windows** (fonctionne aussi sous Linux) :
**Agent → Collecteur → SQLite → Grafana** (Module PYT030, projet n°3).

- **Agent** : collecte locale (CPU, RAM, disques, I/O, processus, healthchecks HTTP/TCP/SSL) et envoi par lots.
- **Collecteur** : reçoit les lots (HTTP + jeton), les stocke dans SQLite, détecte les dépassements de seuils, calcule le SLA, purge.
- **SQLite** : stockage (mode WAL, index temporels, rétention 7 jours).
- **Grafana** : visualisation via le plugin `frser-sqlite-datasource` (lecture seule).

Dépendances Python : `psutil` et `PyYAML` uniquement (HTTP, SSL, threads = bibliothèque standard).

## 1. Architecture

```mermaid
flowchart LR
    A["Agent<br/>(psutil + sondes)"] -- "HTTP POST /ingest<br/>lots JSON + jeton Bearer" --> C["Collecteur<br/>(http.server + analyzer)"]
    C -- "SQL INSERT" --> D[("SQLite<br/>WAL")]
    G["Grafana<br/>(frser-sqlite)"] -- "SQL SELECT (ro)" --> D
```

### Découpage du code

```
src/syswatch/
├── config.py          chargement/validation de config.yaml (dataclasses typées)
├── logging_setup.py   console + fichier rotatif (un fichier par composant)
├── runtime.py         signaux SIGINT/SIGTERM/SIGBREAK, tâches périodiques
├── protocol.py        format des lots agent -> collecteur
├── agent/
│   ├── host.py          CPU, load average, RAM/swap, partitions, débits I/O + IOPS
│   ├── processes.py     processus surveillés (regex) + top N CPU / RAM
│   ├── healthchecks.py  HTTP (code, TTFB, clé JSON, SSL) + TCP, en parallèle
│   ├── sender.py        tampon mémoire borné + envoi par lots avec backoff
│   └── main.py          orchestration (1 thread par collecte + 1 d'envoi)
└── collector/
    ├── database.py      schéma, index, WAL, insertions, purge, SLA
    ├── analyzer.py      seuils, fuite mémoire, cooldown (sans I/O : testable seul)
    ├── server.py        HTTP /ingest (auth, taille max, validation) et /health
    └── main.py          orchestration, tâches purge/SLA, arrêt propre
```

### Flux de données

1. Trois threads de l'agent collectent à leur propre cadence (`host_interval_s`, `process_interval_s`, `health_interval_s`) et déposent des messages dans un **tampon borné** (`buffer_max_messages`).
2. Le thread d'envoi poste jusqu'à `batch_size` messages toutes les `send_interval_s` secondes. Un lot n'est retiré du tampon qu'après réponse 2xx : **collecteur arrêté = aucune perte** (dans la limite du tampon), renvoi dans l'ordre avec délai croissant (2 s → 60 s max).
3. Le collecteur valide chaque message (un message invalide est ignoré, pas tout le lot), insère le lot en **une transaction**, puis évalue les seuils et écrit les incidents.
4. Deux tâches de fond : **SLA** (toutes les `sla_interval_s`) et **purge** (toutes les `purge_interval_s`).

### Modèle relationnel SQLite

Horodatages : **epoch UTC en secondes** (`INTEGER`). Chaque table porte `hostname` (multi-agents) et un index sur `timestamp`.

```mermaid
erDiagram
    host_metrics {
        int id PK
        int timestamp "idx"
        text hostname "idx (hostname,timestamp)"
        real cpu_pct
        real cpu_user_pct
        real cpu_system_pct
        real cpu_iowait_pct "NULL sous Windows"
        text cpu_per_core "JSON"
        real load_1m
        real load_5m
        real load_15m
        real ram_total_mb
        real ram_used_mb
        real ram_available_mb
        real ram_cache_mb "NULL sous Windows"
        real ram_pct
        real swap_used_mb
        real swap_pct
        real disk_read_mb_s
        real disk_write_mb_s
        real disk_read_iops
        real disk_write_iops
    }
    disk_partitions {
        int id PK
        int timestamp "idx"
        text hostname
        text mountpoint "idx (hostname,mountpoint,timestamp)"
        real total_gb
        real used_gb
        real usage_pct
    }
    process_metrics {
        int id PK
        int timestamp "idx"
        text hostname
        int pid
        text name "idx (name,timestamp)"
        text status
        real cpu_pct
        real rss_mb
        int num_threads
        int open_files "handles sous Windows"
        text source "watched / top_cpu / top_ram"
    }
    service_health {
        int id PK
        int timestamp "idx"
        text hostname
        text service_name "idx (hostname,service_name,timestamp)"
        text url
        text check_type "http / tcp"
        int status_code
        real response_time_ms "TTFB"
        int is_healthy
        int ssl_days_left
        text error_msg
    }
    system_incidents {
        int id PK
        int timestamp "idx"
        text hostname
        text category "idx (category,timestamp)"
        text severity "WARNING / CRITICAL"
        text resource_name
        real metric_value
        real threshold_value
        text description
    }
    service_sla {
        int id PK
        int timestamp "idx"
        text hostname
        text service_name
        real window_hours
        int total_checks
        int healthy_checks
        real sla_pct
    }
```

Les 5 tables du cahier des charges sont respectées (colonnes minimales + quelques colonnes en plus : `hostname`, détail CPU, `source`…). `service_sla` est ajoutée pour l'historique du SLA. Il n'y a pas de clés étrangères : les tables sont des séries temporelles indépendantes, rattachées par `hostname` / nom de service.

### Règles de détection (`system_incidents`)

| Catégorie | Condition | Sévérité |
|---|---|---|
| `cpu`, `ram` | ≥ `cpu_pct` / `ram_pct` (90) · ≥ `*_critical_pct` (98) | WARNING · CRITICAL |
| `disk` | par partition : ≥ 85 · ≥ 95 | WARNING · CRITICAL |
| `ssl_expiry` | jours restants ≤ 15 · ≤ 5 | WARNING · CRITICAL |
| `memory_leak` | RSS non décroissant sur 10 relevés consécutifs, +5 Mo minimum, avec hausse sur au moins la moitié des pas | WARNING |
| `service_down` | sonde en échec | CRITICAL |

Anti-répétition : un même incident (hôte + catégorie + ressource) n'est pas réécrit pendant `cooldown_s` (300 s), sauf **aggravation** (WARNING → CRITICAL).

**SLA** : `100 × sondes réussies / sondes totales` par service sur `sla_window_hours` (24 h glissantes), recalculé chaque `sla_interval_s`.

## 2. Installation pas à pas (Windows)

Prérequis : Python 3.10+ (`py -3 --version`), Grafana 10+ (installeur MSI ou ZIP).

### 2.1 Python

```bat
cd C:\syswatch
scripts\install.bat
```

(crée `.venv`, installe `requirements.txt` et le paquet en mode éditable.)

Éditez `config.yaml` : **changez `api_token`** (agent et collecteur) ou définissez la variable d'environnement `SYSWATCH_API_TOKEN` (prioritaire) :

```bat
setx SYSWATCH_API_TOKEN "un-secret-long-et-aleatoire"
```

### 2.2 Lancement

Deux fenêtres (ou deux tâches planifiées, voir §5) :

```bat
scripts\run_collector.bat
scripts\run_agent.bat
```

Arrêt propre : `Ctrl+C` (ferme le serveur, vide le tampon de l'agent, ferme SQLite).
Vérification : `http://127.0.0.1:8765/health` → `{"status": "ok"}` ; la base `data\syswatch.db` se remplit ; les journaux sont dans `logs\app-agent.log` et `logs\app-collector.log`.

### 2.3 Grafana

1. Installer le plugin (invite **administrateur**), puis redémarrer le service Grafana :
   ```bat
   cd "C:\Program Files\GrafanaLabs\grafana\bin"
   grafana cli plugins install frser-sqlite-datasource
   ```
2. **Source de données** — au choix :
   - *Provisioning (recommandé)* : copier `grafana\provisioning\datasources\syswatch.yaml` dans `<Grafana>\conf\provisioning\datasources\`, **adapter `path`** (chemin absolu de `syswatch.db`), redémarrer Grafana ;
   - *Manuel* : Connections → Data sources → SQLite, chemin de la base, **et fixer l'UID à `syswatch-sqlite`** (référencé par le dashboard).
3. **Dashboard** : Dashboards → New → Import → `grafana\dashboard.json`. (Ou provisioning : `grafana\provisioning\dashboards\syswatch.yaml`.)
4. Rafraîchissement automatique : 5 s (modifiable en haut à droite). Variables : `$host`, `$service`, `$mountpoint`.

Contenu du dashboard : jauges CPU / RAM / disque le plus rempli, SLA global, jours SSL restants ; CPU + Load Average ; I/O disque (Mo/s, IOPS sur axe droit) ; RAM/Swap ; occupation des partitions ; *state timeline* UP/DOWN des services + temps de réponse ; top processus ; table des incidents colorée par sévérité. Les seuils des jauges et des graphiques reprennent ceux de `config.yaml`.

`grafana/dashboard.json` est généré par `python scripts/build_dashboard.py` (modifier le script plutôt que le JSON).

### 2.4 Tests et qualité

```bat
scripts\run_tests.bat        :: ruff + pytest
```

`tests/` couvre : parsing de config, calcul des débits (reset de compteurs inclus), sélection des processus, sondes HTTP/TCP (serveur local), CRUD SQLite en `:memory:`, WAL, purge, SLA, règles de seuils / cooldown / fuite mémoire, serveur d'ingestion (auth, 400/401/413), tampon et envoi (collecteur arrêté puis relancé), et **exécution de chaque requête SQL du dashboard** sur une base de test.

## 3. Choix techniques

| Choix | Raison |
|---|---|
| Agent et collecteur **séparés** (schéma imposé) | l'agent reste minuscule et sans état ; plusieurs agents peuvent alimenter un collecteur |
| `http.server` + `urllib` + `http.client` (stdlib) | zéro dépendance, installation triviale sous Windows ; volume faible (un lot toutes les 2 s) |
| Threads + `concurrent.futures` plutôt que `asyncio` | le code est bloquant (psutil), les sondes réseau tiennent dans un pool de threads (autorisé par le sujet) |
| SQLite WAL + `synchronous=NORMAL` + une connexion partagée sous verrou | Grafana lit pendant que le collecteur écrit, sans `database is locked` ; écritures sérialisées |
| Une transaction par lot, `executemany`, requêtes paramétrées | débit et sécurité (aucune valeur reçue n'est interpolée dans le SQL) |
| Grafana en **lecture seule** (`mode=ro`) | le dashboard ne peut jamais corrompre la base |
| Analyseur sans I/O | règles testables unitairement, indépendantes du transport |
| CPU des processus normalisé par le nombre de cœurs | 100 % = machine entière, comme dans le Gestionnaire des tâches |
| Jeton Bearer comparé en temps constant ; refus du démarrage si écoute non locale avec le jeton par défaut | sécurité minimale réaliste |
| Horodatages epoch UTC | pas d'ambiguïté d'heure d'été ; Grafana convertit à l'affichage |

## 4. Limites identifiées

- **Pas de TLS** entre agent et collecteur (HTTP clair + jeton). Pour un usage hors machine locale : reverse proxy TLS ou VPN.
- **Doublons possibles** : si la réponse du collecteur se perd après insertion, l'agent renvoie le lot (livraison *au moins une fois*). Pas de dédoublonnage.
- **Tampon en mémoire** : une coupure plus longue que `buffer_max_messages` ou un arrêt brutal de l'agent perd les mesures les plus anciennes (compteur `dropped`).
- **Windows** : pas d'`iowait` ni de cache/buffers (colonnes `NULL`) ; le Load Average est **émulé** par psutil (valeurs à 0 les premières secondes) ; `open_files` contient le nombre de *handles* ; certains processus système refusent l'accès (champs `NULL`). Les compteurs d'I/O disque peuvent être indisponibles sur de rares configurations (débits `NULL`).
- Le TTFB exclut la connexion TCP/TLS (mesuré entre l'envoi de la requête et la réception des en-têtes). Un certificat **invalide** (expiré, auto-signé) fait échouer la sonde au lieu de donner un nombre de jours ; avec `verify_ssl: false` le nombre de jours n'est pas lu.
- Détection de fuite mémoire : heuristique (relevés RSS), seulement pour les processus présents à chaque relevé (surveillés ou dans le top N).
- Charge : environ 180 lignes/min dans `process_metrics` pour une quinzaine de processus suivis, soit ~1,8 million de lignes sur 7 jours : SQLite l'absorbe sans difficulté, mais on peut augmenter `process_interval_s` ou réduire la liste surveillée si besoin.
- Une seule connexion SQLite partagée : suffisant pour quelques agents, pas pour des dizaines.
- Alertes : elles sont **journalisées en base et visibles dans Grafana** (table d'incidents + seuils visuels) ; pas de notification (mail, Teams…) ni de règles d'alerting Grafana.
- Le dashboard a été validé par tests SQL, mais le rendu dans Grafana dépend de la version du plugin ; voir §6 en cas d'écart.

## 5. Exécution en continu (optionnel)

Planificateur de tâches Windows : une tâche « au démarrage » par script (`run_collector.bat`, `run_agent.bat`), « exécuter même si l'utilisateur n'est pas connecté ». Un gestionnaire de service comme NSSM convient aussi.

## 6. Dépannage

| Symptôme | Piste |
|---|---|
| Agent : `Envoi impossible … injoignable` | collecteur non lancé / mauvais `collector_url` ; les mesures restent en tampon |
| Agent : `HTTP 401` | `api_token` différent entre agent et collecteur (ou variable d'environnement oubliée) |
| Grafana : « no data » | chemin `path` de la source erroné, UID ≠ `syswatch-sqlite`, ou `$host` non sélectionné |
| Variables vides après import | rouvrir la variable, resélectionner la source SQLite et sa requête, puis Run query |
| Source SQLite introuvable | plugin non installé ou Grafana non redémarré |
| Service `grafana` toujours DOWN | normal si Grafana n'écoute pas sur `localhost:3000` : adapter `config.yaml` |

## 7. Livrables du sujet

| Livrable | Emplacement |
|---|---|
| Code source commenté (docstrings Google) | `src/` |
| Tests pytest | `tests/` |
| Dépendances | `requirements.txt` |
| Export Grafana | `grafana/dashboard.json` |
| Captures d'écran « en charge » | `docs/screenshots/` — **à produire après installation de Grafana** |
| Documentation | ce `README.md` |
