# Le Brain Aegis AI (orchestrateur)

Le Brain est l'orchestrateur de la plateforme Aegis. Il sert du gRPC à la Gateway, persiste l'état dans PostgreSQL et pilote la flotte de workers via des workflows Temporal.

## Architecture (MVP v2)

1. **Serveur gRPC (`aegis.v2`)** : reçoit les requêtes de l'API Gateway.
2. **PostgreSQL** : persiste scans, vulnérabilités, preuves, utilisateurs et facturation.
3. **Client Temporal** : lance les workflows sur `BRAIN_TASK_QUEUE` ; les workers interrogent leurs propres queues.

## Workflow de scan

`StartScan` lance `GraphDrivenPentestWorkflow` (l'ancien `PentestWorkflow` existe aussi). La sandbox est **provisionnée avant** les attaques, pas en parallèle :

1. Sélection des cibles depuis la topologie Neo4j, construction de la topologie et des descripteurs de sandbox.
2. `CreateSandbox` sur le Deployer (`aegis-war-room-<scan_id>`), puis `SeedTargetDatabases` pour les cibles PostgreSQL.
3. Contrôles déterministes sur le worker Pentest (`run_targeted_pentest`).
4. Agent Crew (`run_crew_pentest`) pour la planification et le rapport.
5. Validation et déduplication des preuves, enregistrement des vulnérabilités, ajout du texte de remédiation, persistance du rapport PDF.
6. Nettoyage par `DestroySandbox`.

| Service | Queue | Travail enregistré |
| --- | --- | --- |
| Brain | `BRAIN_TASK_QUEUE` | Les deux workflows de scan et les activités propres au Brain |
| Pentest | `PENTEST_TASK_QUEUE` (ou `GRAPH_PENTEST_TASK_QUEUE`) | `run_pentest`, `run_targeted_pentest` |
| Crew | `CREWAI_TASK_QUEUE` | `run_crew_pentest` |
| Deployer | `DEPLOYER_TASK_QUEUE` | `CreateSandbox`, `DestroySandbox`, `SeedTargetDatabases` |
| Ingest | `INGEST_TASK_QUEUE` (fixe) | `IngestTopologyWorkflow` |

`CREWAI_REQUIRED` vaut false par défaut. Même à true, `COMPLETED` ne prouve pas une vraie exécution de modèle : le Crew renvoie `COMPLETED` avec un code d'erreur de repli lorsqu'Ollama est injoignable. Inspectez `error_code` et le contenu du rapport en plus du statut.

## Onboarding client après paiement (MVP)

Les administrateurs onboardent un client après paiement. Le owner reste inactif tant que l'invitation n'est pas utilisée.

1. La Gateway appelle `OnboardCompany` ; admin et superadmin sont les rôles pouvant l'utiliser via la Gateway.
2. L'enregistrement `Company` et un owner inactif en `pending_activation` sont créés.
3. Un token d'invitation à usage unique (préfixe `aegis_inv_`) est haché, stocké avec une expiration de 72 heures et envoyé par e-mail lorsque l'envoi est activé et configuré ; la livraison est au mieux.
4. La réponse renvoie les identifiants de l'entreprise et du owner, pas d'identifiants ni de token de déploiement.
5. `SetupPassword` valide l'invitation non utilisée et non expirée, active le owner et crée les tokens de session.
6. Pendant l'activation, Brain génère le token de déploiement initial `ag_`, ne stocke que son hash et renvoie la valeur en clair une seule fois.

## Périmètre d'accès réseau

Brain tourne dans `aegis-system`. Les composants pouvant joindre PostgreSQL sont déclarés dans des network policies qui autorisent la Gateway, Brain et Temporal ; leur application dépend du cluster. Voir les [network policies](../Infra/cilium-network.md).
