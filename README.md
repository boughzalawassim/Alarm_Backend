# Avempace IoT Security Backend - Architecture & Documentation

Plateforme backend Node.js / Express assurant la passerelle entre les **dispositifs d'alarme connectés (IoT)**, les **applications clientes mobiles (REST API)** et la **base de données relationnelle (PostgreSQL)** via le protocole **MQTT**.

---

## 1. Vue d'ensemble de l'Architecture

Le système s'articule autour de quatre acteurs majeurs :
1. **Les Dispositifs d'alarme (IoT)** : Équipements physiques équipés de capteurs (ouverture, mouvement, fumée, etc.) publiant leurs alertes et recevant des ordres de commande.
2. **Le Broker MQTT (`92.222.10.139`)** : Hub de messagerie temps réel asynchrone sécurisé par identifiants (`avempace`).
3. **Le Serveur Node.js (Backend)** :
   - Souscrit en continu aux événements sur le canal `alarm_system`.
   - Traite et persiste les événements en base de données PostgreSQL.
   - Expose une API REST sécurisée (JWT) pour l'application mobile.
   - Publie les ordres de contrôle (Armement / Désarmement) sur le canal `device_control`.
4. **La Base de données (PostgreSQL)** : Stocke les utilisateurs, les dispositifs, les statuts et l'historique complet des événements.

```mermaid
flowchart LR
    subgraph IoT["Dispositifs IoT (Alarmes)"]
        D1["Dispositif SN: 12546862"]
    end

    subgraph MQTT_Broker["Broker MQTT (92.222.10.139)"]
        T_Alarm["Topic: alarm_system (Sub)"]
        T_Control["Topic: device_control (Pub)"]
    end

    subgraph Backend["Serveur Node.js / Express"]
        MQTT_Svc["Service MQTT (mqttService.js)"]
        REST_API["API REST (index.js)"]
    end

    subgraph Database["PostgreSQL"]
        DB_Dev["Table devices"]
        DB_Evt["Table events"]
    end

    subgraph Mobile["Application Mobile"]
        App["App Flutter / Android / iOS"]
    end

    %% Flux alarmes remontantes
    D1 -- "1. Publie alerte JSON" --> T_Alarm
    T_Alarm -- "2. Déclenche callback MQTT" --> MQTT_Svc
    MQTT_Svc -- "3. INSERT event & UPDATE status" --> Database

    %% Flux commande armement / désarmement
    App -- "A. POST /api/device/arm" --> REST_API
    REST_API -- "B. UPDATE device_status" --> DB_Dev
    REST_API -- "C. sendDeviceCommand()" --> MQTT_Svc
    MQTT_Svc -- "D. Publie commande ARM" --> T_Control
    T_Control -- "E. Réceptionne l'ordre" --> D1
```

---

## 2. Échanges MQTT avec les Dispositifs

### 2.1. Canal d'événements entrants : `alarm_system`

Les alarmes envoient en temps réel leurs alertes et changements d'état vers ce topic.

#### Format du message JSON émis par l'alarme :
```json
{
  "device_sn": "12546862",
  "event_type": "INTRUSION_DETECTED",
  "title": "Capteur magnétique déclenché",
  "description": "Ouverture détectée sur porte principale",
  "timestamp": "2026-11-12T17:55:46.477Z",
  "severity": "critical"
}
```

#### Traitement dans le serveur Node.js :
1. **Écoute permanente** : Le client MQTT (`mqttService.js`) intercepte chaque message reçu sur `alarm_system`.
2. **Identification du dispositif** : Recherche dans la table `devices` par `device_serial_nbr = device_sn` afin d'obtenir la clé primaire `device_id`.
3. **Persistance relationnelle** :
   - Insertion de la ligne dans la table relationnelle `events`.
   - Si le dispositif existe, `device_id` fait référence à `devices.id`.
4. **Mise à jour d'état** :
   - Si la sévérité est `critical` ou si l'événement signale une intrusion, le statut du dispositif passe automatiquement à `'alarm_ongoing'`.
   - L'événement est également consigné dans le champ JSONB `device_events` pour garantir la compatibilité ascendante.

```mermaid
sequenceDiagram
    autonumber
    participant D as Dispositif Alarme
    participant B as Broker MQTT (alarm_system)
    participant N as Node.js (mqttService.js)
    participant DB as PostgreSQL (events & devices)

    D->>B: PUBLISH { device_sn, event_type, severity: "critical", ... }
    B->>N: Message délivré
    Note over N: Validation du JSON et extraction device_sn
    N->>DB: SELECT id FROM devices WHERE device_serial_nbr = $1
    DB-->>N: device_id trouvé
    N->>DB: INSERT INTO events (device_id, device_sn, event_type, severity, ...)
    N->>DB: UPDATE devices SET device_status = 'alarm_ongoing' WHERE id = $1
    Note over N: Données persistées avec succès
```

---

### 2.2. Canal de contrôle sortant : `device_control`

Ce topic est utilisé par le serveur Node.js pour commander les dispositifs physiques à distance (armement et désarmement).

#### Format de la commande publiée par le serveur :
```json
{
  "device_sn": "12546862",
  "command": "ARM",
  "action": "locked",
  "timestamp": "2026-11-13T15:05:00.000Z",
  "user_id": 4
}
```

*Valeurs possibles pour `command` :*
- `"ARM"` : Active la surveillance (verrouillage / armement).
- `"DISARM"` : Désactive l'alarme (déverrouillage / désarmement).

---

## 3. Échanges REST API avec l'Application Mobile

L'application mobile communique avec le backend via des requêtes HTTP REST sécurisées par Bearer Token JWT.

### 3.1. Armement / Désarmement d'un dispositif

L'application mobile dispose de deux approches :

#### Option A : Routes dédiées (Recommandé)
- **Armer l'alarme** :
  - **Méthode** : `POST`
  - **URL** : `/api/device/arm`
  - **Headers** : `Authorization: Bearer <TOKEN_JWT>`
  - **Body** :
    ```json
    {
      "device_sn": "12546862"
    }
    ```
- **Désarmer l'alarme** :
  - **Méthode** : `POST`
  - **URL** : `/api/device/disarm`
  - **Headers** : `Authorization: Bearer <TOKEN_JWT>`
  - **Body** :
    ```json
    {
      "device_sn": "12546862"
    }
    ```

#### Option B : Mise à jour générique du statut
- **URL** : `PUT /update_device_status`
- **Body** :
  ```json
  {
    "device_serial_nbr": "12546862",
    "device_status": "locked"
  }
  ```
  *(Le serveur détecte `locked` ou `unlocked` et émet automatiquement l'ordre MQTT correspondant sur `device_control`).*

```mermaid
sequenceDiagram
    autonumber
    participant App as Application Mobile
    participant API as API REST (index.js)
    participant DB as PostgreSQL
    participant MQTT as Service MQTT
    participant Broker as Broker (device_control)
    participant Dev as Dispositif Physique

    App->>API: POST /api/device/arm { device_sn: "12546862" }
    Note over API: Vérifie le token JWT & les droits de l'utilisateur
    API->>DB: UPDATE devices SET device_status = 'locked'
    API->>DB: INSERT INTO events (STATUS_LOCKED)
    API->>MQTT: sendDeviceCommand("12546862", "ARM")
    MQTT->>Broker: PUBLISH { device_sn, command: "ARM", action: "locked" }
    Broker->>Dev: Commande reçue par le microcontrôleur (ESP32 / ARM)
    Note over Dev: Armement des capteurs locaux
    API-->>App: 200 OK { success: true, command: "ARM" }
```

---

### 3.2. Consultation des Événements d'une Alarme

Pour afficher l'historique complet des alertes et actions sur l'écran de l'application :

- **Méthode** : `GET`
- **URL** : `/device_events/:serial`
- **Headers** : `Authorization: Bearer <TOKEN_JWT>`
- **Exemple de Réponse (200 OK)** :
  ```json
  {
    "success": true,
    "device_serial_nbr": "12546862",
    "device_name": "Alarme Entrée",
    "total_events": 2,
    "events": [
      {
        "id": 14,
        "device_id": 3,
        "device_sn": "12546862",
        "event_type": "INTRUSION_DETECTED",
        "title": "Capteur magnétique déclenché",
        "description": "Ouverture détectée sur porte principale",
        "timestamp": "2026-11-12T17:55:46.477Z",
        "severity": "critical",
        "created_at": "2026-11-12T17:55:47.100Z"
      },
      {
        "id": 13,
        "device_id": 3,
        "device_sn": "12546862",
        "event_type": "STATUS_LOCKED",
        "title": "Système armé",
        "description": "Armement demandé via l'application mobile",
        "timestamp": "2026-11-12T17:50:00.000Z",
        "severity": "info",
        "created_at": "2026-11-12T17:50:00.050Z"
      }
    ]
  }
  ```

---

## 4. Schéma de la Base de Données Relationnelle

Le modèle de données garantit l'intégrité référentielle entre les utilisateurs, les emplacements, les dispositifs et l'historique des événements.

```mermaid
erDiagram
    USERS ||--o{ DEVICES : owns
    LOCATIONS ||--o{ DEVICES : contains
    DEVICES ||--o{ EVENTS : logs

    USERS {
        int id PK
        string name
        string email
        string password_hash
        timestamp created_at
    }

    LOCATIONS {
        int id PK
        int user_id FK
        string name
        string address
    }

    DEVICES {
        int id PK
        string device_serial_nbr UK
        string device_name
        string device_model
        string device_status
        jsonb device_events
        int user_id FK
        int location_id FK
        timestamp created_at
    }

    EVENTS {
        int id PK
        int device_id FK
        string device_sn
        string event_type
        string title
        text description
        timestamp timestamp
        string severity
        timestamp created_at
    }
```

### Définition DDL de la table `events` :
```sql
CREATE TABLE IF NOT EXISTS events (
    id SERIAL PRIMARY KEY,
    device_id INTEGER REFERENCES devices(id) ON DELETE CASCADE,
    device_sn VARCHAR(100) NOT NULL,
    event_type VARCHAR(100) NOT NULL,
    title VARCHAR(255) NOT NULL,
    description TEXT,
    timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    severity VARCHAR(50) DEFAULT 'info',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_events_device_id ON events(device_id);
CREATE INDEX IF NOT EXISTS idx_events_device_sn ON events(device_sn);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp DESC);
```

---

## 5. Configuration et Démarrage

### 5.1. Variables d'environnement (`.env`)

```env
PORT=3000

# Base de données PostgreSQL
DB_HOST=localhost
DB_PORT=5432
DB_NAME=auth_db
DB_USER=postgres
DB_PASSWORD=votre_mot_de_passe

# Sécurité JWT
JWT_SECRET=votre_secret_jwt

# Broker MQTT
MQTT_BROKER_URL=mqtt://92.222.10.139:1883
MQTT_USER=avempace
MQTT_PASSWORD=123soleilA+
MQTT_TOPIC_ALARM=alarm_system
MQTT_TOPIC_CONTROL=device_control
```

### 5.2. Lancement du serveur

```bash
# Installation des dépendances (si ce n'est pas déjà fait)
npm install

# Démarrage du serveur
node index.js
```

Au démarrage, la console affiche :
```text
Serveur démarré sur http://localhost:3000
✅ [DB] Table "events" vérifiée et opérationnelle
🔄 [MQTT] Connexion au broker mqtt://92.222.10.139:1883 (User: avempace)...
✅ [MQTT] Connecté avec succès au broker mqtt://92.222.10.139:1883
📡 [MQTT] Abonné avec succès au topic : "alarm_system"
```

