require('dotenv').config();
const mqtt = require('mqtt');
const pool = require('./db');

// Configuration du Broker MQTT depuis .env
const BROKER_URL = process.env.MQTT_BROKER_URL || 'mqtt://92.222.10.139:1883';
const MQTT_USER = process.env.MQTT_USER || 'avempace';
const MQTT_PASSWORD = process.env.MQTT_PASSWORD || '123soleilA+';
const TOPIC_ALARM = process.env.MQTT_TOPIC_ALARM || 'alarm_system';
const TOPIC_CONTROL = process.env.MQTT_TOPIC_CONTROL || 'device_control';

let mqttClient = null;

/**
 * Initialise les tables nécessaires dans la base de données PostgreSQL
 * Crée la table 'events' reliée à la table 'devices' si elle n'existe pas déjà.
 */
async function initDatabaseTables() {
    const createEventsTableQuery = `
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
    `;

    try {
        await pool.query(createEventsTableQuery);
        console.log('✅ [DB] Table "events" vérifiée et opérationnelle');
    } catch (error) {
        console.error('❌ [DB] Erreur lors de l\'initialisation de la table "events" :', error.message);
    }
}

/**
 * Traite et enregistre l'événement d'alarme reçu sur le topic MQTT "alarm_system"
 * 
 * Format attendu :
 * {
 *   "device_sn": "12546862",
 *   "event_type": "INTRUSION_DETECTED",
 *   "title": "Capteur magnétique déclenché",
 *   "description": "Ouverture détectée sur porte principale",
 *   "timestamp": "2026-11-12T17:55:46.477Z",
 *   "severity": "critical"
 * }
 */
async function handleAlarmEvent(data) {
    const { device_sn, event_type, title, description, timestamp, severity } = data;

    if (!device_sn || !event_type) {
        console.warn('⚠️ [MQTT] Événement ignoré : device_sn ou event_type manquant', data);
        return;
    }

    const cleanSn = String(device_sn).trim();
    const cleanEventType = String(event_type).trim();
    const cleanTitle = title ? String(title).trim() : cleanEventType;
    const cleanDesc = description ? String(description).trim() : '';
    const cleanSeverity = severity ? String(severity).trim().toLowerCase() : 'info';
    const eventTimestamp = timestamp ? new Date(timestamp) : new Date();

    const client = await pool.connect();
    try {
        await client.query('BEGIN');

        // 1. Récupération du dispositif (device) correspondant au device_sn
        const deviceRes = await client.query(
            `SELECT id, user_id, device_status, device_name FROM devices WHERE device_serial_nbr = $1`,
            [cleanSn]
        );

        let deviceId = null;
        if (deviceRes.rows.length > 0) {
            deviceId = deviceRes.rows[0].id;
        } else {
            console.warn(`⚠️ [MQTT] Attention: Aucun dispositif trouvé avec le serial_nbr "${cleanSn}". L'événement sera enregistré avec device_id = NULL.`);
        }

        // 2. Insertion dans la table relationnelle "events"
        const insertEventQuery = `
            INSERT INTO events (device_id, device_sn, event_type, title, description, timestamp, severity)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            RETURNING id, device_id, device_sn, event_type, title, description, timestamp, severity, created_at
        `;
        const insertedEvent = await client.query(insertEventQuery, [
            deviceId,
            cleanSn,
            cleanEventType,
            cleanTitle,
            cleanDesc,
            eventTimestamp,
            cleanSeverity
        ]);

        // 3. Mise à jour de la table "devices"
        // Si l'alarme est critique ou qu'une intrusion est détectée, passe le statut en "alarm_ongoing"
        // et synchronise le tableau JSONB device_events pour rétrocompatibilité
        if (deviceId) {
            const isAlarmCritical = cleanSeverity === 'critical' || cleanEventType.toUpperCase().includes('INTRUSION');
            const newStatus = isAlarmCritical ? 'alarm_ongoing' : deviceRes.rows[0].device_status;

            const jsonEvent = {
                id: `evt_mqtt_${insertedEvent.rows[0].id}`,
                event_type: cleanEventType,
                title: cleanTitle,
                description: cleanDesc,
                timestamp: eventTimestamp.toISOString(),
                severity: cleanSeverity
            };

            await client.query(
                `UPDATE devices
                 SET device_status = $1,
                     device_events = COALESCE(device_events, '[]'::jsonb) || $2::jsonb
                 WHERE id = $3`,
                [newStatus, JSON.stringify([jsonEvent]), deviceId]
            );

            console.log(`🚨 [MQTT ALARM] Événement ID ${insertedEvent.rows[0].id} injecté pour le dispositif ${cleanSn} (Statut: ${newStatus})`);
        } else {
            console.log(`ℹ️ [MQTT ALARM] Événement ID ${insertedEvent.rows[0].id} injecté sans lien device direct (${cleanSn})`);
        }

        await client.query('COMMIT');
    } catch (error) {
        await client.query('ROLLBACK');
        console.error('❌ [MQTT DB Error] Échec de l\'insertion de l\'événement :', error.message);
    } finally {
        client.release();
    }
}

/**
 * Envoie une commande de contrôle au dispositif via le topic MQTT "device_control"
 * 
 * @param {string} deviceSn - Numéro de série du dispositif cible
 * @param {'ARM'|'DISARM'} command - Type de commande ('ARM' ou 'DISARM')
 * @param {object} extraData - Métadonnées additionnelles facultatives
 * @returns {Promise<object>} - Résultat de l'opération
 */
function sendDeviceCommand(deviceSn, command, extraData = {}) {
    return new Promise((resolve, reject) => {
        if (!mqttClient || !mqttClient.connected) {
            return reject(new Error('Le client MQTT n\'est pas connecté au broker.'));
        }

        const normalizedCmd = String(command).trim().toUpperCase();
        if (normalizedCmd !== 'ARM' && normalizedCmd !== 'DISARM') {
            return reject(new Error('Commande invalide. Seules les commandes "ARM" et "DISARM" sont autorisées.'));
        }

        const payload = {
            device_sn: String(deviceSn).trim(),
            command: normalizedCmd,
            action: normalizedCmd === 'ARM' ? 'locked' : 'unlocked',
            timestamp: new Date().toISOString(),
            ...extraData
        };

        const messageStr = JSON.stringify(payload);

        mqttClient.publish(TOPIC_CONTROL, messageStr, { qos: 1 }, (err) => {
            if (err) {
                console.error(`❌ [MQTT] Erreur publication sur ${TOPIC_CONTROL} :`, err.message);
                return reject(err);
            }
            console.log(`📤 [MQTT CONTROL] Commande ${normalizedCmd} envoyée à ${deviceSn} sur ${TOPIC_CONTROL}`);
            resolve({
                success: true,
                topic: TOPIC_CONTROL,
                payload
            });
        });
    });
}

/**
 * Initialise et démarre la connexion MQTT
 */
function initMqtt() {
    initDatabaseTables();

    const options = {
        clientId: `node_backend_${Math.random().toString(16).substring(2, 8)}`,
        clean: true,
        connectTimeout: 5000,
        reconnectPeriod: 3000,
        username: MQTT_USER,
        password: MQTT_PASSWORD
    };

    console.log(`🔄 [MQTT] Connexion au broker ${BROKER_URL} (User: ${MQTT_USER})...`);
    mqttClient = mqtt.connect(BROKER_URL, options);

    mqttClient.on('connect', () => {
        console.log(`✅ [MQTT] Connecté avec succès au broker ${BROKER_URL}`);

        // Souscription au canal des événements d'alarmes
        mqttClient.subscribe(TOPIC_ALARM, { qos: 1 }, (err) => {
            if (err) {
                console.error(`❌ [MQTT] Erreur souscription au topic "${TOPIC_ALARM}" :`, err.message);
            } else {
                console.log(`📡 [MQTT] Abonné avec succès au topic : "${TOPIC_ALARM}"`);
            }
        });
    });

    mqttClient.on('message', async (topic, message) => {
        if (topic === TOPIC_ALARM) {
            try {
                const messageString = message.toString();
                const data = JSON.parse(messageString);
                await handleAlarmEvent(data);
            } catch (err) {
                console.error(`❌ [MQTT] Payload invalide reçu sur "${topic}" :`, err.message);
            }
        }
    });

    mqttClient.on('error', (err) => {
        console.error('❌ [MQTT Error] :', err.message);
    });

    mqttClient.on('reconnect', () => {
        console.log('🔄 [MQTT] Tentative de reconnexion en cours...');
    });

    mqttClient.on('offline', () => {
        console.warn('⚠️ [MQTT] Client déconnecté (offline)');
    });

    return mqttClient;
}

module.exports = {
    initMqtt,
    sendDeviceCommand,
    TOPIC_ALARM,
    TOPIC_CONTROL
};

