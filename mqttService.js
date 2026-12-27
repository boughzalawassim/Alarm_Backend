require('dotenv').config();
const mqtt = require('mqtt');
const { EventEmitter } = require('events');
const pool = require('./db');

const deviceResponseEmitter = new EventEmitter();
deviceResponseEmitter.setMaxListeners(100);
const telResponseEmitter = new EventEmitter();
telResponseEmitter.setMaxListeners(100);
const inFlightTelRequests = new Map();

// Configuration du Broker MQTT depuis .env
const BROKER_URL = process.env.MQTT_BROKER_URL || 'mqtt://92.222.10.139:1883';
const MQTT_USER = process.env.MQTT_USER || 'avempace';
const MQTT_PASSWORD = process.env.MQTT_PASSWORD || '123soleilA+';
const TOPIC_ALARM = process.env.MQTT_TOPIC_ALARM || 'alarm_system';
const TOPIC_CONTROL = process.env.MQTT_TOPIC_CONTROL || 'device_control';
const TOPIC_STATUS = process.env.MQTT_TOPIC_STATUS || 'device_status';
const DEVICE_TOPIC_PREFIX = 'avempace/devices/';

function getDeviceCommandTopic(serial) {
    return `avempace/${String(serial).trim()}`;
}

function getDeviceStatusTopic(serial) {
    return `${DEVICE_TOPIC_PREFIX}${String(serial).trim().toUpperCase()}/status`;
}

function getDeviceAlarmTopic(serial) {
    return `${DEVICE_TOPIC_PREFIX}${String(serial).trim().toUpperCase()}/alarm`;
}

function extractSerialFromDeviceTopic(topic) {
    if (!topic) return null;
    if (topic.startsWith(DEVICE_TOPIC_PREFIX)) {
        const parts = topic.substring(DEVICE_TOPIC_PREFIX.length).split('/');
        return parts.length >= 2 && parts[0].trim() ? parts[0].trim() : null;
    }
    if (topic.startsWith('avempace/')) {
        const parts = topic.substring('avempace/'.length).split('/').filter(Boolean);
        if (parts.length >= 1 && parts[0].toLowerCase() !== 'devices') {
            return parts[0].trim();
        }
    }
    return null;
}

let mqttClient = null;
let statusFcmNotifier = null;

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
        const isAlarmCritical = cleanSeverity === 'critical' || cleanEventType.toUpperCase().includes('INTRUSION') || cleanEventType.toUpperCase().includes('ALARM');
        const effectiveEventType = isAlarmCritical ? 'ALARM_ACTIVATED' : cleanEventType;
        const effectiveTitle = isAlarmCritical ? 'Alarme activée' : cleanTitle;
        const insertEventQuery = `
            INSERT INTO events (device_id, device_sn, event_type, title, description, timestamp, severity)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            RETURNING id, device_id, device_sn, event_type, title, description, timestamp, severity, created_at
        `;
        const insertedEvent = await client.query(insertEventQuery, [
            deviceId,
            cleanSn,
            effectiveEventType,
            effectiveTitle,
            cleanDesc,
            eventTimestamp,
            cleanSeverity
        ]);

        // 3. Mise à jour de la table "devices"
        // Si l'alarme est critique ou qu'une intrusion est détectée, passe le statut en "alarm_ongoing"
        // et synchronise le tableau JSONB device_events pour rétrocompatibilité
        if (deviceId) {
            const newStatus = isAlarmCritical ? 'alarm_ongoing' : deviceRes.rows[0].device_status;

            const jsonEvent = {
                id: `evt_mqtt_${insertedEvent.rows[0].id}`,
                event_type: effectiveEventType,
                title: effectiveTitle,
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

            if (isAlarmCritical && statusFcmNotifier && deviceRes.rows[0].user_id) {
                statusFcmNotifier(
                    deviceRes.rows[0].user_id,
                    cleanSn,
                    'alarm_ongoing',
                    'ALARME EN COURS',
                    cleanDesc || 'Alarme activée sur le dispositif'
                ).catch((fcmErr) => {
                    console.warn('⚠️ [MQTT FCM] Erreur envoi notification alarme :', fcmErr.message);
                });
            }

            if (isAlarmCritical && mqttClient && mqttClient.connected) {
                const alarmBroadcast = JSON.stringify({
                    device_sn: cleanSn,
                    user_id: String(deviceRes.rows[0].user_id),
                    status: 'alarm_ongoing',
                    action: 'alarm_ongoing',
                    command: 'ALARM',
                    event_type: cleanEventType,
                    title: cleanTitle,
                    description: cleanDesc,
                    severity: cleanSeverity,
                    timestamp: eventTimestamp.toISOString(),
                    source: 'backend_server'
                });
                mqttClient.publish(TOPIC_STATUS, alarmBroadcast, { qos: 1 });
                mqttClient.publish(getDeviceAlarmTopic(cleanSn), alarmBroadcast, { qos: 1 });
            }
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
 * Envoie une commande de contrôle vers l'alarme sur son canal dédié "avempace/<serial_Nbr>"
 * (et diffuse l'état sur "device_control" pour la synchronisation temps réel des clients).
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

        const cleanSn = String(deviceSn || '').trim();
        if (!cleanSn) {
            return reject(new Error('Numéro de série du dispositif manquant.'));
        }

        const normalizedCmd = String(command).trim().toUpperCase();
        if (normalizedCmd !== 'ARM' && normalizedCmd !== 'DISARM') {
            return reject(new Error('Commande invalide. Seules les commandes "ARM" et "DISARM" sont autorisées.'));
        }

        const alarmTopic = getDeviceCommandTopic(cleanSn);
        const payload = {
            device_sn: cleanSn,
            command: normalizedCmd,
            action: normalizedCmd === 'ARM' ? 'locked' : 'unlocked',
            timestamp: new Date().toISOString(),
            source: 'backend_server',
            ...extraData
        };

        const messageStr = JSON.stringify(payload);

        mqttClient.publish(alarmTopic, messageStr, { qos: 1 }, (err) => {
            if (err) {
                console.error(`❌ [MQTT] Erreur publication vers l'alarme sur ${alarmTopic} :`, err.message);
                return reject(err);
            }
            console.log(`📤 [MQTT ALARM CMD] Commande ${normalizedCmd} envoyée vers l'alarme ${cleanSn} sur ${alarmTopic}`);

            // Notification parallèle sur device_control pour la synchronisation UI (ignorée par le backend via source='backend_server')
            mqttClient.publish(TOPIC_CONTROL, messageStr, { qos: 1 });

            resolve({
                success: true,
                topic: alarmTopic,
                payload
            });
        });
    });
}

/**
 * Publie la configuration système (capteurs, noms, délais) vers l'EEPROM du dispositif STM32 via MQTT
 * Topic : "avempace/<serial>"
 * Format STM32 (mqtt.c -> MQTT_HandleSetConfigCommand) :
 *   set_config:<nbMag>;<nbMvt>;<magMain>;<armingSec>;<entrySec>;<r1>;<r2>;<r3>;<m1>;<m2>;<m3>
 */
function sendDeviceConfiguration(serial, config) {
    return new Promise((resolve, reject) => {
        if (!mqttClient || !mqttClient.connected) {
            console.warn('⚠️ [MQTT] Client non connecté. Impossible d\'envoyer la configuration.');
            return reject(new Error('Broker MQTT non connecté'));
        }

        const cleanSn = String(serial).trim();
        const alarmTopic = getDeviceCommandTopic(cleanSn);
        const c = (config && typeof config === 'object') ? config : {};

        const cleanName = (val) => String(val || '')
            .replace(/[;\r\n]/g, '')
            .trim()
            .slice(0, 15);

        const nbMag = Math.min(3, Math.max(0, Math.trunc(Number(c.nb_mag) || 0)));
        const nbMvt = Math.min(3, Math.max(0, Math.trunc(Number(c.nb_mvt) || 0)));
        const magMain = Math.min(nbMag, Math.max(0, Math.trunc(Number(c.mag_main) || 0)));
        const armingSec = Math.min(255, Math.max(0, Math.trunc(Number(c.arming_delay) || 0)));
        const entrySec = Math.min(255, Math.max(0, Math.trunc(Number(c.entry_delay) || 0)));

        const payload = [
            `set_config:${nbMag}`,
            nbMvt,
            magMain,
            armingSec,
            entrySec,
            cleanName(c.radar_name_1),
            cleanName(c.radar_name_2),
            cleanName(c.radar_name_3),
            cleanName(c.mag_name_1),
            cleanName(c.mag_name_2),
            cleanName(c.mag_name_3)
        ].join(';');

        mqttClient.publish(alarmTopic, payload, { qos: 0 }, (err) => {
            if (err) {
                console.error(`❌ [MQTT] Erreur publication config vers ${alarmTopic} :`, err.message);
                return reject(err);
            }
            console.log(`📤 [MQTT CONFIG] "${payload}" envoyé vers ${cleanSn} sur ${alarmTopic}`);
            resolve({
                success: true,
                topic: alarmTopic,
                payload
            });
        });
    });
}

/**
 * Envoie l'heure locale Tunisie (Africa/Tunis, UTC+1) vers l'horloge RTC du STM32 via MQTT
 * Topic : "avempace/<serial>" | Payload STM32 : "set_time:YY;MM;DD;HH;MM;SS"
 */
function sendDeviceCurrentTime(serial) {
    if (!mqttClient || !mqttClient.connected) return;
    const cleanSn = String(serial || '').trim();
    if (!cleanSn) return;

    const parts = new Intl.DateTimeFormat('en-GB', {
        timeZone: 'Africa/Tunis',
        year: '2-digit',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hour12: false
    }).formatToParts(new Date());

    const get = (type) => {
        const p = parts.find((x) => x.type === type);
        return p ? p.value : '00';
    };

    const hh = get('hour') === '24' ? '00' : get('hour');
    const payload = `set_time:${get('year')};${get('month')};${get('day')};${hh};${get('minute')};${get('second')}`;
    const alarmTopic = getDeviceCommandTopic(cleanSn);

    mqttClient.publish(alarmTopic, payload, { qos: 0 }, (err) => {
        if (err) {
            console.warn(`⚠️ [MQTT TIME] Erreur envoi heure vers ${cleanSn} :`, err.message);
        } else {
            console.log(`🕒 [MQTT TIME] "${payload}" envoyé vers ${cleanSn} sur ${alarmTopic}`);
        }
    });
}

/**
 * Publie un numéro de téléphone vers l'EEPROM du dispositif STM32 via MQTT
 * Topic : "avempace/<serial>" | Payload STM32 : "set_tel1:<num>", "set_tel2:<num>", "set_tel3:<num>"
 */
function sendDevicePhoneNumber(serial, slot, phone) {
    return new Promise((resolve, reject) => {
        if (!mqttClient || !mqttClient.connected) {
            console.warn('⚠️ [MQTT] Client non connecté. Impossible d\'envoyer le numéro de téléphone.');
            return reject(new Error('Broker MQTT non connecté'));
        }

        const slotNum = Number(slot);
        if (![1, 2, 3].includes(slotNum)) {
            return reject(new Error('Slot téléphone invalide (attendu 1, 2 ou 3)'));
        }

        const cleanSn = String(serial).trim();
        const cleanPhone = String(phone || '').trim();
        const alarmTopic = getDeviceCommandTopic(cleanSn);
        const payload = `set_tel${slotNum}:${cleanPhone}`;

        mqttClient.publish(alarmTopic, payload, { qos: 0 }, (err) => {
            if (err) {
                console.error(`❌ [MQTT] Erreur publication ${payload} vers ${alarmTopic} :`, err.message);
                return reject(err);
            }
            console.log(`📤 [MQTT PHONE] "${payload}" envoyé vers ${cleanSn} sur ${alarmTopic}`);
            resolve({
                success: true,
                topic: alarmTopic,
                payload
            });
        });
    });
}

/**
 * Demande en direct au STM32 de lire ses 3 numéros de téléphone en EEPROM ("get_tels")
 * et attend la réponse JSON sur "avempace/devices/<serial>/tels" (timeout 5s par défaut).
 */
function requestDeviceTelNumbers(serial, timeoutMs = 5000) {
    const cleanSn = String(serial).trim();
    const eventKey = cleanSn.toUpperCase();

    // Si une requête "get_tels" est déjà en cours pour ce dispositif, partager la même promesse
    if (inFlightTelRequests.has(eventKey)) {
        return inFlightTelRequests.get(eventKey);
    }

    const promise = new Promise((resolve) => {
        if (!mqttClient || !mqttClient.connected) {
            return resolve({ responded: false, error: 'Broker MQTT non connecté' });
        }

        const alarmTopic = getDeviceCommandTopic(cleanSn);
        let settled = false;
        let timer = null;

        const cleanup = () => {
            if (timer) {
                clearTimeout(timer);
                timer = null;
            }
            telResponseEmitter.removeListener(eventKey, onTelsReply);
            inFlightTelRequests.delete(eventKey);
        };

        const onTelsReply = (telNumbers) => {
            if (settled) return;
            settled = true;
            cleanup();
            resolve({ responded: true, tel_numbers: telNumbers });
        };

        telResponseEmitter.on(eventKey, onTelsReply);

        timer = setTimeout(() => {
            if (settled) return;
            settled = true;
            cleanup();
            resolve({ responded: false, timeout: true });
        }, timeoutMs);

        mqttClient.publish(alarmTopic, 'get_tels', { qos: 0 }, (err) => {
            if (err && !settled) {
                settled = true;
                cleanup();
                resolve({ responded: false, error: err.message });
            } else if (!err) {
                console.log(`📤 [MQTT PHONE] "get_tels" envoyé vers ${cleanSn} sur ${alarmTopic}`);
            }
        });
    });

    inFlightTelRequests.set(eventKey, promise);
    return promise;
}

/**
 * Interprète la réponse MQTT du dispositif suite à une commande ARM ou DISARM.
 */
function interpretCommandResponse(command, rawText, data) {
    const cmd = String(command || '').trim().toUpperCase();
    const text = String(rawText || '').trim().toLowerCase();
    const statusStr = String(
        (data && (data.status || data.result || data.action || data.event_type || data.message || data.error)) || ''
    ).trim().toLowerCase();
    const combined = `${text} ${statusStr}`.trim();

    if (
        (data && (data.success === false || data.ok === false || Boolean(data.error))) ||
        /\b(fail|failed|echec|échec|error|erreur|ko|nok|refus|refused|denied|open|ouvert)\b/i.test(combined)
    ) {
        const reason = (data && (data.message || data.error || data.reason))
            ? String(data.message || data.error || data.reason)
            : (cmd === 'DISARM' ? 'Échec du désarmement du dispositif' : "Échec de l'armement du dispositif");
        return { armed: false, disarmed: false, reason };
    }

    if (cmd === 'DISARM') {
        if (
            (data && (data.success === true || data.ok === true)) ||
            /\b(unlocked|unlock|disarmed|disarm|disarm_ok|status_unlocked|désarmé|desarme|désarmement ok|ok)\b/i.test(combined)
        ) {
            return { armed: false, disarmed: true, reason: 'Désarmement OK' };
        }
        if (/\b(armed|locked|lock|status_locked|armé)\b/i.test(combined)) {
            return { armed: true, disarmed: false, reason: 'Échec du désarmement : le dispositif est resté armé' };
        }
        return { armed: false, disarmed: false, reason: `Réponse inattendue du dispositif : ${rawText || JSON.stringify(data)}` };
    }

    // Commande ARM (par défaut)
    if (
        (data && (data.success === true || data.ok === true)) ||
        /\b(armed|arm_ok|arm ok|locked|lock|status_locked|armement ok|armé|ok)\b/i.test(combined)
    ) {
        return { armed: true, disarmed: false, reason: 'Armement OK' };
    }

    if (/\b(unlocked|unlock|disarmed|disarm|désarmé|desarme)\b/i.test(combined)) {
        return { armed: false, disarmed: true, reason: "Échec de l'armement : le dispositif est resté désarmé" };
    }

    return { armed: false, disarmed: false, reason: `Réponse inattendue du dispositif : ${rawText || JSON.stringify(data)}` };
}

/**
 * Envoie une commande MQTT vers le dispositif puis attend sa réponse MQTT jusqu'à timeoutMs (10s par défaut).
 */
async function sendDeviceCommandAndWaitResponse(serial, command, extraData = {}, timeoutMs = 10000) {
    const cleanSn = String(serial).trim();
    const eventKey = cleanSn.toUpperCase();

    return new Promise(async (resolve, reject) => {
        let settled = false;
        let timer = null;

        const cleanup = () => {
            if (timer) {
                clearTimeout(timer);
                timer = null;
            }
            deviceResponseEmitter.removeListener(eventKey, onDeviceReply);
        };

        const onDeviceReply = ({ topic, raw, data }) => {
            if (settled) return;
            settled = true;
            cleanup();
            const interpreted = interpretCommandResponse(command, raw, data);
            resolve({
                responded: true,
                timeout: false,
                armed: interpreted.armed,
                disarmed: interpreted.disarmed,
                reason: interpreted.reason,
                topic,
                raw,
                data
            });
        };

        // Enregistrer l'écouteur AVANT l'envoi MQTT pour éviter toute condition de course
        deviceResponseEmitter.on(eventKey, onDeviceReply);

        timer = setTimeout(() => {
            if (settled) return;
            settled = true;
            cleanup();
            resolve({
                responded: false,
                timeout: true,
                armed: false,
                disarmed: false,
                reason: 'Le dispositif ne répond pas'
            });
        }, timeoutMs);

        try {
            const mqttSendResult = await sendDeviceCommand(cleanSn, command, extraData);
            // Attacher les infos d'envoi si une réponse arrive ensuite (stocké sur l'écouteur via closure non bloquante)
            void mqttSendResult;
        } catch (sendErr) {
            if (!settled) {
                settled = true;
                cleanup();
                reject(sendErr);
            }
        }
    });
}

/**
 * Traite la mise à jour du statut d'un dispositif (Armé / Désarmé)
 * Reçu depuis MQTTX, un équipement IoT ou un contrôleur.
 *
 * Formats de JSON supportés :
 * 1. Commande : {"device_sn": "12546862", "command": "ARM"} ou {"command": "DISARM"}
 * 2. Statut :   {"device_sn": "12546862", "status": "locked"} ou {"status": "unlocked"}
 * 3. Action :   {"device_sn": "12546862", "action": "locked"} ou {"action": "unlocked"}
 * 4. Événement : {"device_sn": "12546862", "event_type": "STATUS_LOCKED"}
 */
async function handleDeviceStatusChange(data, topic, packet) {
    if (!data || typeof data !== 'object') return false;

    // Ignorer les messages réémis par le serveur lui-même pour éviter toute boucle
    if (data.source === 'backend_server') {
        return false;
    }

    const rawSn = data.device_sn || data.device_serial_nbr || data.serial_nbr || data.serial || data.deviceId || data.device;
    if (!rawSn) {
        return false;
    }
    const cleanSn = String(rawSn).trim();

    // Détection du statut cible : "locked" (Armé), "unlocked" (Désarmé) ou "alarm_ongoing"
    let targetStatus = null;

    const rawCmd = (data.command || '').toString().trim().toUpperCase();
    const rawStatus = (data.status || '').toString().trim().toLowerCase();
    const rawAction = (data.action || '').toString().trim().toLowerCase();
    const rawEventType = (data.event_type || '').toString().trim().toUpperCase();

    // Vérifier les indicateurs de désarmement EN PREMIER (car 'unlocked' contient 'lock')
    if (
        rawCmd === 'DISARM' || rawCmd === 'UNLOCK' || rawCmd === 'DESARM' ||
        rawStatus === 'unlocked' || rawStatus === 'disarmed' || rawStatus === 'desarme' || rawStatus === 'désarmé' ||
        rawAction === 'unlocked' || rawAction === 'unlock' || rawAction === 'disarm' ||
        rawEventType === 'STATUS_UNLOCKED' || rawEventType === 'DISARM'
    ) {
        targetStatus = 'unlocked';
    } else if (
        rawCmd === 'ARM' || rawCmd === 'LOCK' ||
        rawStatus === 'locked' || rawStatus === 'armed' || rawStatus === 'arme' || rawStatus === 'armé' ||
        rawAction === 'locked' || rawAction === 'lock' || rawAction === 'arm' ||
        rawEventType === 'STATUS_LOCKED' || rawEventType === 'ARM'
    ) {
        targetStatus = 'locked';
    } else if (
        rawCmd === 'ALARM' || rawStatus === 'alarm_ongoing' || rawEventType.includes('INTRUSION') || rawEventType.includes('ALARM')
    ) {
        targetStatus = 'alarm_ongoing';
    }

    if (!targetStatus) {
        return false;
    }

    const clientMsgId = data.msg_id || data.message_id || data.client_id || (packet && packet.messageId ? `pkt_${packet.messageId}` : 'N/A');
    const msgTimestamp = data.timestamp || new Date().toISOString();
    const logNow = new Date().toISOString();

    const client = await pool.connect();
    try {
        await client.query('BEGIN');

        // Récupération du dispositif
        const devRes = await client.query(
            `SELECT id, user_id, device_name, device_status FROM devices WHERE UPPER(device_serial_nbr) = UPPER($1)`,
            [cleanSn]
        );

        if (devRes.rows.length === 0) {
            console.warn(`[${logNow}] ⚠️ [MQTT] Dispositif introuvable avec le serial_nbr "${cleanSn}".`);
            await client.query('ROLLBACK');
            return false;
        }

        const device = devRes.rows[0];

        // Éviter le retraitement si le dispositif est déjà dans le statut demandé (évite les doublons)
        // Exception : pour "alarm_ongoing", relancer tout de même la notification FCM sirène sur le smartphone
        if (device.device_status === targetStatus) {
            console.log(`[${logNow}] ℹ️ [MQTT] Doublon ignoré : "${cleanSn}" est déjà à l'état "${targetStatus}" (MsgID: ${clientMsgId}, topic: "${topic}")`);
            await client.query('ROLLBACK');
            if (targetStatus === 'alarm_ongoing' && statusFcmNotifier && device.user_id) {
                const retryDesc = (typeof data.description === 'string' && data.description.trim())
                    ? data.description.trim()
                    : 'Alarme activée sur le dispositif';
                statusFcmNotifier(device.user_id, cleanSn, 'alarm_ongoing', 'ALARME EN COURS', retryDesc).catch((fcmErr) => {
                    console.warn('⚠️ [MQTT FCM] Erreur renvoi notification alarme :', fcmErr.message);
                });
            }
            return true;
        }

        const isArm = targetStatus === 'locked';
        const isDisarm = targetStatus === 'unlocked';
        const wasAlarmOngoing = device.device_status === 'alarm_ongoing';

        // Détection du mode d'activation / désactivation (par keypad / par mobile [GSM/SMS/téléphone] / par application)
        const rawModeStr = [
            data.disarm_mode, data.arm_mode, data.mode, data.source_mode,
            data.origin, data.method, data.source, data.channel,
            data.command, data.action, data.status, data.event_type, data.description
        ].filter(Boolean).join(' ').trim().toLowerCase();

        let modeLabel = 'par application';
        if (rawModeStr.includes('keypad') || rawModeStr.includes('clavier') || rawModeStr.includes('pin')) {
            modeLabel = 'par keypad';
        } else if (rawModeStr.includes('gsm') || rawModeStr.includes('sms') || rawModeStr.includes('call')
            || rawModeStr.includes('appel') || rawModeStr.includes('sim') || rawModeStr.includes('tel')
            || rawModeStr.includes('mobile') || rawModeStr.includes('phone')
            || rawModeStr.includes('téléphone') || rawModeStr.includes('telephone')) {
            modeLabel = 'par mobile';
        } else if (rawModeStr.includes('app')) {
            modeLabel = 'par application';
        }

        const customDesc = (typeof data.description === 'string' && data.description.trim()) ? data.description.trim() : '';
        const appendModeIfMissing = (baseText) => {
            if (!baseText) return '';
            return baseText.toLowerCase().includes(modeLabel) ? baseText : `${baseText} (${modeLabel})`;
        };

        let eventType;
        let eventTitle;
        let eventDesc;
        const eventSeverity = targetStatus === 'alarm_ongoing' ? 'critical' : 'info';

        if (targetStatus === 'alarm_ongoing') {
            eventType = 'ALARM_ACTIVATED';
            eventTitle = 'Alarme activée';
            eventDesc = customDesc || 'Alarme activée sur le dispositif';
        } else if (isDisarm && wasAlarmOngoing) {
            eventType = 'ALARM_DEACTIVATED';
            eventTitle = 'Alarme désactivée';
            eventDesc = customDesc ? appendModeIfMissing(customDesc) : `Alarme désactivée ${modeLabel}`;
        } else if (isArm) {
            eventType = 'STATUS_LOCKED';
            eventTitle = 'Système armé';
            eventDesc = customDesc ? appendModeIfMissing(customDesc) : `Système armé ${modeLabel}`;
        } else {
            eventType = 'STATUS_UNLOCKED';
            eventTitle = 'Système désarmé';
            eventDesc = customDesc ? appendModeIfMissing(customDesc) : `Système désarmé ${modeLabel}`;
        }

        const nowIso = new Date().toISOString();

        const jsonEvent = {
            id: `evt_mqtt_${Date.now()}`,
            event_type: eventType,
            title: eventTitle,
            description: eventDesc,
            timestamp: nowIso,
            severity: eventSeverity
        };

        // Mise à jour de la table devices
        await client.query(
            `UPDATE devices
             SET device_status = $1,
                 device_events = COALESCE(device_events, '[]'::jsonb) || $2::jsonb
             WHERE id = $3`,
            [targetStatus, JSON.stringify([jsonEvent]), device.id]
        );

        // Insertion dans la table events
        await client.query(
            `INSERT INTO events (device_id, device_sn, event_type, title, description, timestamp, severity)
             VALUES ($1, $2, $3, $4, $5, $6, $7)`,
            [device.id, cleanSn, eventType, eventTitle, eventDesc, nowIso, eventSeverity]
        );

        await client.query('COMMIT');
        console.log(`[${nowIso}] ✅ [MQTT UPDATE] Dispositif "${cleanSn}" mis à jour : "${targetStatus}" | MsgID: "${clientMsgId}" | MsgTimestamp: "${msgTimestamp}" | Canal: "${topic}"`);

        // Notification Firebase FCM vers l'application Android lors d'un armement/désarmement par keypad, mobile ou alarme
        if (modeLabel !== 'par application' || targetStatus === 'alarm_ongoing') {
            if (!statusFcmNotifier) {
                console.warn(`⚠️ [MQTT FCM] statusFcmNotifier non configuré pour "${targetStatus}" (${cleanSn})`);
            } else if (!device.user_id) {
                console.warn(`⚠️ [MQTT FCM] user_id manquant en base pour "${cleanSn}" : notification "${targetStatus}" non envoyée`);
            } else {
                const fcmTitle = targetStatus === 'alarm_ongoing'
                    ? 'ALARME EN COURS'
                    : (isArm ? 'ARMED DEVICE' : 'DESARMED DEVICE');
                statusFcmNotifier(device.user_id, cleanSn, targetStatus, fcmTitle, eventDesc).catch((fcmErr) => {
                    console.warn('⚠️ [MQTT FCM] Erreur envoi notification Firebase :', fcmErr.message);
                });
            }
        }

        // Diffusion immédiate vers l'application mobile Android (canal dédié dispositif et device_status)
        const broadcastPayload = JSON.stringify({
            device_sn: cleanSn,
            user_id: String(device.user_id),
            status: targetStatus,
            action: targetStatus,
            command: isArm ? 'ARM' : (isDisarm ? 'DISARM' : 'ALARM'),
            timestamp: nowIso,
            source: 'backend_server',
            server_broadcast_id: `srv_${Date.now()}`
        });

        if (mqttClient && mqttClient.connected) {
            // Diffusion ciblée sur le topic dédié au numéro de série du dispositif + device_status (avec device_sn explicite)
            const deviceStatusTopic = getDeviceStatusTopic(cleanSn);
            if (topic !== deviceStatusTopic) {
                mqttClient.publish(deviceStatusTopic, broadcastPayload, { qos: 1 });
            }
            if (topic !== TOPIC_STATUS) {
                mqttClient.publish(TOPIC_STATUS, broadcastPayload, { qos: 1 });
            }
        }

        return true;
    } catch (err) {
        await client.query('ROLLBACK');
        console.error(`[${new Date().toISOString()}] ❌ [MQTT DB Error] Erreur mise à jour statut via MQTT :`, err.message);
        return false;
    } finally {
        client.release();
    }
}

/**
 * Initialise et démarre la connexion MQTT
 */
function initMqtt(optionsOrCallbacks = {}) {
    if (optionsOrCallbacks && typeof optionsOrCallbacks.sendDeviceStatusFcm === 'function') {
        statusFcmNotifier = optionsOrCallbacks.sendDeviceStatusFcm;
    }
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

        // Souscription STRICTE aux canaux d'entrée (commandes, alarmes, connectivité LWT et retours dédiés par numéro de série)
        const inputTopics = [
            TOPIC_CONTROL,
            TOPIC_STATUS,
            TOPIC_ALARM,
            'avempace/+',
            'avempace/+/+',
            `${DEVICE_TOPIC_PREFIX}+/status`,
            `${DEVICE_TOPIC_PREFIX}+/response`,
            `${DEVICE_TOPIC_PREFIX}+/alarm`,
            `${DEVICE_TOPIC_PREFIX}+/connectivity`,
            `${DEVICE_TOPIC_PREFIX}+/tels`
        ];
        inputTopics.forEach(topicName => {
            mqttClient.subscribe(topicName, { qos: 1 }, (err) => {
                if (err) {
                    console.error(`❌ [MQTT] Erreur souscription au topic "${topicName}" :`, err.message);
                } else {
                    console.log(`📡 [MQTT] Abonné avec succès au canal d'entrée : "${topicName}"`);
                }
            });
        });
    });

    mqttClient.on('message', async (topic, message, packet) => {
        const logTimestamp = new Date().toISOString();
        const messageString = message.toString().trim();
        const pktId = (packet && packet.messageId) ? packet.messageId : 'none';
        const qos = packet ? packet.qos : '?';
        const dup = packet ? packet.dup : false;
        const topicSerial = extractSerialFromDeviceTopic(topic);

        try {
            let data;
            if (messageString.startsWith('{') && messageString.endsWith('}')) {
                data = JSON.parse(messageString);
                if (topicSerial && !data.device_sn && !data.device_serial_nbr && !data.serial_nbr) {
                    data.device_sn = topicSerial;
                }
            } else if (topicSerial) {
                // Support des payloads texte bruts STM32 sur "avempace/devices/<SERIAL>/status" ou "/alarm"
                const lower = messageString.toLowerCase();
                const isAlarmTopic = topic.endsWith('/alarm');
                if (lower.includes('disarm') || lower.includes('desarm') || lower.includes('unlock')) {
                    data = { device_sn: topicSerial, status: 'unlocked', source: 'stm32_device' };
                } else if (lower === 'arm' || lower === 'armed' || lower === 'lock' || lower === 'locked') {
                    data = { device_sn: topicSerial, status: 'locked', source: 'stm32_device' };
                } else if (isAlarmTopic || lower.includes('alarm') || lower.includes('intrusion') || lower.includes('alerte')) {
                    data = {
                        device_sn: topicSerial,
                        event_type: 'INTRUSION_DETECTED',
                        title: 'Alarme activée',
                        description: `Alerte reçue : ${messageString}`,
                        severity: 'critical',
                        source: 'stm32_device'
                    };
                } else {
                    data = {
                        device_sn: topicSerial,
                        message: messageString,
                        source: 'stm32_device'
                    };
                }
            } else {
                throw new Error('Payload non-JSON sur topic partagé');
            }

            // Ignorer silencieusement l'écho des commandes texte set_tel / set_config / set_time / get_tels envoyées par le serveur
            if (/^(set_tel[1-3]:|set_config:|set_time:|get_tels$)/i.test(messageString)) {
                return;
            }

            // Ignorer silencieusement l'écho des messages publiés par le serveur Node lui-même
            if (data && data.source === 'backend_server') {
                return;
            }

            console.log(`[${logTimestamp}] 📥 [MQTT IN] Topic: "${topic}" | QoS: ${qos} | Dup: ${dup} | PktID: ${pktId} | Raw: ${messageString}`);

            // 0. Gestion dédiée des messages de connectivité / LWT ("avempace/devices/<SERIAL>/connectivity")
            if (topic.endsWith('/connectivity') || (data && typeof data.online === 'boolean')) {
                const connSn = (data && (data.device_sn || data.device_serial_nbr || data.serial_nbr)) || topicSerial;
                if (connSn) {
                    const cleanConnSn = String(connSn).trim();
                    const isOnline = (data && typeof data.online === 'boolean')
                        ? data.online
                        : messageString.toLowerCase() === 'online' || messageString.toLowerCase() === 'true';

                    const updRes = await pool.query(
                        `UPDATE devices SET is_online = $1, last_seen = NOW()
                         WHERE UPPER(device_serial_nbr) = UPPER($2)
                         RETURNING user_id, device_name`,
                        [isOnline, cleanConnSn]
                    );
                    console.log(`[${logTimestamp}] ${isOnline ? '🟢 [MQTT ONLINE]' : '🔴 [MQTT OFFLINE / LWT]'} Dispositif "${cleanConnSn}" -> is_online = ${isOnline}`);

                    // Synchroniser immédiatement l'horloge RTC du STM32 dès qu'il passe en ligne
                    if (isOnline) {
                        setTimeout(() => sendDeviceCurrentTime(cleanConnSn), 400);
                    }

                    // Notifier immédiatement l'application Android via Firebase FCM
                    if (statusFcmNotifier && updRes.rows.length > 0) {
                        for (const row of updRes.rows) {
                            if (row.user_id) {
                                const fcmStatus = isOnline ? 'device_online' : 'device_offline';
                                const fcmTitle = isOnline ? 'DISPOSITIF EN LIGNE' : 'DISPOSITIF HORS LIGNE';
                                const fcmBody = isOnline ? 'Le dispositif répond à nouveau' : 'Le dispositif ne répond pas';
                                statusFcmNotifier(row.user_id, cleanConnSn, fcmStatus, fcmTitle, fcmBody).catch((fcmErr) => {
                                    console.warn('⚠️ [MQTT FCM] Erreur envoi connectivité :', fcmErr.message);
                                });
                            }
                        }
                    }
                }
                return;
            }
            /*
                        // 0b. Synchronisation des 3 numéros de téléphone EEPROM ("avempace/devices/<SERIAL>/tels")
                        if (topic.endsWith('/tels') && data && typeof data === 'object') {
                            const telsSn = (data.device_sn || data.device_serial_nbr || data.serial_nbr || topicSerial || '').toString().trim();
                            if (telsSn) {
                                const syncedTels = {
                                    tel1: typeof data.tel1 === 'string' ? data.tel1.trim() : '',
                                    tel2: typeof data.tel2 === 'string' ? data.tel2.trim() : '',
                                    tel3: typeof data.tel3 === 'string' ? data.tel3.trim() : ''
                                };
                                const telsUpdRes = await pool.query(
                                    `UPDATE devices
                                     SET tel_numbers = $1::jsonb,
                                         is_online = TRUE,
                                         last_seen = NOW()
                                     WHERE UPPER(device_serial_nbr) = UPPER($2)
                                     RETURNING user_id`,
                                    [JSON.stringify(syncedTels), telsSn]
                                );
                                if (telsUpdRes.rows.length > 0 && telsUpdRes.rows[0].user_id) {
                                    await pool.query(
                                        `UPDATE users SET phone = $1 WHERE id = $2`,
                                        [syncedTels.tel1 || null, telsUpdRes.rows[0].user_id]
                                    );
                                }
                                console.log(`[${logTimestamp}] 📞 [MQTT TELS] EEPROM synchronisée pour "${telsSn}" :`, syncedTels);
                                telResponseEmitter.emit(telsSn.toUpperCase(), syncedTels);
                            }
                            return;
                        }
            */
            // Notifier tout appel REST en attente d'une réponse MQTT pour ce dispositif
            const replySn = (data && (data.device_sn || data.device_serial_nbr || data.serial_nbr || data.serial || data.deviceId || data.device)) || topicSerial;
            if (replySn) {
                const cleanReplySn = String(replySn).trim();
                const replyKey = cleanReplySn.toUpperCase();
                const hadPendingRestCommand = deviceResponseEmitter.listenerCount(replyKey) > 0;
                if (hadPendingRestCommand) {
                    const rawReplyStatus = String((data && (data.status || data.action || data.command)) || '').toLowerCase();
                    const replyTarget = (rawReplyStatus.includes('disarm') || rawReplyStatus.includes('unlock'))
                        ? 'unlocked'
                        : ((rawReplyStatus.includes('arm') || rawReplyStatus.includes('lock')) ? 'locked' : null);
                    if (replyTarget) {
                        markRestCommandHandled(cleanReplySn, replyTarget);
                    }
                }
                deviceResponseEmitter.emit(replyKey, {
                    topic,
                    raw: messageString,
                    data
                });
                pool.query(
                    `UPDATE devices SET is_online = TRUE, last_seen = NOW() WHERE UPPER(device_serial_nbr) = UPPER($1)`,
                    [cleanReplySn]
                ).catch(() => { });

                // Si /api/device/arm ou /api/device/disarm attendait cette réponse,
                // la route REST enregistre déjà l'événement unique et envoie la notification FCM -> éviter le doublon
                if (hadPendingRestCommand && !(topic === TOPIC_ALARM || (topicSerial && topic.endsWith('/alarm')))) {
                    return;
                }
            }

            // 1. Tenter d'abord de traiter le message comme un changement de statut (ARM / DISARM)
            const handled = await handleDeviceStatusChange(data, topic, packet);

            // 2. Si non traité comme statut et qu'il s'agit d'un canal d'alarme, traiter comme événement d'alarme
            if (!handled && (topic === TOPIC_ALARM || (topicSerial && topic.endsWith('/alarm')))) {
                await handleAlarmEvent(data);
            }
        } catch (err) {
            console.error(`[${logTimestamp}] ❌ [MQTT] Payload non-JSON ou invalide reçu sur "${topic}" :`, err.message);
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
    sendDeviceCommandAndWaitResponse,
    sendDeviceConfiguration,
    sendDevicePhoneNumber,
    requestDeviceTelNumbers,
    handleDeviceStatusChange,
    getDeviceCommandTopic,
    getDeviceStatusTopic,
    getDeviceAlarmTopic,
    TOPIC_ALARM,
    TOPIC_CONTROL,
    TOPIC_STATUS
};

