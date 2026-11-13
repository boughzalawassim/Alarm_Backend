require('dotenv').config();

const express = require('express');
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');

const pool = require('./db');
const authMiddleware = require('./authMiddleware');
const { initMqtt, sendDeviceCommand } = require('./mqttService');

const app = express();
const PORT = process.env.PORT || 8000;

// Middlewares globaux
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Valeurs autorisées
const VALID_DEVICE_STATUSES = ['locked', 'unlocked', 'alarm_ongoing'];
const VALID_SEVERITIES = ['info', 'warning', 'critical'];

// =====================================================
// ROUTES DE BASE & TEST
// =====================================================

app.get('/', (req, res) => {
    res.json({
        message: 'Serveur Avempace Auth opérationnel !'
    });
});

app.get('/api/test-db', async (req, res) => {
    try {
        const result = await pool.query('SELECT current_database() AS database');

        res.json({
            success: true,
            message: 'Connexion PostgreSQL OK',
            database: result.rows[0].database
        });
    } catch (error) {
        console.error('Erreur PostgreSQL détaillée :', error);

        res.status(500).json({
            success: false,
            message: 'Erreur de base de données',
            detail: error.message
        });
    }
});

// =====================================================
// AUTHENTIFICATION (REGISTER / LOGIN / PROFILE)
// =====================================================

app.post('/api/register', async (req, res) => {
    try {
        const { name, email, password } = req.body;

        if (
            typeof name !== 'string' ||
            typeof email !== 'string' ||
            typeof password !== 'string' ||
            !name.trim() ||
            !email.trim() ||
            !password
        ) {
            return res.status(400).json({
                success: false,
                message: 'Nom, email et mot de passe obligatoires'
            });
        }

        const cleanName = name.trim();
        const cleanEmail = email.trim().toLowerCase();

        if (cleanName.length > 100 || cleanEmail.length > 255) {
            return res.status(400).json({
                success: false,
                message: 'Nom ou email trop long'
            });
        }

        if (password.length < 8) {
            return res.status(400).json({
                success: false,
                message: 'Le mot de passe doit contenir au moins 8 caractères'
            });
        }

        const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
        if (!emailRegex.test(cleanEmail)) {
            return res.status(400).json({
                success: false,
                message: 'Adresse email invalide'
            });
        }

        const passwordHash = await bcrypt.hash(password, 12);

        const result = await pool.query(
            `INSERT INTO users (name, email, password_hash)
             VALUES ($1, $2, $3)
             RETURNING id, name, email, created_at`,
            [cleanName, cleanEmail, passwordHash]
        );

        res.status(201).json({
            success: true,
            message: 'Utilisateur inscrit avec succès',
            user: result.rows[0]
        });

    } catch (error) {
        if (error.code === '23505') {
            return res.status(409).json({
                success: false,
                message: 'Cette adresse email est déjà utilisée'
            });
        }

        console.error('Erreur inscription :', error.message);
        res.status(500).json({
            success: false,
            message: 'Erreur interne lors de l’inscription'
        });
    }
});

app.post('/api/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        if (
            typeof email !== 'string' ||
            typeof password !== 'string' ||
            !email.trim() ||
            !password
        ) {
            return res.status(400).json({
                success: false,
                message: 'Email et mot de passe obligatoires'
            });
        }

        if (!process.env.JWT_SECRET) {
            console.error('JWT_SECRET absent du fichier .env');
            return res.status(500).json({
                success: false,
                message: 'Configuration serveur incomplète'
            });
        }

        const result = await pool.query(
            `SELECT id, name, email, password_hash
             FROM users
             WHERE email = $1`,
            [email.trim().toLowerCase()]
        );

        if (result.rows.length === 0) {
            return res.status(401).json({
                success: false,
                message: 'Email ou mot de passe incorrect'
            });
        }

        const user = result.rows[0];
        const passwordOK = await bcrypt.compare(password, user.password_hash);

        if (!passwordOK) {
            return res.status(401).json({
                success: false,
                message: 'Email ou mot de passe incorrect'
            });
        }

        const token = jwt.sign(
            {
                userId: user.id,
                email: user.email
            },
            process.env.JWT_SECRET,
            {
                expiresIn: '24h',
                issuer: 'avempace-auth'
            }
        );

        return res.json({
            success: true,
            message: 'Connexion réussie',
            token: token,
            user: {
                id: user.id,
                name: user.name,
                email: user.email
            }
        });

    } catch (error) {
        console.error('Erreur connexion :', error.message);
        return res.status(500).json({
            success: false,
            message: 'Erreur interne lors de la connexion'
        });
    }
});

app.get('/api/profile', authMiddleware, async (req, res) => {
    try {
        const result = await pool.query(
            `SELECT id, name, email, created_at
             FROM users
             WHERE id = $1`,
            [req.user.userId]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({
                success: false,
                message: 'Utilisateur introuvable'
            });
        }

        return res.json({
            success: true,
            user: result.rows[0]
        });

    } catch (error) {
        console.error('Erreur profil :', error.message);
        return res.status(500).json({
            success: false,
            message: 'Erreur interne du serveur'
        });
    }
});


// =====================================================
// GESTION DES EMPLACEMENTS (LOCATIONS)
// =====================================================

// 1. Créer un emplacement
app.post('/add_location', authMiddleware, async (req, res) => {
    try {
        const { name, address } = req.body;

        if (typeof name !== 'string' || !name.trim()) {
            return res.status(400).json({
                success: false,
                message: 'Le nom de l’emplacement est obligatoire'
            });
        }

        const result = await pool.query(
            `INSERT INTO locations (user_id, name, address)
             VALUES ($1, $2, $3)
             RETURNING id, name, address, created_at`,
            [req.user.userId, name.trim(), address ? address.trim() : null]
        );

        return res.status(201).json({
            success: true,
            message: 'Emplacement créé avec succès',
            location: result.rows[0]
        });
    } catch (error) {
        console.error('Erreur /add_location :', error);
        return res.status(500).json({ success: false, message: 'Erreur interne du serveur' });
    }
});

// 2. Récupérer les emplacements avec leurs dispositifs groupés
app.get('/my_locations', authMiddleware, async (req, res) => {
    try {
        const userId = req.user.userId;

        // Récupération des emplacements et agrégation JSON des dispositifs associés
        const result = await pool.query(
            `SELECT 
                l.id,
                l.name,
                l.address,
                l.created_at,
                COALESCE(
                    json_agg(
                        json_build_object(
                            'id', d.id,
                            'device_serial_nbr', d.device_serial_nbr,
                            'device_name', d.device_name,
                            'device_model', d.device_model,
                            'device_status', d.device_status,
                            'device_events', COALESCE(d.device_events, '[]'::jsonb)
                        )
                    ) FILTER (WHERE d.id IS NOT NULL),
                    '[]'::json
                ) AS devices
             FROM locations l
             LEFT JOIN devices d ON d.location_id = l.id AND d.user_id = $1
             WHERE l.user_id = $1
             GROUP BY l.id
             ORDER BY l.created_at ASC`,
            [userId]
        );

        // Récupérer également les dispositifs sans emplacement attribué
        const unassigned = await pool.query(
            `SELECT id, device_serial_nbr, device_name, device_model, device_status,
                    COALESCE(device_events, '[]'::jsonb) AS device_events
             FROM devices
             WHERE user_id = $1 AND location_id IS NULL`,
            [userId]
        );

        return res.status(200).json({
            success: true,
            locations: result.rows,
            unassigned_devices: unassigned.rows
        });
    } catch (error) {
        console.error('Erreur /my_locations :', error);
        return res.status(500).json({ success: false, message: 'Erreur serveur' });
    }
});

// 3. Assigner ou déplacer un dispositif vers un emplacement
app.put('/assign_device_location', authMiddleware, async (req, res) => {
    try {
        const { device_serial_nbr, location_id } = req.body;

        if (!device_serial_nbr) {
            return res.status(400).json({ success: false, message: 'device_serial_nbr obligatoire' });
        }

        // Vérifier que l'emplacement appartient bien à l'utilisateur (sauf si null pour retirer)
        if (location_id !== null && location_id !== undefined) {
            const locCheck = await pool.query(
                `SELECT id FROM locations WHERE id = $1 AND user_id = $2`,
                [location_id, req.user.userId]
            );
            if (locCheck.rowCount === 0) {
                return res.status(404).json({ success: false, message: 'Emplacement introuvable' });
            }
        }

        const result = await pool.query(
            `UPDATE devices
             SET location_id = $1
             WHERE device_serial_nbr = $2 AND user_id = $3
             RETURNING id, device_serial_nbr, device_name, location_id`,
            [location_id || null, device_serial_nbr.trim(), req.user.userId]
        );

        if (result.rowCount === 0) {
            return res.status(404).json({ success: false, message: 'Dispositif introuvable' });
        }

        return res.status(200).json({
            success: true,
            message: 'Emplacement du dispositif mis à jour',
            device: result.rows[0]
        });
    } catch (error) {
        console.error('Erreur /assign_device_location :', error);
        return res.status(500).json({ success: false, message: 'Erreur serveur' });
    }
});

// 4. Supprimer un emplacement et tous ses dispositifs associés
app.post('/delete_location', authMiddleware, async (req, res) => {
    const client = await pool.connect();

    try {
        const { location_id } = req.body || {};
        const userId = req.user.userId;

        if (location_id === undefined || location_id === null || isNaN(Number(location_id))) {
            return res.status(400).json({
                success: false,
                message: 'location_id valide obligatoire'
            });
        }

        const cleanLocationId = Number(location_id);

        await client.query('BEGIN');

        // 1. Vérifier que l'emplacement appartient bien à l'utilisateur
        const locCheck = await client.query(
            `SELECT id, name, address
             FROM locations
             WHERE id = $1 AND user_id = $2`,
            [cleanLocationId, userId]
        );

        if (locCheck.rowCount === 0) {
            await client.query('ROLLBACK');
            return res.status(404).json({
                success: false,
                message: 'Emplacement introuvable ou non autorisé'
            });
        }

        // 2. Supprimer tous les dispositifs enregistrés dans cet emplacement
        const deletedDevices = await client.query(
            `DELETE FROM devices
             WHERE location_id = $1 AND user_id = $2
             RETURNING device_serial_nbr, device_name, device_model`,
            [cleanLocationId, userId]
        );

        // 3. Supprimer l'emplacement lui-même
        await client.query(
            `DELETE FROM locations
             WHERE id = $1 AND user_id = $2`,
            [cleanLocationId, userId]
        );

        await client.query('COMMIT');

        return res.status(200).json({
            success: true,
            message: 'Emplacement et dispositifs associés supprimés avec succès',
            location: locCheck.rows[0],
            deleted_devices_count: deletedDevices.rowCount,
            deleted_devices: deletedDevices.rows
        });

    } catch (error) {
        await client.query('ROLLBACK');
        console.error('Erreur /delete_location :', error);
        return res.status(500).json({
            success: false,
            message: 'Erreur interne lors de la suppression de l’emplacement'
        });
    } finally {
        client.release();
    }
});

// =====================================================
// GESTION DES DISPOSITIFS (DEVICES)
// =====================================================

// 1. Ajouter un dispositif
app.post('/add_device', authMiddleware, async (req, res) => {
    try {
        const { device_serial_nbr, device_name, device_model, device_status, device_events, location_id } = req.body;

        if (
            typeof device_serial_nbr !== 'string' || !device_serial_nbr.trim() ||
            typeof device_name !== 'string' || !device_name.trim() ||
            typeof device_model !== 'string' || !device_model.trim()
        ) {
            return res.status(400).json({
                success: false,
                message: 'device_serial_nbr, device_name et device_model sont obligatoires'
            });
        }

        let initialStatus = 'unlocked';
        if (device_status) {
            if (!VALID_DEVICE_STATUSES.includes(device_status.trim())) {
                return res.status(400).json({
                    success: false,
                    message: `Statut invalide. Valeurs autorisées: ${VALID_DEVICE_STATUSES.join(', ')}`
                });
            }
            initialStatus = device_status.trim();
        }

        const initialEvents = Array.isArray(device_events) ? device_events : [];
        const userId = req.user.userId;

        const existingDevice = await pool.query(
            `SELECT id FROM devices WHERE device_serial_nbr = $1`,
            [device_serial_nbr.trim()]
        );

        if (existingDevice.rows.length > 0) {
            return res.status(409).json({
                success: false,
                message: 'Ce dispositif est déjà enregistré'
            });
        }

        const result = await pool.query(
            `INSERT INTO devices
                (device_serial_nbr, device_name, device_model, device_status, device_events, user_id, location_id)
             VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7)
             RETURNING id, device_serial_nbr, device_name, device_model, device_status, device_events, user_id, location_id, created_at`,
            [
                device_serial_nbr.trim(),
                device_name.trim(),
                device_model.trim(),
                initialStatus,
                JSON.stringify(initialEvents),
                userId,
                location_id || null
            ]
        );

        return res.status(201).json({
            success: true,
            message: 'Dispositif associé au compte avec succès',
            device: result.rows[0]
        });

    } catch (error) {
        console.error('Erreur /add_device :', error);
        return res.status(500).json({
            success: false,
            message: 'Erreur interne du serveur'
        });
    }
});

// 2. Récupérer les dispositifs de l'utilisateur connecté
app.get('/my_devices', authMiddleware, async (req, res) => {
    try {
        const userId = req.user.userId;

        const result = await pool.query(
            `SELECT d.id,
                    d.device_serial_nbr,
                    d.device_name,
                    d.device_model,
                    d.device_status,
                    d.location_id,
                    l.name AS location_name,
                    COALESCE(d.device_events, '[]'::jsonb) AS device_events,
                    d.created_at
             FROM devices d
             LEFT JOIN locations l ON d.location_id = l.id
             WHERE d.user_id = $1
             ORDER BY d.created_at DESC`,
            [userId]
        );

        return res.status(200).json({
            success: true,
            count: result.rows.length,
            devices: result.rows
        });

    } catch (error) {
        console.error('Erreur /my_devices :', error);
        return res.status(500).json({
            success: false,
            message: 'Erreur lors de la récupération des dispositifs'
        });
    }
});
// 3. Modifier le statut d'un dispositif (locked, unlocked, alarm_ongoing) et envoyer commande MQTT
app.put('/update_device_status', authMiddleware, async (req, res) => {
    try {
        const { device_serial_nbr, device_status } = req.body;

        if (!device_serial_nbr || !device_status) {
            return res.status(400).json({
                success: false,
                message: 'device_serial_nbr et device_status sont obligatoires'
            });
        }

        const cleanStatus = device_status.trim();
        if (!VALID_DEVICE_STATUSES.includes(cleanStatus)) {
            return res.status(400).json({
                success: false,
                message: `Statut invalide. Valeurs autorisées: ${VALID_DEVICE_STATUSES.join(', ')}`
            });
        }

        const cleanSerial = device_serial_nbr.trim();
        const eventTitle = cleanStatus === 'locked' ? 'Système armé' : (cleanStatus === 'alarm_ongoing' ? 'Alarme en cours !' : 'Système désarmé');
        const eventDesc = `Le statut du dispositif est passé à "${cleanStatus}".`;
        const eventSeverity = cleanStatus === 'alarm_ongoing' ? 'critical' : 'info';
        const nowIso = new Date().toISOString();

        // Création de l'objet événement JSONB (rétrocompatibilité)
        const statusEvent = {
            id: `evt_${Date.now()}`,
            event_type: `STATUS_${cleanStatus.toUpperCase()}`,
            title: eventTitle,
            description: eventDesc,
            timestamp: nowIso,
            severity: eventSeverity
        };

        const result = await pool.query(
            `UPDATE devices
             SET device_status = $1,
                 device_events = COALESCE(device_events, '[]'::jsonb) || $2::jsonb
             WHERE device_serial_nbr = $3 AND user_id = $4
             RETURNING id, device_serial_nbr, device_name, device_status, device_events`,
            [cleanStatus, JSON.stringify([statusEvent]), cleanSerial, req.user.userId]
        );

        if (result.rowCount === 0) {
            return res.status(404).json({
                success: false,
                message: 'Dispositif introuvable ou non autorisé'
            });
        }

        const device = result.rows[0];

        // Insertion dans la table relationnelle events
        try {
            await pool.query(
                `INSERT INTO events (device_id, device_sn, event_type, title, description, timestamp, severity)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)`,
                [device.id, cleanSerial, `STATUS_${cleanStatus.toUpperCase()}`, eventTitle, eventDesc, nowIso, eventSeverity]
            );
        } catch (dbErr) {
            console.error('⚠️ [DB] Erreur insertion event dans table events :', dbErr.message);
        }

        // Envoi de la commande MQTT sur le canal "device_control" si armement ou désarmement
        let mqttSent = false;
        if (cleanStatus === 'locked' || cleanStatus === 'unlocked') {
            const command = cleanStatus === 'locked' ? 'ARM' : 'DISARM';
            try {
                await sendDeviceCommand(cleanSerial, command, { user_id: req.user.userId });
                mqttSent = true;
            } catch (mqttErr) {
                console.error(`⚠️ [MQTT] Échec envoi commande ${command} sur device_control :`, mqttErr.message);
            }
        }

        return res.status(200).json({
            success: true,
            message: 'Statut du dispositif mis à jour avec succès',
            mqtt_command_sent: mqttSent,
            device
        });

    } catch (error) {
        console.error('Erreur /update_device_status :', error);
        return res.status(500).json({
            success: false,
            message: 'Erreur interne du serveur'
        });
    }
});

// 3.1. Route dédiée : Armer le dispositif (via REST + MQTT "device_control")
app.post('/api/device/arm', authMiddleware, async (req, res) => {
    try {
        const serial = (req.body.device_serial_nbr || req.body.device_sn || '').trim();
        if (!serial) {
            return res.status(400).json({ success: false, message: 'device_serial_nbr ou device_sn obligatoire' });
        }

        // Vérification de la propriété du dispositif
        const devCheck = await pool.query(
            `SELECT id, device_serial_nbr, device_name FROM devices WHERE device_serial_nbr = $1 AND user_id = $2`,
            [serial, req.user.userId]
        );

        if (devCheck.rows.length === 0) {
            return res.status(404).json({ success: false, message: 'Dispositif introuvable ou non autorisé' });
        }

        const device = devCheck.rows[0];
        const nowIso = new Date().toISOString();

        // Mise à jour DB (statut locked)
        const statusEvent = {
            id: `evt_${Date.now()}`,
            event_type: 'STATUS_LOCKED',
            title: 'Système armé',
            description: 'Armement demandé via l\'application mobile',
            timestamp: nowIso,
            severity: 'info'
        };

        await pool.query(
            `UPDATE devices
             SET device_status = 'locked',
                 device_events = COALESCE(device_events, '[]'::jsonb) || $1::jsonb
             WHERE id = $2`,
            [JSON.stringify([statusEvent]), device.id]
        );

        await pool.query(
            `INSERT INTO events (device_id, device_sn, event_type, title, description, timestamp, severity)
             VALUES ($1, $2, 'STATUS_LOCKED', 'Système armé', 'Armement demandé via l''application mobile', $3, 'info')`,
            [device.id, serial, nowIso]
        );

        // Envoi MQTT
        const mqttResult = await sendDeviceCommand(serial, 'ARM', { user_id: req.user.userId });

        return res.status(200).json({
            success: true,
            message: 'Dispositif armé avec succès et commande MQTT transmise',
            device_sn: serial,
            command: 'ARM',
            mqtt: mqttResult
        });
    } catch (error) {
        console.error('Erreur /api/device/arm :', error);
        return res.status(500).json({ success: false, message: error.message || 'Erreur interne du serveur' });
    }
});

// 3.2. Route dédiée : Désarmer le dispositif (via REST + MQTT "device_control")
app.post('/api/device/disarm', authMiddleware, async (req, res) => {
    try {
        const serial = (req.body.device_serial_nbr || req.body.device_sn || '').trim();
        if (!serial) {
            return res.status(400).json({ success: false, message: 'device_serial_nbr ou device_sn obligatoire' });
        }

        // Vérification de la propriété du dispositif
        const devCheck = await pool.query(
            `SELECT id, device_serial_nbr, device_name FROM devices WHERE device_serial_nbr = $1 AND user_id = $2`,
            [serial, req.user.userId]
        );

        if (devCheck.rows.length === 0) {
            return res.status(404).json({ success: false, message: 'Dispositif introuvable ou non autorisé' });
        }

        const device = devCheck.rows[0];
        const nowIso = new Date().toISOString();

        // Mise à jour DB (statut unlocked)
        const statusEvent = {
            id: `evt_${Date.now()}`,
            event_type: 'STATUS_UNLOCKED',
            title: 'Système désarmé',
            description: 'Désarmement demandé via l\'application mobile',
            timestamp: nowIso,
            severity: 'info'
        };

        await pool.query(
            `UPDATE devices
             SET device_status = 'unlocked',
                 device_events = COALESCE(device_events, '[]'::jsonb) || $1::jsonb
             WHERE id = $2`,
            [JSON.stringify([statusEvent]), device.id]
        );

        await pool.query(
            `INSERT INTO events (device_id, device_sn, event_type, title, description, timestamp, severity)
             VALUES ($1, $2, 'STATUS_UNLOCKED', 'Système désarmé', 'Désarmement demandé via l''application mobile', $3, 'info')`,
            [device.id, serial, nowIso]
        );

        // Envoi MQTT
        const mqttResult = await sendDeviceCommand(serial, 'DISARM', { user_id: req.user.userId });

        return res.status(200).json({
            success: true,
            message: 'Dispositif désarmé avec succès et commande MQTT transmise',
            device_sn: serial,
            command: 'DISARM',
            mqtt: mqttResult
        });
    } catch (error) {
        console.error('Erreur /api/device/disarm :', error);
        return res.status(500).json({ success: false, message: error.message || 'Erreur interne du serveur' });
    }
});

// 4. Ajouter un événement au journal du dispositif
app.post('/add_device_event', authMiddleware, async (req, res) => {
    try {
        const { device_serial_nbr, event_type, title, description, severity, details } = req.body;

        if (!device_serial_nbr || !event_type) {
            return res.status(400).json({
                success: false,
                message: 'device_serial_nbr et event_type sont obligatoires'
            });
        }

        // Construction de l'objet événement complet pour l'application Android
        const newEvent = {
            id: `evt_${Date.now()}_${crypto.randomBytes(2).toString('hex')}`,
            event_type: event_type.trim(),
            title: title ? title.trim() : event_type.trim(),
            description: description ? description.trim() : (details ? JSON.stringify(details) : ''),
            timestamp: new Date().toISOString(),
            severity: VALID_SEVERITIES.includes(severity) ? severity : 'info'
        };

        const result = await pool.query(
            `UPDATE devices
             SET device_events = COALESCE(device_events, '[]'::jsonb) || $1::jsonb
             WHERE device_serial_nbr = $2 AND user_id = $3
             RETURNING id, device_serial_nbr, device_name, device_events`,
            [JSON.stringify([newEvent]), device_serial_nbr.trim(), req.user.userId]
        );

        if (result.rowCount === 0) {
            return res.status(404).json({
                success: false,
                message: 'Dispositif introuvable ou non autorisé'
            });
        }

        return res.status(201).json({
            success: true,
            message: 'Événement ajouté avec succès',
            event: newEvent,
            device: result.rows[0]
        });

    } catch (error) {
        console.error('Erreur /add_device_event :', error);
        return res.status(500).json({
            success: false,
            message: 'Erreur interne du serveur'
        });
    }
});

// 5. Récupérer les événements d'un dispositif spécifique (table relationnelle 'events' + JSONB)
app.get('/device_events/:serial', authMiddleware, async (req, res) => {
    try {
        const { serial } = req.params;
        const userId = req.user.userId;

        const devResult = await pool.query(
            `SELECT id, device_serial_nbr, device_name, COALESCE(device_events, '[]'::jsonb) AS device_events
             FROM devices
             WHERE device_serial_nbr = $1 AND user_id = $2`,
            [serial.trim(), userId]
        );

        if (devResult.rows.length === 0) {
            return res.status(404).json({
                success: false,
                message: 'Dispositif introuvable ou non associé à votre compte'
            });
        }

        const device = devResult.rows[0];

        // Récupération des événements depuis la table events
        const eventsResult = await pool.query(
            `SELECT id, device_id, device_sn, event_type, title, description, timestamp, severity, created_at
             FROM events
             WHERE device_id = $1 OR device_sn = $2
             ORDER BY timestamp DESC`,
            [device.id, serial.trim()]
        );

        // Si la table events contient des entrées, on les renvoie, sinon on renvoie device_events
        const eventsList = eventsResult.rows.length > 0 ? eventsResult.rows : device.device_events;

        return res.status(200).json({
            success: true,
            device_serial_nbr: device.device_serial_nbr,
            device_name: device.device_name,
            total_events: eventsList.length,
            events: eventsList
        });

    } catch (error) {
        console.error('Erreur /device_events/:serial :', error);
        return res.status(500).json({
            success: false,
            message: 'Erreur interne du serveur'
        });
    }
});

// 6. Supprimer un dispositif
app.post('/delete_device', authMiddleware, async (req, res) => {
    try {
        const { device_serial_nbr } = req.body || {};

        if (typeof device_serial_nbr !== 'string' || !device_serial_nbr.trim()) {
            return res.status(400).json({
                status: 'error',
                code: 'INVALID_DEVICE_DATA',
                message: 'Numéro de série obligatoire'
            });
        }

        const userId = req.user.userId;

        const result = await pool.query(
            `DELETE FROM devices
             WHERE device_serial_nbr = $1
             AND user_id = $2
             RETURNING device_serial_nbr, device_name, device_model`,
            [device_serial_nbr.trim(), userId]
        );

        if (result.rowCount === 0) {
            return res.status(404).json({
                status: 'error',
                code: 'DEVICE_NOT_FOUND',
                message: 'Dispositif introuvable ou non associé à votre compte'
            });
        }

        return res.status(200).json({
            status: 'success',
            message: 'Dispositif supprimé avec succès',
            device: result.rows[0]
        });

    } catch (error) {
        console.error('Erreur /delete_device :', error);
        return res.status(500).json({
            status: 'error',
            code: 'INTERNAL_SERVER_ERROR',
            message: 'Erreur interne du serveur'
        });
    }
});

// Route de test JSON
app.post('/test_json', (req, res) => {
    return res.json({
        status: 'success',
        body_received: req.body
    });
});

// Démarrage serveur
app.listen(PORT, () => {
    console.log(`Serveur démarré sur http://localhost:${PORT}`);
    // Initialisation du client MQTT (connexion, écoute alarm_system, tables)
    initMqtt();
});