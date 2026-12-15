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

const path = require('path');
const fs = require('fs');
const multer = require('multer');
const nodemailer = require('nodemailer');
const admin = require('firebase-admin');

// =====================================================
// CONFIGURATION TRANSPORTEUR E-MAIL (SMTP - Mot de passe oublié)
// =====================================================
const mailTransporter = nodemailer.createTransport({
    host: process.env.SMTP_HOST || 'smtp.gmail.com',
    port: Number(process.env.SMTP_PORT) || 587,
    secure: Number(process.env.SMTP_PORT) === 465,
    auth: {
        user: process.env.SMTP_USER,
        pass: process.env.SMTP_PASS
    }
});

// Initialisation sécurisée de Firebase Admin (si serviceAccountKey.json ou GOOGLE_APPLICATION_CREDENTIALS présent)
let firebaseAdminReady = false;
try {
    const serviceAccountPath = path.join(__dirname, 'serviceAccountKey.json');
    if (fs.existsSync(serviceAccountPath)) {
        const serviceAccount = require(serviceAccountPath);
        if (!admin.apps.length) {
            admin.initializeApp({ credential: admin.credential.cert(serviceAccount) });
        }
        firebaseAdminReady = true;
        console.log('✓ [Firebase Admin] Initialisé avec serviceAccountKey.json (vérification serveur active)');
    } else if (process.env.GOOGLE_APPLICATION_CREDENTIALS) {
        if (!admin.apps.length) {
            admin.initializeApp({ credential: admin.credential.applicationDefault() });
        }
        firebaseAdminReady = true;
        console.log('✓ [Firebase Admin] Initialisé avec GOOGLE_APPLICATION_CREDENTIALS');
    } else {
        console.warn('⚠️ [Firebase Admin] serviceAccountKey.json absent : placez-le dans Alarm_Backend/ pour activer la vérification cryptographique des tokens Firebase.');
    }
} catch (fbInitErr) {
    console.warn('⚠️ [Firebase Admin] Erreur initialisation :', fbInitErr.message);
}

// Dossier public pour héberger les avatars en mode local
const uploadsDir = path.join(__dirname, 'public', 'uploads', 'avatars');
if (!fs.existsSync(uploadsDir)) {
    fs.mkdirSync(uploadsDir, { recursive: true });
}

// Middlewares globaux
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use('/public', express.static(path.join(__dirname, 'public')));

// Configuration Multer pour l'upload local de l'avatar
const avatarStorage = multer.diskStorage({
    destination: (req, file, cb) => {
        cb(null, uploadsDir);
    },
    filename: (req, file, cb) => {
        const fname = req.query.filename || `avatar-${Date.now()}.jpg`;
        cb(null, fname);
    }
});
const uploadAvatarMiddleware = multer({ storage: avatarStorage, limits: { fileSize: 10 * 1024 * 1024 } });

// Valeurs autorisées
const VALID_DEVICE_STATUSES = ['locked', 'unlocked', 'alarm_ongoing'];
const VALID_SEVERITIES = ['info', 'warning', 'critical'];

// Migration automatique : s'assurer que les colonnes fcm_token et phone existent dans users
pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS fcm_token TEXT;')
    .then(() => console.log('✓ [DB] Colonne fcm_token prête dans la table users'))
    .catch(err => console.warn('⚠️ [DB] Vérification fcm_token :', err.message));

pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS phone VARCHAR(50);')
    .then(() => console.log('✓ [DB] Colonne phone prête dans la table users'))
    .catch(err => console.warn('⚠️ [DB] Vérification phone :', err.message));

pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_image_id TEXT;')
    .then(() => console.log('✓ [DB] Colonne avatar_image_id prête dans la table users'))
    .catch(err => console.warn('⚠️ [DB] Vérification avatar_image_id :', err.message));

pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_url TEXT;')
    .then(() => console.log('✓ [DB] Colonne avatar_url prête dans la table users'))
    .catch(err => console.warn('⚠️ [DB] Vérification avatar_url :', err.message));

pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS firebase_uid TEXT;')
    .then(() => console.log('✓ [DB] Colonne firebase_uid prête dans la table users'))
    .catch(err => console.warn('⚠️ [DB] Vérification firebase_uid :', err.message));

pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verified BOOLEAN DEFAULT TRUE;')
    .then(() => console.log('✓ [DB] Colonne email_verified prête dans la table users'))
    .catch(err => console.warn('⚠️ [DB] Vérification email_verified :', err.message));

pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS verification_token_hash TEXT;')
    .then(() => console.log('✓ [DB] Colonne verification_token_hash prête dans la table users'))
    .catch(err => console.warn('⚠️ [DB] Vérification verification_token_hash :', err.message));

pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS verification_token_expires TIMESTAMP;')
    .then(() => console.log('✓ [DB] Colonne verification_token_expires prête dans la table users'))
    .catch(err => console.warn('⚠️ [DB] Vérification verification_token_expires :', err.message));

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
        const { name, email, password, phone, firebase_uid, firebase_id_token, email_verified } = req.body;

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
        const cleanPhone = (phone && typeof phone === 'string') ? phone.trim() : null;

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

        // Vérification obligatoire de la validation d'e-mail Firebase Authentication
        let verifiedFirebaseUid = (typeof firebase_uid === 'string' && firebase_uid.trim()) ? firebase_uid.trim() : null;
        let isEmailVerified = Boolean(email_verified);

        if (firebaseAdminReady && firebase_id_token && typeof firebase_id_token === 'string' && firebase_id_token.trim()) {
            try {
                const decodedToken = await admin.auth().verifyIdToken(firebase_id_token.trim());
                if (!decodedToken.email_verified) {
                    return res.status(403).json({
                        success: false,
                        message: 'Adresse email non vérifiée. Veuillez cliquer sur le lien reçu par email.'
                    });
                }
                if (decodedToken.email && decodedToken.email.toLowerCase() !== cleanEmail) {
                    return res.status(403).json({
                        success: false,
                        message: 'L’adresse email ne correspond pas au compte vérifié.'
                    });
                }
                verifiedFirebaseUid = decodedToken.uid;
                isEmailVerified = true;
            } catch (fbErr) {
                console.error('Erreur vérification Firebase ID Token :', fbErr.message);
                return res.status(401).json({
                    success: false,
                    message: 'Jeton Firebase invalide ou expiré. Veuillez réessayer.'
                });
            }
        } else if (!isEmailVerified) {
            return res.status(403).json({
                success: false,
                message: 'Veuillez valider votre adresse email via le lien Firebase avant de finaliser votre inscription.'
            });
        }

        const passwordHash = await bcrypt.hash(password, 12);

        // Si le compte existe déjà mais n'était pas encore marqué email_verified = TRUE, l'activer
        const existingUser = await pool.query(
            `SELECT id, email_verified FROM users WHERE email = $1`,
            [cleanEmail]
        );

        let savedUser;
        if (existingUser.rows.length > 0) {
            if (existingUser.rows[0].email_verified === false) {
                const upd = await pool.query(
                    `UPDATE users
                     SET name = $1, password_hash = $2, phone = COALESCE($3, phone),
                         firebase_uid = COALESCE($4, firebase_uid),
                         email_verified = TRUE
                     WHERE id = $5
                     RETURNING id, name, email, phone, firebase_uid, email_verified, created_at`,
                    [cleanName, passwordHash, cleanPhone, verifiedFirebaseUid, existingUser.rows[0].id]
                );
                savedUser = upd.rows[0];
            } else {
                return res.status(409).json({
                    success: false,
                    message: 'Cette adresse email est déjà utilisée'
                });
            }
        } else {
            const ins = await pool.query(
                `INSERT INTO users (name, email, password_hash, phone, firebase_uid, email_verified)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 RETURNING id, name, email, phone, firebase_uid, email_verified, created_at`,
                [cleanName, cleanEmail, passwordHash, cleanPhone, verifiedFirebaseUid, isEmailVerified]
            );
            savedUser = ins.rows[0];
        }

        console.log(`✅ [REGISTER] Utilisateur enregistré en base PostgreSQL : ${savedUser.email} (ID: ${savedUser.id})`);

        res.status(201).json({
            success: true,
            message: 'Compte créé et e-mail vérifié avec succès',
            user: savedUser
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

// =====================================================
// SYNCHRONISATION MOT DE PASSE / COMPTE VÉRIFIÉ FIREBASE -> POSTGRESQL
// =====================================================
app.post('/api/sync-firebase-password', async (req, res) => {
    try {
        const { name, email, phone, password, firebase_uid, firebase_id_token } = req.body;

        if (typeof email !== 'string' || typeof password !== 'string' || !email.trim() || !password) {
            return res.status(400).json({ success: false, message: 'Email et mot de passe obligatoires' });
        }
        if (password.length < 6) {
            return res.status(400).json({ success: false, message: 'Le mot de passe doit contenir au moins 6 caractères' });
        }

        const cleanEmail = email.trim().toLowerCase();
        let verifiedUid = (typeof firebase_uid === 'string' && firebase_uid.trim()) ? firebase_uid.trim() : null;

        if (firebaseAdminReady && firebase_id_token && typeof firebase_id_token === 'string' && firebase_id_token.trim()) {
            try {
                const decoded = await admin.auth().verifyIdToken(firebase_id_token.trim());
                if (decoded.email && decoded.email.toLowerCase() !== cleanEmail) {
                    return res.status(403).json({ success: false, message: 'Email non conforme au jeton Firebase' });
                }
                verifiedUid = decoded.uid;
            } catch (fbErr) {
                return res.status(401).json({ success: false, message: 'Jeton Firebase invalide' });
            }
        }

        const passwordHash = await bcrypt.hash(password, 12);
        const existing = await pool.query('SELECT id FROM users WHERE email = $1', [cleanEmail]);

        if (existing.rows.length > 0) {
            await pool.query(
                `UPDATE users
                 SET password_hash = $1,
                     firebase_uid = COALESCE($2, firebase_uid),
                     email_verified = TRUE
                 WHERE id = $3`,
                [passwordHash, verifiedUid, existing.rows[0].id]
            );
            console.log(`✅ [FIREBASE_SYNC] Mot de passe synchronisé dans PostgreSQL pour ${cleanEmail}`);
            return res.status(200).json({ success: true, message: 'Mot de passe synchronisé avec succès' });
        } else {
            const cleanName = (typeof name === 'string' && name.trim()) ? name.trim() : cleanEmail.split('@')[0];
            const cleanPhone = (typeof phone === 'string' && phone.trim()) ? phone.trim() : null;
            await pool.query(
                `INSERT INTO users (name, email, password_hash, phone, firebase_uid, email_verified)
                 VALUES ($1, $2, $3, $4, $5, TRUE)`,
                [cleanName, cleanEmail, passwordHash, cleanPhone, verifiedUid]
            );
            console.log(`✅ [FIREBASE_SYNC] Compte créé dans PostgreSQL pour ${cleanEmail}`);
            return res.status(201).json({ success: true, message: 'Compte synchronisé avec succès' });
        }
    } catch (error) {
        console.error('Erreur /api/sync-firebase-password :', error.message);
        return res.status(500).json({ success: false, message: 'Erreur interne lors de la synchronisation' });
    }
});

app.post('/api/login', async (req, res) => {
    try {
        const { email, password, fcm_token } = req.body;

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
            `SELECT id, name, email, phone, avatar_url, avatar_image_id, password_hash, firebase_uid, email_verified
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

        // Si l'e-mail n'était pas encore marqué vérifié en base, mais que Firebase vient de confirmer la vérification
        if (user.email_verified === false) {
            if (req.body.firebase_email_verified === true) {
                await pool.query('UPDATE users SET email_verified = TRUE WHERE id = $1', [user.id]);
                console.log(`✅ [LOGIN] email_verified mis à TRUE pour ${user.email}`);
            } else {
                return res.status(403).json({
                    success: false,
                    message: 'Veuillez valider votre adresse email en cliquant sur le lien reçu par email avant de vous connecter.'
                });
            }
        }

        // Si un token Firebase Cloud Messaging (fcm_token) est transmis au login, on l'enregistre
        if (fcm_token && typeof fcm_token === 'string' && fcm_token.trim()) {
            try {
                await pool.query('UPDATE users SET fcm_token = $1 WHERE id = $2', [fcm_token.trim(), user.id]);
                console.log(`✓ [FCM] Token Firebase mis à jour pour l'utilisateur ${user.id} (${user.email}) lors du login`);
            } catch (fcmErr) {
                console.warn(`⚠️ [FCM] Erreur mise à jour token FCM au login pour user ${user.id} :`, fcmErr.message);
            }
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
                email: user.email,
                phone: user.phone || null,
                avatar_url: user.avatar_url || null,
                avatar_image_id: user.avatar_image_id || null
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
            `SELECT id, name, email, phone, avatar_image_id, avatar_url, created_at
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

// Mise à jour des informations du profil (nom, téléphone, email)
app.post('/api/update-profile', authMiddleware, async (req, res) => {
    try {
        const { name, phone, email } = req.body;
        const userId = req.user.userId;
        const updates = [];
        const values = [];
        let idx = 1;

        if (name !== undefined) {
            updates.push(`name = $${idx++}`);
            values.push(name.trim());
        }
        if (phone !== undefined) {
            updates.push(`phone = $${idx++}`);
            values.push(phone.trim());
        }
        if (email !== undefined && email.trim()) {
            updates.push(`email = $${idx++}`);
            values.push(email.trim().toLowerCase());
        }

        if (updates.length === 0) {
            return res.status(400).json({ success: false, message: 'Aucune donnée à mettre à jour' });
        }

        values.push(userId);
        await pool.query(
            `UPDATE users SET ${updates.join(', ')} WHERE id = $${idx}`,
            values
        );

        const updated = await pool.query('SELECT id, name, email, phone FROM users WHERE id = $1', [userId]);

        return res.json({
            success: true,
            message: 'Profil mis à jour avec succès',
            user: updated.rows[0]
        });
    } catch (error) {
        console.error('Erreur update-profile :', error.message);
        return res.status(500).json({ success: false, message: 'Erreur lors de la mise à jour du profil' });
    }
});

// Changement de mot de passe sécurisé (authentifié)
app.post('/api/change-password', authMiddleware, async (req, res) => {
    try {
        const { currentPassword, newPassword } = req.body;
        const userId = req.user.userId;

        if (!currentPassword || !newPassword || newPassword.length < 8) {
            return res.status(400).json({
                success: false,
                message: 'Le nouveau mot de passe doit comporter au moins 8 caractères'
            });
        }

        const userRes = await pool.query('SELECT password_hash FROM users WHERE id = $1', [userId]);
        if (userRes.rows.length === 0) {
            return res.status(404).json({ success: false, message: 'Utilisateur introuvable' });
        }

        const match = await bcrypt.compare(currentPassword, userRes.rows[0].password_hash);
        if (!match) {
            return res.status(400).json({ success: false, message: 'Mot de passe actuel incorrect' });
        }

        const newHash = await bcrypt.hash(newPassword, 12);
        await pool.query('UPDATE users SET password_hash = $1 WHERE id = $2', [newHash, userId]);

        return res.json({ success: true, message: 'Mot de passe modifié avec succès' });
    } catch (error) {
        console.error('Erreur change-password :', error.message);
        return res.status(500).json({ success: false, message: 'Erreur lors du changement de mot de passe' });
    }
});

// Suppression de compte
app.post('/api/delete-account', authMiddleware, async (req, res) => {
    try {
        const userId = req.user.userId;
        await pool.query('DELETE FROM devices WHERE user_id = $1', [userId]);
        await pool.query('DELETE FROM locations WHERE user_id = $1', [userId]);
        await pool.query('DELETE FROM users WHERE id = $1', [userId]);

        return res.json({ success: true, message: 'Compte supprimé avec succès' });
    } catch (error) {
        console.error('Erreur delete-account :', error.message);
        return res.status(500).json({ success: false, message: 'Erreur lors de la suppression du compte' });
    }
});

// =====================================================
// SYNCHRONISATION DU TOKEN FIREBASE (FCM)
// =====================================================

app.post('/api/update-fcm-token', authMiddleware, async (req, res) => {
    try {
        const { fcm_token } = req.body;

        if (!fcm_token || typeof fcm_token !== 'string' || !fcm_token.trim()) {
            return res.status(400).json({
                success: false,
                message: 'Le fcm_token est requis'
            });
        }

        const userId = req.user.userId;
        await pool.query('UPDATE users SET fcm_token = $1 WHERE id = $2', [fcm_token.trim(), userId]);
        console.log(`✓ [FCM] Token Firebase synchronisé pour l'utilisateur ${userId}`);

        return res.json({
            success: true,
            message: 'Token FCM mis à jour avec succès'
        });
    } catch (error) {
        console.error('Erreur mise à jour token FCM :', error.message);
        return res.status(500).json({
            success: false,
            message: 'Erreur interne lors de la mise à jour du token FCM'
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

// 5. Modifier un emplacement (nom et adresse)
app.post('/update_location', authMiddleware, async (req, res) => {
    try {
        const { location_id, name, address } = req.body || {};
        const userId = req.user.userId;

        if (!location_id || isNaN(Number(location_id))) {
            return res.status(400).json({
                success: false,
                message: 'location_id valide obligatoire'
            });
        }

        if (!name || typeof name !== 'string' || !name.trim()) {
            return res.status(400).json({
                success: false,
                message: 'Le nom de l’emplacement est obligatoire'
            });
        }

        const cleanLocationId = Number(location_id);
        const cleanName = name.trim();
        const cleanAddress = address && typeof address === 'string' ? address.trim() : null;

        const result = await pool.query(
            `UPDATE locations 
             SET name = $1, address = $2 
             WHERE id = $3 AND user_id = $4 
             RETURNING id, name, address`,
            [cleanName, cleanAddress, cleanLocationId, userId]
        );

        if (result.rowCount === 0) {
            return res.status(404).json({
                success: false,
                message: 'Emplacement introuvable ou non autorisé'
            });
        }

        return res.status(200).json({
            success: true,
            message: 'Emplacement mis à jour avec succès',
            location: result.rows[0]
        });

    } catch (error) {
        console.error('Erreur /update_location :', error);
        return res.status(500).json({
            success: false,
            message: 'Erreur interne lors de la modification de l’emplacement'
        });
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



// ======================================================
// 2. RÉCUPÉRER LES DISPOSITIFS DE L'UTILISATEUR CONNECTÉ
// ======================================================

app.get('/my_devices', authMiddleware, async (req, res) => {
    try {

        // Identifiant de l'utilisateur extrait du JWT
        const userId = req.user.userId;

        const result = await pool.query(
            `SELECT
                d.id,
                d.device_serial_nbr,
                d.device_name,
                d.device_model,
                d.device_status,
                d.location_id,
                l.name AS location_name,

                -- Garantir un tableau JSON pour les événements
                CASE
                    WHEN jsonb_typeof(d.device_events) = 'array'
                    THEN d.device_events
                    ELSE '[]'::jsonb
                END AS device_events,

                d.created_at

             FROM devices d

             LEFT JOIN locations l
                ON d.location_id = l.id

             WHERE d.user_id = $1

             ORDER BY d.created_at DESC`,
            [userId]
        );

        // Journal de contrôle des événements
        console.log('=== /my_devices ===');

        result.rows.forEach(device => {
            console.log(
                'Dispositif:', device.device_serial_nbr,
                '| ID:', device.id,
                '| Événements:',
                device.device_events.length
            );
        });

        // Réponse JSON envoyée à Android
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


// Helper : normalise le mode d'activation / désactivation ("par keypad", "par mobile", "par application")
function formatDisarmModeLabel(rawMode) {
    if (!rawMode || typeof rawMode !== 'string') return 'par application';
    const m = rawMode.trim().toLowerCase();
    if (m.includes('keypad') || m.includes('clavier') || m.includes('pin') || m.includes('code')) {
        return 'par keypad';
    }
    if (m.includes('gsm') || m.includes('sms') || m.includes('call') || m.includes('appel')
        || m.includes('sim') || m.includes('tel') || m.includes('mobile')
        || m.includes('phone') || m.includes('téléphone') || m.includes('telephone') || m.includes('notif')) {
        return 'par mobile';
    }
    if (m.includes('app') || m.includes('application')) {
        return 'par application';
    }
    return `par ${rawMode.trim()}`;
}

// 3. Modifier le statut d'un dispositif (locked, unlocked, alarm_ongoing) et envoyer commande MQTT
app.put('/update_device_status', authMiddleware, async (req, res) => {
    try {
        const { device_serial_nbr, device_status, disarm_mode, mode, was_alarm, description } = req.body;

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

        // Vérifier le statut précédent pour savoir si l'alarme était enclenchée
        const prevRes = await pool.query(
            `SELECT id, device_status FROM devices WHERE UPPER(device_serial_nbr) = UPPER($1) AND user_id = $2`,
            [cleanSerial, req.user.userId]
        );
        if (prevRes.rowCount === 0) {
            return res.status(404).json({
                success: false,
                message: 'Dispositif introuvable ou non autorisé'
            });
        }
        const prevStatus = prevRes.rows[0].device_status;
        const isDeactivatingAlarm = cleanStatus === 'unlocked' && (prevStatus === 'alarm_ongoing' || was_alarm === true || was_alarm === 'true');
        const modeLabel = formatDisarmModeLabel(disarm_mode || mode || 'application');

        let eventType;
        let eventTitle;
        let eventDesc;
        let eventSeverity = 'info';

        if (cleanStatus === 'alarm_ongoing') {
            eventType = 'ALARM_ACTIVATED';
            eventTitle = 'Alarme activée';
            eventDesc = (typeof description === 'string' && description.trim()) ? description.trim() : 'Alarme activée sur le dispositif';
            eventSeverity = 'critical';
        } else if (isDeactivatingAlarm) {
            eventType = 'ALARM_DEACTIVATED';
            eventTitle = 'Alarme désactivée';
            eventDesc = `Alarme désactivée ${modeLabel}`;
        } else if (cleanStatus === 'locked') {
            eventType = 'STATUS_LOCKED';
            eventTitle = 'Système armé';
            eventDesc = `Système armé ${modeLabel}`;
        } else {
            eventType = 'STATUS_UNLOCKED';
            eventTitle = 'Système désarmé';
            eventDesc = `Système désarmé ${modeLabel}`;
        }

        const nowIso = new Date().toISOString();

        // Création de l'objet événement JSONB (rétrocompatibilité)
        const statusEvent = {
            id: `evt_${Date.now()}`,
            event_type: eventType,
            title: eventTitle,
            description: eventDesc,
            disarm_mode: cleanStatus === 'unlocked' ? modeLabel : undefined,
            timestamp: nowIso,
            severity: eventSeverity
        };

        const result = await pool.query(
            `UPDATE devices
             SET device_status = $1,
                 device_events = COALESCE(device_events, '[]'::jsonb) || $2::jsonb
             WHERE id = $3
             RETURNING id, device_serial_nbr, device_name, device_status, device_events`,
            [cleanStatus, JSON.stringify([statusEvent]), prevRes.rows[0].id]
        );

        const device = result.rows[0];

        // Insertion dans la table relationnelle events
        try {
            await pool.query(
                `INSERT INTO events (device_id, device_sn, event_type, title, description, timestamp, severity)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)`,
                [device.id, device.device_serial_nbr, eventType, eventTitle, eventDesc, nowIso, eventSeverity]
            );
        } catch (dbErr) {
            console.error('⚠️ [DB] Erreur insertion event dans table events :', dbErr.message);
        }

        // Envoi de la commande MQTT vers le canal dédié "avempace/<serial_Nbr>" si armement ou désarmement
        let mqttSent = false;
        if (cleanStatus === 'locked' || cleanStatus === 'unlocked') {
            const command = cleanStatus === 'locked' ? 'ARM' : 'DISARM';
            try {
                await sendDeviceCommand(device.device_serial_nbr, command, { user_id: req.user.userId });
                mqttSent = true;
            } catch (mqttErr) {
                console.error(`⚠️ [MQTT] Échec envoi commande ${command} vers avempace/${device.device_serial_nbr} :`, mqttErr.message);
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
             WHERE UPPER(device_serial_nbr) = UPPER($2) AND user_id = $3
             RETURNING id, device_serial_nbr, device_name, device_events`,
            [JSON.stringify([newEvent]), device_serial_nbr.trim(), req.user.userId]
        );

        if (result.rowCount === 0) {
            return res.status(404).json({
                success: false,
                message: 'Dispositif introuvable ou non autorisé'
            });
        }

        const updatedDevice = result.rows[0];
        // Insérer également dans la table relationnelle events pour l'onglet Notifications
        try {
            await pool.query(
                `INSERT INTO events (device_id, device_sn, event_type, title, description, timestamp, severity)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)`,
                [
                    updatedDevice.id,
                    updatedDevice.device_serial_nbr,
                    newEvent.event_type,
                    newEvent.title,
                    newEvent.description,
                    newEvent.timestamp,
                    newEvent.severity
                ]
            );
        } catch (dbErr) {
            console.error('⚠️ [DB] Erreur insertion /add_device_event dans table events :', dbErr.message);
        }

        return res.status(201).json({
            success: true,
            message: 'Événement ajouté avec succès',
            event: newEvent,
            device: updatedDevice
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
             WHERE UPPER(device_serial_nbr) = UPPER($1) AND user_id = $2`,
            [serial.trim(), userId]
        );

        if (devResult.rows.length === 0) {
            return res.status(404).json({
                success: false,
                message: 'Dispositif introuvable ou non associé à votre compte'
            });
        }

        const device = devResult.rows[0];

        // Récupération des événements depuis la table events (avec repli sécurisé sur device_events)
        let eventsList = Array.isArray(device.device_events) ? device.device_events : [];
        try {
            const eventsResult = await pool.query(
                `SELECT id, device_id, device_sn, event_type, title, description, timestamp, severity, created_at
                 FROM events
                 WHERE device_id = $1 OR UPPER(device_sn) = UPPER($2)
                 ORDER BY timestamp DESC`,
                [device.id, serial.trim()]
            );
            if (eventsResult.rows.length > 0) {
                eventsList = eventsResult.rows;
            }
        } catch (eventsErr) {
            console.warn('⚠️ [DB] Table events indisponible, repli sur device_events :', eventsErr.message);
        }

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


// (mailTransporter est configuré en haut du fichier index.js)

// =====================================================
// 1. ROUTE : DEMANDE DE RÉINITIALISATION (FORGOT PASSWORD)
// =====================================================
app.post('/api/forgot-password', async (req, res) => {
    try {
        const { email } = req.body;

        // Validation de base de l'email
        if (!email || typeof email !== 'string' || !email.trim()) {
            return res.status(400).json({
                success: false,
                message: 'Une adresse e-mail valide est obligatoire'
            });
        }

        const cleanEmail = email.trim().toLowerCase();

        // 1. Vérifier si l'utilisateur existe dans la table users
        const userResult = await pool.query(
            'SELECT id, name FROM users WHERE email = $1',
            [cleanEmail]
        );

        // RÈGLE ANTI-ÉNUMÉRATION CRITIQUE :
        // Si l'utilisateur n'existe pas, on renvoie QUAND MÊME un statut 200 avec le même message.
        // Cela empêche les pirates de tester quels e-mails sont inscrits dans l'application.
        if (userResult.rows.length === 0) {
            console.log(`[FORGOT_PASSWORD] Tentative pour e-mail inconnu : ${cleanEmail}`);
            return res.status(200).json({
                success: true,
                message: 'Si cette adresse existe, un e-mail a été envoyé.'
            });
        }

        const userName = userResult.rows[0].name || 'Utilisateur';

        // 2. Générer un code temporaire aléatoire cryptographiquement sûr (6 chiffres)
        const token = crypto.randomInt(100000, 999999).toString();

        // 3. Calculer le hash SHA-256 du code
        const tokenHash = crypto.createHash('sha256').update(token).digest('hex');

        // 4. Définir l'expiration à 15 minutes à partir de maintenant
        const expiresAt = new Date(Date.now() + 15 * 60 * 1000);

        // 5. Invalider tout ancien jeton pour cet e-mail et insérer le nouveau
        await pool.query('DELETE FROM password_resets WHERE email = $1', [cleanEmail]);
        await pool.query(
            `INSERT INTO password_resets (email, token_hash, expires_at)
             VALUES ($1, $2, $3)`,
            [cleanEmail, tokenHash, expiresAt]
        );

        // 6. Envoyer l'e-mail contenant le code en clair à l'utilisateur
        const mailOptions = {
            from: process.env.EMAIL_FROM || '"Alarm Security" <noreply@avempace-alarm.firebaseapp.com>',
            to: cleanEmail,
            subject: 'Réinitialisation de votre mot de passe',
            html: `
                <div style="font-family: Arial, sans-serif; line-height: 1.6; color: #333; max-width: 600px; margin: auto; padding: 20px; border: 1px solid #e0e0e0; border-radius: 8px;">
                    <h2 style="color: #1E1E1E;">Réinitialisation de mot de passe</h2>
                    <p>Bonjour <strong>${userName}</strong>,</p>
                    <p>Vous avez demandé la réinitialisation de votre mot de passe pour l'application Avempace Control.</p>
                    <p>Voici votre code de vérification temporaire :</p>
                    <div style="text-align: center; margin: 30px 0;">
                        <span style="font-size: 32px; font-weight: bold; letter-spacing: 6px; background-color: #f4f4f4; padding: 12px 24px; border-radius: 6px; border: 1px dashed #999;">
                            ${token}
                        </span>
                    </div>
                    <p style="color: #666; font-size: 13px;">Ce code est à usage unique et expirera dans <strong>15 minutes</strong>.</p>
                    <p style="color: #999; font-size: 12px; margin-top: 30px;">Si vous n'êtes pas à l'origine de cette demande, veuillez ignorer ce message en toute sécurité.</p>
                </div>
            `
        };

        // Envoi asynchrone (ou log en mode développement si SMTP non configuré)
        if (process.env.SMTP_USER) {
            await mailTransporter.sendMail(mailOptions);
            console.log(`[FORGOT_PASSWORD] E-mail envoyé avec succès à ${cleanEmail}`);
        } else {
            console.log(`[MODE DEV - SMTP NON CONFIGURÉ] Code pour ${cleanEmail} : ${token}`);
        }

        // Réponse standardisée
        return res.status(200).json({
            success: true,
            message: 'Si cette adresse existe, un e-mail a été envoyé.'
        });

    } catch (error) {
        console.error('Erreur /api/forgot-password :', error);
        return res.status(500).json({
            success: false,
            message: 'Erreur interne lors du traitement de la demande'
        });
    }
});


// =====================================================
// 2. ROUTE : VALIDATION DU CODE ET NOUVEAU MOT DE PASSE (RESET PASSWORD)
// =====================================================
app.post('/api/reset-password', async (req, res) => {
    try {
        const { email, token, newPassword } = req.body;

        // Validation des champs reçus
        if (!email || !token || !newPassword) {
            return res.status(400).json({
                success: false,
                message: 'E-mail, code de réinitialisation et nouveau mot de passe sont obligatoires'
            });
        }

        const cleanEmail = email.trim().toLowerCase();
        const cleanToken = token.trim();

        if (newPassword.length < 8) {
            return res.status(400).json({
                success: false,
                message: 'Le nouveau mot de passe doit comporter au moins 8 caractères'
            });
        }

        // 1. Calculer le hash SHA-256 du jeton fourni par l'utilisateur
        const tokenHash = crypto.createHash('sha256').update(cleanToken).digest('hex');

        // 2. Rechercher un jeton valide, non expiré et correspondant à cet e-mail
        const resetQuery = await pool.query(
            `SELECT id FROM password_resets 
             WHERE email = $1 
               AND token_hash = $2 
               AND expires_at > NOW()`,
            [cleanEmail, tokenHash]
        );

        if (resetQuery.rows.length === 0) {
            return res.status(400).json({
                success: false,
                message: 'Code invalide ou expiré'
            });
        }

        // 3. Hacher le nouveau mot de passe avec bcrypt (cost factor 12)
        const passwordHash = await bcrypt.hash(newPassword, 12);

        // 4. Mettre à jour le mot de passe dans la table users
        await pool.query(
            'UPDATE users SET password_hash = $1 WHERE email = $2',
            [passwordHash, cleanEmail]
        );

        // 5. Supprimer immédiatement le jeton pour garantir l'USAGE UNIQUE
        await pool.query('DELETE FROM password_resets WHERE email = $1', [cleanEmail]);

        console.log(`[RESET_PASSWORD] Mot de passe réinitialisé avec succès pour ${cleanEmail}`);

        return res.status(200).json({
            success: true,
            message: 'Votre mot de passe a été réinitialisé avec succès.'
        });

    } catch (error) {
        console.error('Erreur /api/reset-password :', error);
        return res.status(500).json({
            success: false,
            message: 'Erreur interne lors de la réinitialisation du mot de passe'
        });
    }
});


// =====================================================
// GESTION DE L'AVATAR (CLOUDFLARE IMAGES & MODE LOCAL FALLBACK)
// =====================================================

// 1. Demande d'URL de téléversement à usage unique (Cloudflare Images direct_upload OU mode local automatique)
app.post("/api/profile/avatar/upload-url", authMiddleware, async (req, res) => {
    try {
        const hasCloudflare = process.env.CF_ACCOUNT_ID && process.env.CF_API_TOKEN;

        if (hasCloudflare) {
            // Mode Cloudflare Images officiel
            const response = await fetch(
                `https://api.cloudflare.com/client/v4/accounts/${process.env.CF_ACCOUNT_ID}/images/v2/direct_upload`,
                {
                    method: "POST",
                    headers: {
                        Authorization: `Bearer ${process.env.CF_API_TOKEN}`,
                    },
                }
            );

            const data = await response.json();
            if (!data.success) {
                console.error("Erreur Cloudflare direct_upload :", data.errors);
                return res.status(502).json({
                    success: false,
                    error: "Failed to get Cloudflare upload URL",
                    details: data.errors
                });
            }

            return res.json({
                success: true,
                uploadUrl: data.result.uploadURL,
                imageId: data.result.id,
            });
        } else {
            // Mode local automatique : fonctionne immédiatement sans configuration Cloudflare
            const host = req.get('host') || 'localhost:3000';
            const protocol = req.protocol || 'http';
            const localImageId = `avatar_user_${req.user.userId}_${Date.now()}.jpg`;
            const localUploadUrl = `${protocol}://${host}/api/profile/avatar/local-upload?filename=${localImageId}`;

            console.log(`ℹ️ [AVATAR] Mode local activé (variables Cloudflare non définies). UploadUrl : ${localUploadUrl}`);
            return res.json({
                success: true,
                uploadUrl: localUploadUrl,
                imageId: localImageId
            });
        }
    } catch (err) {
        console.error("Erreur interne upload-url :", err.message);
        return res.status(500).json({ success: false, error: err.message });
    }
});

// Endpoint recevant le téléversement multipart en mode local
app.post("/api/profile/avatar/local-upload", uploadAvatarMiddleware.single('file'), (req, res) => {
    try {
        if (!req.file) {
            return res.status(400).json({ success: false, error: "Aucun fichier image reçu" });
        }
        console.log(`✓ [AVATAR LOCAL] Fichier reçu avec succès : ${req.file.filename} (${req.file.size} octets)`);
        return res.json({
            success: true,
            result: {
                id: req.file.filename
            }
        });
    } catch (err) {
        console.error("Erreur upload local avatar :", err.message);
        return res.status(500).json({ success: false, error: err.message });
    }
});

// 2. Confirmer le téléversement, enregistrer le nouvel imageId en BDD et supprimer l'ancien avatar
app.post("/api/profile/avatar/confirm", authMiddleware, async (req, res) => {
    try {
        const { imageId } = req.body;
        const userId = req.user.userId;

        if (!imageId || typeof imageId !== 'string') {
            return res.status(400).json({ success: false, error: "imageId obligatoire" });
        }

        // Récupérer l'ancien avatar_image_id de l'utilisateur depuis la base de données
        const userRes = await pool.query('SELECT avatar_image_id FROM users WHERE id = $1', [userId]);
        const oldImageId = userRes.rows.length > 0 ? userRes.rows[0].avatar_image_id : null;

        let avatarUrl = "";
        const host = req.get('host') || 'localhost:3000';
        const protocol = req.protocol || 'http';

        if (imageId.startsWith('avatar_user_') || imageId.startsWith('avatar-') || imageId.endsWith('.jpg') || imageId.endsWith('.png')) {
            // Mode local : l'image est servie statiquement par Express
            avatarUrl = `${protocol}://${host}/public/uploads/avatars/${imageId}`;

            // Supprimer l'ancien fichier local s'il existe
            if (oldImageId && oldImageId !== imageId && (oldImageId.startsWith('avatar_user_') || oldImageId.startsWith('avatar-'))) {
                try {
                    const oldFilePath = path.join(uploadsDir, oldImageId);
                    if (fs.existsSync(oldFilePath)) {
                        fs.unlinkSync(oldFilePath);
                        console.log(`✓ [AVATAR LOCAL] Ancien avatar local supprimé : ${oldFilePath}`);
                    }
                } catch (delFileErr) {
                    console.warn("⚠️ [AVATAR LOCAL] Erreur suppression ancien fichier :", delFileErr.message);
                }
            }
        } else {
            // Mode Cloudflare Images
            const accountHash = process.env.CF_ACCOUNT_HASH || '';
            avatarUrl = `https://imagedelivery.net/${accountHash}/${imageId}/public`;

            // Supprimer l'ancienne image de Cloudflare
            if (oldImageId && oldImageId !== imageId && !oldImageId.startsWith('avatar_user_') && process.env.CF_ACCOUNT_ID && process.env.CF_API_TOKEN) {
                try {
                    await fetch(
                        `https://api.cloudflare.com/client/v4/accounts/${process.env.CF_ACCOUNT_ID}/images/v1/${oldImageId}`,
                        {
                            method: "DELETE",
                            headers: { Authorization: `Bearer ${process.env.CF_API_TOKEN}` },
                        }
                    );
                    console.log(`✓ [AVATAR] Ancien avatar Cloudflare supprimé : ${oldImageId}`);
                } catch (delErr) {
                    console.warn("⚠️ [Cloudflare] Échec de suppression de l'ancien avatar :", delErr.message);
                }
            }
        }

        // Mise à jour de la base de données
        await pool.query(
            'UPDATE users SET avatar_image_id = $1, avatar_url = $2 WHERE id = $3',
            [imageId, avatarUrl, userId]
        );

        console.log(`✓ [AVATAR] Nouvel avatar sauvegardé pour l'utilisateur ${userId} : ${avatarUrl}`);

        return res.json({
            success: true,
            avatarUrl: avatarUrl
        });
    } catch (err) {
        console.error("Erreur interne confirm avatar :", err.message);
        return res.status(500).json({ success: false, error: err.message });
    }
});