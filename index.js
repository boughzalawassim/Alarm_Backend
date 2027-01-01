require('dotenv').config();

const dns = require('dns');
dns.setDefaultResultOrder('ipv4first');

const express = require('express');
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const os = require('os');
const path = require('path');
const fs = require('fs');
const multer = require('multer');
const nodemailer = require('nodemailer');
const { initializeApp, getApps, cert, applicationDefault } = require('firebase-admin/app');
const { getAuth } = require('firebase-admin/auth');
const { getMessaging } = require('firebase-admin/messaging');

const pool = require('./db');
const authMiddleware = require('./authMiddleware');
const { initMqtt, sendDeviceCommand, sendDeviceCommandAndWaitResponse, sendDeviceConfiguration, sendDevicePhoneNumber, requestDeviceTelNumbers } = require('./mqttService');

const app = express();
const PORT = process.env.PORT || 8000;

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
let firebaseAuth = null;
let firebaseMessaging = null;

try {
    const serviceAccountPath = path.join(__dirname, 'serviceAccountKey.json');
    let appInstance = getApps()[0] || null;

    if (fs.existsSync(serviceAccountPath)) {
        const serviceAccount = JSON.parse(fs.readFileSync(serviceAccountPath, 'utf8'));
        if (!appInstance) {
            appInstance = initializeApp({ credential: cert(serviceAccount) });
        }
        firebaseAuth = getAuth(appInstance);
        firebaseMessaging = getMessaging(appInstance);
        firebaseAdminReady = true;
        console.log('✓ [Firebase Admin] Initialisé avec serviceAccountKey.json (vérification serveur active)');
    } else if (process.env.GOOGLE_APPLICATION_CREDENTIALS) {
        if (!appInstance) {
            appInstance = initializeApp({ credential: applicationDefault() });
        }
        firebaseAuth = getAuth(appInstance);
        firebaseMessaging = getMessaging(appInstance);
        firebaseAdminReady = true;
        console.log('✓ [Firebase Admin] Initialisé avec GOOGLE_APPLICATION_CREDENTIALS');
    } else {
        console.warn('⚠️ [Firebase Admin] serviceAccountKey.json absent : placez-le dans Alarm_Backend/ pour activer la vérification cryptographique des tokens Firebase.');
    }
} catch (fbInitErr) {
    console.warn('⚠️ [Firebase Admin] Erreur initialisation :', fbInitErr.message);
}

/**
 * Normalise le type de plateforme de notification push ('fcm' ou 'apns').
 */
function normalizePushPlatform(rawPlatform) {
    const p = String(rawPlatform || '').trim().toLowerCase();
    if (p === 'apns' || p === 'ios') return 'apns';
    return 'fcm';
}

/**
 * Extrait le token push et sa plateforme depuis un body JSON (rétrocompatible fcm_token / apns_token / push_token).
 */
function extractPushTokenFromBody(body) {
    const b = (body && typeof body === 'object') ? body : {};
    if (typeof b.apns_token === 'string' && b.apns_token.trim()) {
        return {
            token: b.apns_token.trim(),
            platform: 'apns',
            deviceLabel: typeof b.device_label === 'string' ? b.device_label.trim().slice(0, 120) : null
        };
    }
    const rawToken = b.fcm_token ?? b.push_token ?? b.token;
    if (typeof rawToken === 'string' && rawToken.trim()) {
        return {
            token: rawToken.trim(),
            platform: normalizePushPlatform(b.platform),
            deviceLabel: typeof b.device_label === 'string' ? b.device_label.trim().slice(0, 120) : null
        };
    }
    return null;
}

/**
 * Enregistre ou réassigne un token FCM/APNs pour un utilisateur (multi-téléphones).
 * Si le même token était lié à un autre compte, il est réassigné au compte actuel.
 */
async function upsertUserPushToken(userId, rawToken, rawPlatform = 'fcm', rawDeviceLabel = null) {
    const cleanToken = typeof rawToken === 'string' ? rawToken.trim() : '';
    if (!userId || !cleanToken) return false;

    const platform = normalizePushPlatform(rawPlatform);
    const deviceLabel = rawDeviceLabel ? String(rawDeviceLabel).trim().slice(0, 120) : null;

    await pool.query(
        `INSERT INTO user_push_tokens (user_id, token, platform, device_label, updated_at)
         VALUES ($1, $2, $3, $4, NOW())
         ON CONFLICT (token)
         DO UPDATE SET
             user_id = EXCLUDED.user_id,
             platform = EXCLUDED.platform,
             device_label = COALESCE(EXCLUDED.device_label, user_push_tokens.device_label),
             updated_at = NOW()`,
        [userId, cleanToken, platform, deviceLabel]
    );

    // Rétrocompatibilité avec la colonne legacy users.fcm_token
    if (platform === 'fcm') {
        await pool.query('UPDATE users SET fcm_token = $1 WHERE id = $2', [cleanToken, userId]).catch(() => {});
    }

    return true;
}

/**
 * Supprime un token push précis lors de la déconnexion d'un téléphone sans affecter les autres téléphones du compte.
 */
async function removeUserPushToken(userId, rawToken) {
    const cleanToken = typeof rawToken === 'string' ? rawToken.trim() : '';
    if (!userId || !cleanToken) return 0;

    const delRes = await pool.query(
        `DELETE FROM user_push_tokens WHERE user_id = $1 AND token = $2`,
        [userId, cleanToken]
    );

    // Nettoyer la colonne legacy users.fcm_token uniquement si elle correspond à ce token
    await pool.query(
        `UPDATE users SET fcm_token = NULL WHERE id = $1 AND fcm_token = $2`,
        [userId, cleanToken]
    ).catch(() => {});

    return delRes.rowCount || 0;
}

/**
 * Supprime définitivement des tokens invalides / expirés retournés par Firebase.
 */
async function cleanupInvalidPushTokens(invalidTokens) {
    if (!Array.isArray(invalidTokens) || invalidTokens.length === 0) return;
    try {
        await pool.query(
            `DELETE FROM user_push_tokens WHERE token = ANY($1::text[])`,
            [invalidTokens]
        );
        await pool.query(
            `UPDATE users SET fcm_token = NULL WHERE fcm_token = ANY($1::text[])`,
            [invalidTokens]
        );
        console.log(`🧹 [FCM] ${invalidTokens.length} token(s) invalide(s)/expiré(s) supprimé(s)`);
    } catch (cleanErr) {
        console.warn('⚠️ [FCM] Erreur nettoyage tokens invalides :', cleanErr.message);
    }
}

/**
 * Envoie une notification push temps réel à TOUS les téléphones (tokens FCM/APNs)
 * connectés au compte utilisateur.
 */
async function sendDeviceStatusFcm(userId, deviceSn, status, title, body) {
    if (!firebaseAdminReady || !firebaseMessaging) {
        console.warn(`⚠️ [FCM] Impossible d'envoyer "${status}" pour ${deviceSn} : Firebase Admin non initialisé (serviceAccountKey.json manquant ?)`);
        return { sent: false, reason: 'firebase_not_ready' };
    }
    try {
        // 1. Récupérer tous les tokens push enregistrés pour ce compte utilisateur
        const tokensRes = await pool.query(
            `SELECT token, platform FROM user_push_tokens WHERE user_id = $1 ORDER BY updated_at DESC`,
            [userId]
        );

        const fcmTokens = [];
        const apnsTokens = [];
        const seen = new Set();

        for (const row of tokensRes.rows) {
            const t = String(row.token || '').trim();
            if (!t || seen.has(t)) continue;
            seen.add(t);
            if (normalizePushPlatform(row.platform) === 'apns') {
                apnsTokens.push(t);
            } else {
                fcmTokens.push(t);
            }
        }

        // Repli / compatibilité legacy si la table est vide mais users.fcm_token est renseigné
        if (fcmTokens.length === 0 && apnsTokens.length === 0) {
            const userRes = await pool.query('SELECT fcm_token FROM users WHERE id = $1', [userId]);
            const legacyToken = userRes.rows[0]?.fcm_token ? String(userRes.rows[0].fcm_token).trim() : '';
            if (legacyToken) {
                fcmTokens.push(legacyToken);
                upsertUserPushToken(userId, legacyToken, 'fcm').catch(() => {});
            }
        }

        if (fcmTokens.length === 0 && apnsTokens.length === 0) {
            console.warn(`⚠️ [FCM] Aucun token push enregistré pour user ${userId}`);
            return { sent: false, reason: 'no_fcm_token' };
        }

        let successCount = 0;
        let failureCount = 0;
        const messageIds = [];
        const invalidTokens = [];

        // 2. Envoi multicast vers tous les tokens FCM (Android et iOS via FCM)
        if (fcmTokens.length > 0) {
            const dataPayload = {
                device_sn: String(deviceSn),
                user_id: String(userId),
                status: String(status),
                title: String(title),
                body: String(body)
            };

            const isCriticalAlarm = String(status).toLowerCase() === 'alarm_ongoing';
            const multicastResponse = await firebaseMessaging.sendEachForMulticast({
                tokens: fcmTokens,
                data: dataPayload,
                android: {
                    priority: 'high'
                },
                apns: {
                    headers: {
                        'apns-priority': '10'
                    },
                    payload: {
                        aps: {
                            alert: {
                                title: String(title),
                                body: String(body)
                            },
                            sound: 'default',
                            'content-available': 1,
                            'interruption-level': isCriticalAlarm ? 'critical' : 'active'
                        }
                    }
                }
            });

            successCount += multicastResponse.successCount;
            failureCount += multicastResponse.failureCount;

            multicastResponse.responses.forEach((resp, idx) => {
                if (resp.success) {
                    if (resp.messageId) messageIds.push(resp.messageId);
                } else {
                    const errCode = resp.error?.code || '';
                    const errMsg = resp.error?.message || errCode || 'erreur inconnue';
                    console.warn(`⚠️ [FCM] Échec envoi vers token #${idx + 1} (user ${userId}, ${deviceSn}) : ${errMsg}`);
                    if (
                        errCode === 'messaging/registration-token-not-registered' ||
                        errCode === 'messaging/invalid-registration-token'
                    ) {
                        invalidTokens.push(fcmTokens[idx]);
                    }
                }
            });
        }

        // 3. Tokens APNs natifs (stockés en base pour les clients iOS directs)
        if (apnsTokens.length > 0) {
            console.warn(`ℹ️ [APNS] ${apnsTokens.length} token(s) APNs natif(s) détecté(s) pour user ${userId} : envoyez un token FCM iOS via Firebase SDK ou configurez le transport APNs direct.`);
        }

        if (invalidTokens.length > 0) {
            cleanupInvalidPushTokens(invalidTokens).catch(() => {});
        }

        console.log(`✓ [FCM] Push statut "${status}" envoyé pour ${deviceSn} (user ${userId}) : ${successCount}/${fcmTokens.length} réussi(s), ${failureCount} échec(s)`);
        return {
            sent: successCount > 0,
            totalTokens: fcmTokens.length + apnsTokens.length,
            successCount,
            failureCount,
            apnsPending: apnsTokens.length,
            messageIds,
            messageId: messageIds[0] || null
        };
    } catch (fcmErr) {
        console.warn(`⚠️ [FCM] Échec envoi push statut "${status}" pour ${deviceSn} :`, fcmErr.message);
        return { sent: false, error: fcmErr.message };
    }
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

// Migration automatique des colonnes de la table users
const USER_COLUMNS = [
    { name: 'fcm_token', definition: 'TEXT' },
    { name: 'phone', definition: 'VARCHAR(50)' },
    { name: 'avatar_image_id', definition: 'TEXT' },
    { name: 'avatar_url', definition: 'TEXT' },
    { name: 'firebase_uid', definition: 'TEXT' },
    { name: 'email_verified', definition: 'BOOLEAN DEFAULT TRUE' },
    { name: 'verification_token_hash', definition: 'TEXT' },
    { name: 'verification_token_expires', definition: 'TIMESTAMP' },
    { name: 'reset_token_hash', definition: 'TEXT' },
    { name: 'reset_token_expires', definition: 'TIMESTAMP' },
    { name: 'password_synced_at', definition: 'TIMESTAMP DEFAULT NOW()' }
];

async function ensureUserColumns() {
    for (const col of USER_COLUMNS) {
        try {
            await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS ${col.name} ${col.definition};`);
            console.log(`✓ [DB] Colonne ${col.name} prête dans la table users`);
        } catch (err) {
            console.warn(`⚠️ [DB] Vérification ${col.name} :`, err.message);
        }
    }
    try {
        await pool.query(`ALTER TABLE devices ADD COLUMN IF NOT EXISTS device_configuration JSONB DEFAULT '{}'::jsonb;`);
        await pool.query(`ALTER TABLE devices ADD COLUMN IF NOT EXISTS tel_numbers JSONB DEFAULT '{"tel1":"","tel2":"","tel3":""}'::jsonb;`);
        await pool.query(`ALTER TABLE devices ADD COLUMN IF NOT EXISTS is_online BOOLEAN DEFAULT TRUE;`);
        await pool.query(`ALTER TABLE devices ADD COLUMN IF NOT EXISTS last_seen TIMESTAMP;`);
        console.log('✓ [DB] Colonnes device_configuration, tel_numbers, is_online, last_seen prêtes dans la table devices');
    } catch (err) {
        console.warn('⚠️ [DB] Vérification colonnes devices :', err.message);
    }
    try {
        await pool.query(`
            CREATE TABLE IF NOT EXISTS user_push_tokens (
                id SERIAL PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                token TEXT NOT NULL UNIQUE,
                platform VARCHAR(16) NOT NULL DEFAULT 'fcm',
                device_label VARCHAR(120),
                created_at TIMESTAMP NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMP NOT NULL DEFAULT NOW()
            );
        `);
        await pool.query(`CREATE INDEX IF NOT EXISTS idx_user_push_tokens_user_id ON user_push_tokens(user_id);`);
        // Migration automatique des anciens tokens users.fcm_token vers user_push_tokens
        await pool.query(`
            INSERT INTO user_push_tokens (user_id, token, platform)
            SELECT id, TRIM(fcm_token), 'fcm'
            FROM users
            WHERE fcm_token IS NOT NULL AND TRIM(fcm_token) <> ''
            ON CONFLICT (token) DO NOTHING;
        `);
        console.log('✓ [DB] Table user_push_tokens prête (multi-téléphones FCM/APNs)');
    } catch (err) {
        console.warn('⚠️ [DB] Vérification table user_push_tokens :', err.message);
    }
}

ensureUserColumns();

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

        if (firebaseAdminReady && firebaseAuth && firebase_id_token && typeof firebase_id_token === 'string' && firebase_id_token.trim()) {
            try {
                const decodedToken = await firebaseAuth.verifyIdToken(firebase_id_token.trim());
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

        if (firebaseAdminReady && firebaseAuth && firebase_id_token && typeof firebase_id_token === 'string' && firebase_id_token.trim()) {
            try {
                const decoded = await firebaseAuth.verifyIdToken(firebase_id_token.trim());
                if (decoded.email && decoded.email.toLowerCase() !== cleanEmail) {
                    return res.status(403).json({ success: false, message: 'Email non conforme au jeton Firebase' });
                }
                verifiedUid = decoded.uid;
            } catch (fbErr) {
                console.error('Erreur vérification Firebase ID Token (/api/sync-firebase-password) :', fbErr.code || '', fbErr.message);
                return res.status(401).json({
                    success: false,
                    message: 'Jeton Firebase invalide',
                    detail: fbErr.message
                });
            }
        }

        const passwordHash = await bcrypt.hash(password, 12);
        const existing = await pool.query('SELECT id FROM users WHERE email = $1', [cleanEmail]);

        if (existing.rows.length > 0) {
            await pool.query(
                `UPDATE users
                 SET password_hash = $1,
                     firebase_uid = COALESCE($2, firebase_uid),
                     email_verified = TRUE,
                     password_synced_at = NOW()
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
            `SELECT id, name, email, phone, avatar_url, avatar_image_id, password_hash, firebase_uid, email_verified, password_synced_at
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

        // Vérifier que le mot de passe n'a pas été réinitialisé sur Firebase après la dernière synchro PostgreSQL
        if (firebaseAdminReady && firebaseAuth && user.password_synced_at) {
            try {
                const fbUserRecord = await firebaseAuth.getUserByEmail(user.email);
                if (fbUserRecord && fbUserRecord.tokensValidAfterTime) {
                    const fbValidAfterMs = new Date(fbUserRecord.tokensValidAfterTime).getTime();
                    const pgSyncedAtMs = new Date(user.password_synced_at).getTime();
                    if (!Number.isNaN(fbValidAfterMs) && !Number.isNaN(pgSyncedAtMs) && fbValidAfterMs > pgSyncedAtMs + 5000) {
                        return res.status(401).json({
                            success: false,
                            message: 'Email ou mot de passe incorrect'
                        });
                    }
                }
            } catch (fbCheckErr) {
                if (fbCheckErr?.code !== 'auth/user-not-found') {
                    console.warn('⚠️ [LOGIN] Vérification tokensValidAfterTime ignorée :', fbCheckErr.message);
                }
            }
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

        // Si un token push (fcm_token / apns_token / push_token) est transmis au login, on l'ajoute sans écraser les autres téléphones
        const loginPushInfo = extractPushTokenFromBody(req.body);
        if (loginPushInfo) {
            try {
                await upsertUserPushToken(user.id, loginPushInfo.token, loginPushInfo.platform, loginPushInfo.deviceLabel);
                console.log(`✓ [PUSH] Token ${loginPushInfo.platform.toUpperCase()} enregistré pour l'utilisateur ${user.id} (${user.email}) lors du login`);
            } catch (fcmErr) {
                console.warn(`⚠️ [PUSH] Erreur enregistrement token push au login pour user ${user.id} :`, fcmErr.message);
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
        await pool.query('UPDATE users SET password_hash = $1, password_synced_at = NOW() WHERE id = $2', [newHash, userId]);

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
        const userRes = await pool.query(
            'SELECT id, email, firebase_uid FROM users WHERE id = $1',
            [userId]
        );
        if (userRes.rows.length === 0) {
            return res.status(404).json({
                success: false,
                message: 'Compte introuvable (ce token correspond à un compte déjà supprimé)'
            });
        }

        const user = userRes.rows[0];
        await pool.query('DELETE FROM devices WHERE user_id = $1', [userId]);
        await pool.query('DELETE FROM locations WHERE user_id = $1', [userId]);
        await pool.query('DELETE FROM users WHERE id = $1', [userId]);

        // Supprimer également le compte côté Firebase Authentication
        if (firebaseAdminReady && firebaseAuth) {
            try {
                let fbUid = user.firebase_uid;
                if (!fbUid && user.email) {
                    const fbUser = await firebaseAuth.getUserByEmail(user.email);
                    fbUid = fbUser.uid;
                }
                if (fbUid) {
                    await firebaseAuth.deleteUser(fbUid);
                    console.log(`✓ [DELETE] Compte Firebase supprimé pour ${user.email} (uid=${fbUid})`);
                }
            } catch (fbErr) {
                if (fbErr?.code !== 'auth/user-not-found') {
                    console.warn('⚠️ [DELETE] Échec suppression Firebase :', fbErr.message);
                }
            }
        }

        return res.json({ success: true, message: 'Compte supprimé avec succès' });
    } catch (error) {
        console.error('Erreur delete-account :', error.message);
        return res.status(500).json({ success: false, message: 'Erreur lors de la suppression du compte' });
    }
});

// =====================================================
// SYNCHRONISATION DES TOKENS PUSH (FCM / APNS - MULTI-TÉLÉPHONES)
// =====================================================

async function handleUpsertPushToken(req, res) {
    try {
        const pushInfo = extractPushTokenFromBody(req.body);

        if (!pushInfo) {
            return res.status(400).json({
                success: false,
                message: 'Un token push valide (fcm_token, apns_token ou push_token) est requis'
            });
        }

        const userId = req.user.userId;
        await upsertUserPushToken(userId, pushInfo.token, pushInfo.platform, pushInfo.deviceLabel);
        const countRes = await pool.query('SELECT COUNT(*)::int AS total FROM user_push_tokens WHERE user_id = $1', [userId]);
        const activeTokens = countRes.rows[0]?.total || 1;
        console.log(`✓ [PUSH] Token ${pushInfo.platform.toUpperCase()} synchronisé pour l'utilisateur ${userId} (${activeTokens} appareil(s) enregistré(s))`);

        return res.json({
            success: true,
            message: 'Token push enregistré avec succès',
            platform: pushInfo.platform,
            active_tokens_count: activeTokens
        });
    } catch (error) {
        console.error('Erreur mise à jour token push :', error.message);
        return res.status(500).json({
            success: false,
            message: 'Erreur interne lors de la mise à jour du token push'
        });
    }
}

app.post('/api/update-fcm-token', authMiddleware, handleUpsertPushToken);
app.post('/api/register-push-token', authMiddleware, handleUpsertPushToken);

app.post('/api/unregister-push-token', authMiddleware, async (req, res) => {
    try {
        const pushInfo = extractPushTokenFromBody(req.body);
        if (!pushInfo) {
            return res.status(400).json({
                success: false,
                message: 'Un token push valide (fcm_token, apns_token ou push_token) est requis'
            });
        }
        const userId = req.user.userId;
        const removed = await removeUserPushToken(userId, pushInfo.token);
        return res.json({
            success: true,
            message: removed > 0 ? 'Token push supprimé' : 'Token introuvable',
            removed
        });
    } catch (error) {
        console.error('Erreur suppression token push :', error.message);
        return res.status(500).json({
            success: false,
            message: 'Erreur interne lors de la suppression du token push'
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


// 2. Lister les emplacements de l'utilisateur (/list_locations) avec leurs dispositifs
async function handleListLocations(req, res) {
    try {
        const userId = req.user.userId;

        const result = await pool.query(
            `SELECT
                l.id,
                l.name,
                l.address,
                l.created_at,
                COUNT(d.id)::int AS devices_count,
                COALESCE(
                    json_agg(
                        json_build_object(
                            'id', d.id,
                            'device_serial_nbr', d.device_serial_nbr,
                            'device_name', d.device_name,
                            'device_model', d.device_model,
                            'device_status', d.device_status,
                            'is_online', COALESCE(d.is_online, TRUE),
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

        const unassigned = await pool.query(
            `SELECT id, device_serial_nbr, device_name, device_model, device_status,
                    COALESCE(is_online, TRUE) AS is_online,
                    COALESCE(device_events, '[]'::jsonb) AS device_events
             FROM devices
             WHERE user_id = $1 AND location_id IS NULL`,
            [userId]
        );

        return res.status(200).json({
            success: true,
            total_locations: result.rows.length,
            locations: result.rows,
            unassigned_devices: unassigned.rows
        });
    } catch (error) {
        console.error('Erreur /list_locations :', error);
        return res.status(500).json({ success: false, message: 'Erreur serveur' });
    }
}

app.get('/list_locations', authMiddleware, handleListLocations);
app.post('/list_locations', authMiddleware, handleListLocations);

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

// 2.5. Vérifier le statut d'un dispositif (ARMED / DISARMED / ON_GOING + device_status brut)
function mapDeviceStatusToState(rawStatus) {
    const s = String(rawStatus || '').trim().toLowerCase();
    if (s === 'locked' || s === 'lock' || s === 'armed') return 'ARMED';
    if (s === 'alarm_ongoing' || s === 'on_going' || s === 'ongoing') return 'ON_GOING';
    return 'DISARMED';
}

async function handleCheckDeviceStatus(req, res) {
    try {
        const serial = String(
            req.params.serial ||
            req.query.device_serial_nbr ||
            req.query.device_sn ||
            req.query.serial ||
            (req.body && (req.body.device_serial_nbr || req.body.device_sn || req.body.serial)) ||
            ''
        ).trim();

        if (!serial) {
            return res.status(400).json({
                success: false,
                message: 'device_serial_nbr est obligatoire'
            });
        }

        const result = await pool.query(
            `SELECT id, device_serial_nbr, device_name, device_status
             FROM devices
             WHERE UPPER(device_serial_nbr) = UPPER($1) AND user_id = $2`,
            [serial, req.user.userId]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({
                success: false,
                message: 'Dispositif introuvable ou non autorisé'
            });
        }

        const device = result.rows[0];
        return res.status(200).json({
            success: true,
            device_id: device.id,
            device_serial_nbr: device.device_serial_nbr,
            device_name: device.device_name,
            device_status: device.device_status,
            state: mapDeviceStatusToState(device.device_status)
        });
    } catch (error) {
        console.error('Erreur /check_device_status :', error);
        return res.status(500).json({
            success: false,
            message: 'Erreur interne lors de la vérification du statut du dispositif'
        });
    }
}

app.post('/check_device_status', authMiddleware, handleCheckDeviceStatus);

// 2.6. Lire et écrire la configuration système d'un dispositif (BDD + MQTT)
function normalizeDeviceConfiguration(raw) {
    const src = (raw && typeof raw === 'object') ? raw : {};
    const clampInt = (val, min, max, fallback) => {
        const n = Number(val);
        if (!Number.isFinite(n)) return fallback;
        const i = Math.trunc(n);
        return Math.min(max, Math.max(min, i));
    };
    const cleanStr = (val) => (typeof val === 'string' ? val.trim() : '');

    const nb_mvt = clampInt(src.nb_mvt, 0, 3, 0);
    const nb_mag = clampInt(src.nb_mag, 0, 3, 0);
    const mag_main = clampInt(src.mag_main, 0, nb_mag, 0);
    const arming_delay = clampInt(src.arming_delay, 0, 255, 0);
    const entry_delay = clampInt(src.entry_delay, 0, 255, 0);

    return {
        nb_mvt,
        nb_mag,
        mag_main,
        radar_name_1: cleanStr(src.radar_name_1),
        radar_name_2: cleanStr(src.radar_name_2),
        radar_name_3: cleanStr(src.radar_name_3),
        mag_name_1: cleanStr(src.mag_name_1),
        mag_name_2: cleanStr(src.mag_name_2),
        mag_name_3: cleanStr(src.mag_name_3),
        arming_delay,
        entry_delay
    };
}

async function handleSetDeviceConfiguration(req, res) {
    try {
        const body = req.body || {};
        const serial = String(
            req.params.serial ||
            body.device_serial_nbr ||
            body.device_sn ||
            body.serial ||
            ''
        ).trim();

        if (!serial) {
            return res.status(400).json({
                success: false,
                message: 'device_serial_nbr est obligatoire'
            });
        }

        const devRes = await pool.query(
            `SELECT id, device_serial_nbr, device_name
             FROM devices
             WHERE UPPER(device_serial_nbr) = UPPER($1) AND user_id = $2`,
            [serial, req.user.userId]
        );

        if (devRes.rows.length === 0) {
            return res.status(404).json({
                success: false,
                message: 'Dispositif introuvable ou non autorisé'
            });
        }

        const device = devRes.rows[0];
        const rawConfig = (body.configuration && typeof body.configuration === 'object')
            ? body.configuration
            : (body.config && typeof body.config === 'object')
                ? body.config
                : body;

        const configuration = normalizeDeviceConfiguration(rawConfig);

        await pool.query(
            `UPDATE devices
             SET device_configuration = $1::jsonb
             WHERE id = $2`,
            [JSON.stringify(configuration), device.id]
        );

        let mqttResult;
        try {
            mqttResult = await sendDeviceConfiguration(device.device_serial_nbr, configuration);
        } catch (mqttErr) {
            mqttResult = { success: false, error: mqttErr.message };
        }

        return res.status(200).json({
            success: true,
            message: mqttResult.success
                ? 'Configuration enregistrée et transmise au dispositif via MQTT'
                : 'Configuration enregistrée en base (MQTT indisponible)',
            device_serial_nbr: device.device_serial_nbr,
            device_name: device.device_name,
            configuration,
            mqtt: mqttResult
        });
    } catch (error) {
        console.error('Erreur /set_device_configuration :', error);
        return res.status(500).json({
            success: false,
            message: 'Erreur interne lors de l’enregistrement de la configuration'
        });
    }
}

async function handleGetDeviceConfiguration(req, res) {
    try {
        const serial = String(
            req.params.serial ||
            req.query.device_serial_nbr ||
            req.query.device_sn ||
            req.query.serial ||
            (req.body && (req.body.device_serial_nbr || req.body.device_sn || req.body.serial)) ||
            ''
        ).trim();

        if (!serial) {
            return res.status(400).json({
                success: false,
                message: 'device_serial_nbr est obligatoire'
            });
        }

        const devRes = await pool.query(
            `SELECT id, device_serial_nbr, device_name, COALESCE(device_configuration, '{}'::jsonb) AS device_configuration
             FROM devices
             WHERE UPPER(device_serial_nbr) = UPPER($1) AND user_id = $2`,
            [serial, req.user.userId]
        );

        if (devRes.rows.length === 0) {
            return res.status(404).json({
                success: false,
                message: 'Dispositif introuvable ou non autorisé'
            });
        }

        const device = devRes.rows[0];
        const configuration = normalizeDeviceConfiguration(device.device_configuration);

        return res.status(200).json({
            success: true,
            device_id: device.id,
            device_serial_nbr: device.device_serial_nbr,
            device_name: device.device_name,
            configuration
        });
    } catch (error) {
        console.error('Erreur /get_device_configuration :', error);
        return res.status(500).json({
            success: false,
            message: 'Erreur interne lors de la lecture de la configuration'
        });
    }
}

app.post('/set_device_configuration', authMiddleware, handleSetDeviceConfiguration);
app.put('/set_device_configuration', authMiddleware, handleSetDeviceConfiguration);
app.get('/get_device_configuration/:serial', authMiddleware, handleGetDeviceConfiguration);
app.get('/get_device_configuration', authMiddleware, handleGetDeviceConfiguration);
app.post('/get_device_configuration', authMiddleware, handleGetDeviceConfiguration);

// 2.7. Gestion des 3 numéros de téléphone EEPROM (BDD + MQTT set_tel1 / set_tel2 / set_tel3)
function sanitizeEepromPhone(raw) {
    if (typeof raw !== 'string') return '';
    const trimmed = raw.trim();
    if (!trimmed) return '';
    let out = '';
    for (let i = 0; i < trimmed.length; i++) {
        const c = trimmed[i];
        if (c >= '0' && c <= '9') {
            out += c;
        } else if (c === '+' && out.length === 0) {
            out += c;
        }
    }
    return out;
}

function isValidEepromPhone(phone) {
    const digits = phone.startsWith('+') ? phone.slice(1) : phone;
    return digits.length >= 6 && phone.length <= 15;
}

function normalizeTelNumbers(raw) {
    const src = (raw && typeof raw === 'object') ? raw : {};
    return {
        tel1: sanitizeEepromPhone(src.tel1 || ''),
        tel2: sanitizeEepromPhone(src.tel2 || ''),
        tel3: sanitizeEepromPhone(src.tel3 || '')
    };
}

// Lister les numéros de téléphone configurés sur un dispositif
async function handleListTelNumbers(req, res) {
    try {
        const serial = String(
            req.params.serial ||
            req.query.device_serial_nbr ||
            req.query.device_sn ||
            req.query.serial ||
            (req.body && (req.body.device_serial_nbr || req.body.device_sn || req.body.serial)) ||
            ''
        ).trim();

        if (!serial) {
            return res.status(400).json({ success: false, message: 'device_serial_nbr est obligatoire' });
        }

        const devRes = await pool.query(
            `SELECT id, device_serial_nbr, device_name, is_online, COALESCE(tel_numbers, '{"tel1":"","tel2":"","tel3":""}'::jsonb) AS tel_numbers
             FROM devices
             WHERE UPPER(device_serial_nbr) = UPPER($1) AND user_id = $2`,
            [serial, req.user.userId]
        );

        if (devRes.rows.length === 0) {
            return res.status(404).json({ success: false, message: 'Dispositif introuvable ou non autorisé' });
        }

        const device = devRes.rows[0];
        let telNumbers = normalizeTelNumbers(device.tel_numbers);
        let source = 'database_cache';

        // Si le dispositif est en ligne, lire en direct les 3 numéros depuis son EEPROM via MQTT ("get_tels", timeout 10s pour SIM800L)
        if (device.is_online !== false) {
            const liveReply = await requestDeviceTelNumbers(device.device_serial_nbr, 10000);
            if (liveReply && liveReply.responded && liveReply.tel_numbers) {
                telNumbers = normalizeTelNumbers(liveReply.tel_numbers);
                source = 'stm32_eeprom';
            }
        }

        return res.status(200).json({
            success: true,
            device_serial_nbr: device.device_serial_nbr,
            device_name: device.device_name,
            source,
            tel_numbers: telNumbers,
            numbers: [
                { slot: 1, number: telNumbers.tel1 },
                { slot: 2, number: telNumbers.tel2 },
                { slot: 3, number: telNumbers.tel3 }
            ]
        });
    } catch (error) {
        console.error('Erreur /list_tel_numbers :', error);
        return res.status(500).json({ success: false, message: 'Erreur interne lors de la lecture des numéros' });
    }
}

app.get('/list_tel_numbers/:serial', authMiddleware, handleListTelNumbers);
app.get('/list_tel_numbers', authMiddleware, handleListTelNumbers);
app.post('/list_tel_numbers', authMiddleware, handleListTelNumbers);

// Ajouter un numéro de téléphone (slot libre automatique ou slot 1..3 précisé) + envoi MQTT EEPROM
app.post('/add_tel_number', authMiddleware, async (req, res) => {
    try {
        const body = req.body || {};
        const serial = String(body.device_serial_nbr || body.device_sn || body.serial || '').trim();
        const rawPhone = String(body.phone ?? body.tel ?? body.number ?? body.tel_number ?? '').trim();
        const requestedSlot = body.slot !== undefined && body.slot !== null && body.slot !== '' ? Number(body.slot) : null;

        if (!serial) {
            return res.status(400).json({ success: false, message: 'device_serial_nbr est obligatoire' });
        }

        const cleanPhone = sanitizeEepromPhone(rawPhone);
        if (!cleanPhone || !isValidEepromPhone(cleanPhone)) {
            return res.status(400).json({
                success: false,
                message: 'Numéro de téléphone invalide (min. 6 chiffres, max. 15 caractères pour EEPROM STM32)'
            });
        }

        if (requestedSlot !== null && ![1, 2, 3].includes(requestedSlot)) {
            return res.status(400).json({ success: false, message: 'slot invalide (attendu 1, 2 ou 3)' });
        }

        const devRes = await pool.query(
            `SELECT id, device_serial_nbr, device_name, COALESCE(tel_numbers, '{"tel1":"","tel2":"","tel3":""}'::jsonb) AS tel_numbers
             FROM devices
             WHERE UPPER(device_serial_nbr) = UPPER($1) AND user_id = $2`,
            [serial, req.user.userId]
        );

        if (devRes.rows.length === 0) {
            return res.status(404).json({ success: false, message: 'Dispositif introuvable ou non autorisé' });
        }

        const device = devRes.rows[0];
        const telNumbers = normalizeTelNumbers(device.tel_numbers);

        let targetSlot = requestedSlot;
        if (targetSlot === null) {
            if (!telNumbers.tel1) targetSlot = 1;
            else if (!telNumbers.tel2) targetSlot = 2;
            else if (!telNumbers.tel3) targetSlot = 3;
            else {
                return res.status(409).json({
                    success: false,
                    message: 'Les 3 emplacements EEPROM (tel1, tel2, tel3) sont déjà remplis. Utilisez /edit_tel_nmber pour en modifier un.'
                });
            }
        } else if (telNumbers[`tel${targetSlot}`]) {
            return res.status(409).json({
                success: false,
                message: `Le slot ${targetSlot} est déjà occupé (${telNumbers[`tel${targetSlot}`]}). Utilisez /edit_tel_nmber pour le modifier.`
            });
        }

        telNumbers[`tel${targetSlot}`] = cleanPhone;

        await pool.query(
            `UPDATE devices SET tel_numbers = $1::jsonb WHERE id = $2`,
            [JSON.stringify(telNumbers), device.id]
        );
        if (targetSlot === 1) {
            await pool.query('UPDATE users SET phone = $1 WHERE id = $2', [cleanPhone || null, req.user.userId]);
        }

        let mqttResult;
        try {
            mqttResult = await sendDevicePhoneNumber(device.device_serial_nbr, targetSlot, cleanPhone);
        } catch (mqttErr) {
            mqttResult = { success: false, error: mqttErr.message };
        }

        return res.status(201).json({
            success: true,
            message: mqttResult.success
                ? `Numéro ajouté au slot ${targetSlot} et transmis à l'EEPROM via MQTT`
                : `Numéro ajouté au slot ${targetSlot} en base (MQTT indisponible)`,
            device_serial_nbr: device.device_serial_nbr,
            slot: targetSlot,
            phone: cleanPhone,
            tel_numbers: telNumbers,
            mqtt: mqttResult
        });
    } catch (error) {
        console.error('Erreur /add_tel_number :', error);
        return res.status(500).json({ success: false, message: 'Erreur interne lors de l’ajout du numéro' });
    }
});

// Modifier (ou effacer si phone="") un numéro de téléphone existant (slot 1..3) + envoi MQTT EEPROM
async function handleEditTelNumber(req, res) {
    try {
        const body = req.body || {};
        const serial = String(body.device_serial_nbr || body.device_sn || body.serial || '').trim();
        const slot = Number(body.slot);
        const rawPhone = String(body.phone ?? body.tel ?? body.number ?? body.tel_number ?? '').trim();

        if (!serial) {
            return res.status(400).json({ success: false, message: 'device_serial_nbr est obligatoire' });
        }
        if (![1, 2, 3].includes(slot)) {
            return res.status(400).json({ success: false, message: 'slot valide obligatoire (1, 2 ou 3)' });
        }

        const cleanPhone = sanitizeEepromPhone(rawPhone);
        if (cleanPhone && !isValidEepromPhone(cleanPhone)) {
            return res.status(400).json({
                success: false,
                message: 'Numéro de téléphone invalide (min. 6 chiffres, max. 15 caractères pour EEPROM STM32)'
            });
        }

        const devRes = await pool.query(
            `SELECT id, device_serial_nbr, device_name, COALESCE(tel_numbers, '{"tel1":"","tel2":"","tel3":""}'::jsonb) AS tel_numbers
             FROM devices
             WHERE UPPER(device_serial_nbr) = UPPER($1) AND user_id = $2`,
            [serial, req.user.userId]
        );

        if (devRes.rows.length === 0) {
            return res.status(404).json({ success: false, message: 'Dispositif introuvable ou non autorisé' });
        }

        const device = devRes.rows[0];
        const telNumbers = normalizeTelNumbers(device.tel_numbers);
        telNumbers[`tel${slot}`] = cleanPhone;

        await pool.query(
            `UPDATE devices SET tel_numbers = $1::jsonb WHERE id = $2`,
            [JSON.stringify(telNumbers), device.id]
        );
        if (slot === 1) {
            await pool.query('UPDATE users SET phone = $1 WHERE id = $2', [cleanPhone || null, req.user.userId]);
        }

        let mqttResult;
        try {
            mqttResult = await sendDevicePhoneNumber(device.device_serial_nbr, slot, cleanPhone);
        } catch (mqttErr) {
            mqttResult = { success: false, error: mqttErr.message };
        }

        return res.status(200).json({
            success: true,
            message: mqttResult.success
                ? (cleanPhone
                    ? `Numéro du slot ${slot} mis à jour et transmis à l'EEPROM via MQTT`
                    : `Numéro du slot ${slot} effacé et transmis à l'EEPROM via MQTT`)
                : `Numéro du slot ${slot} mis à jour en base (MQTT indisponible)`,
            device_serial_nbr: device.device_serial_nbr,
            slot,
            phone: cleanPhone,
            tel_numbers: telNumbers,
            mqtt: mqttResult
        });
    } catch (error) {
        console.error('Erreur /edit_tel_nmber :', error);
        return res.status(500).json({ success: false, message: 'Erreur interne lors de la modification du numéro' });
    }
}

app.post('/edit_tel_nmber', authMiddleware, handleEditTelNumber);
app.put('/edit_tel_nmber', authMiddleware, handleEditTelNumber);
app.post('/edit_tel_number', authMiddleware, handleEditTelNumber);
app.put('/edit_tel_number', authMiddleware, handleEditTelNumber);

// Supprimer un numéro de téléphone dans l'EEPROM (par slot 1..3 ou par numéro) + envoi MQTT "set_tel<slot>:"
async function handleDeleteTelNumber(req, res) {
    try {
        const body = req.body || {};
        const serial = String(
            req.params.serial ||
            body.device_serial_nbr ||
            body.device_sn ||
            body.serial ||
            ''
        ).trim();
        const requestedSlot = body.slot !== undefined && body.slot !== null && body.slot !== '' ? Number(body.slot) : null;
        const rawPhone = String(body.phone ?? body.tel ?? body.number ?? body.tel_number ?? '').trim();
        const cleanPhone = sanitizeEepromPhone(rawPhone);

        if (!serial) {
            return res.status(400).json({ success: false, message: 'device_serial_nbr est obligatoire' });
        }
        if (requestedSlot === null && !cleanPhone) {
            return res.status(400).json({ success: false, message: 'slot (1, 2 ou 3) ou phone obligatoire' });
        }
        if (requestedSlot !== null && ![1, 2, 3].includes(requestedSlot)) {
            return res.status(400).json({ success: false, message: 'slot invalide (attendu 1, 2 ou 3)' });
        }

        const devRes = await pool.query(
            `SELECT id, device_serial_nbr, device_name, COALESCE(tel_numbers, '{"tel1":"","tel2":"","tel3":""}'::jsonb) AS tel_numbers
             FROM devices
             WHERE UPPER(device_serial_nbr) = UPPER($1) AND user_id = $2`,
            [serial, req.user.userId]
        );

        if (devRes.rows.length === 0) {
            return res.status(404).json({ success: false, message: 'Dispositif introuvable ou non autorisé' });
        }

        const device = devRes.rows[0];
        const telNumbers = normalizeTelNumbers(device.tel_numbers);

        let targetSlot = requestedSlot;
        if (targetSlot === null) {
            if (telNumbers.tel1 === cleanPhone) targetSlot = 1;
            else if (telNumbers.tel2 === cleanPhone) targetSlot = 2;
            else if (telNumbers.tel3 === cleanPhone) targetSlot = 3;
            else {
                return res.status(404).json({
                    success: false,
                    message: `Numéro ${cleanPhone} introuvable dans les slots EEPROM`
                });
            }
        }

        const deletedPhone = telNumbers[`tel${targetSlot}`] || '';
        const prevTels = { ...telNumbers };

        // Supprimer le slot ciblé puis compacter les numéros restants (sans trou : jamais tel3 si tel2 est vide)
        const remaining = [1, 2, 3]
            .filter((s) => s !== targetSlot)
            .map((s) => telNumbers[`tel${s}`])
            .filter((num) => Boolean(num && num.trim()));

        const compactedTels = {
            tel1: remaining[0] || '',
            tel2: remaining[1] || '',
            tel3: remaining[2] || ''
        };

        await pool.query(
            `UPDATE devices SET tel_numbers = $1::jsonb WHERE id = $2`,
            [JSON.stringify(compactedTels), device.id]
        );
        await pool.query('UPDATE users SET phone = $1 WHERE id = $2', [compactedTels.tel1 || null, req.user.userId]);

        // Envoyer via MQTT vers l'EEPROM STM32 uniquement les slots modifiés (avec courte pause entre chaque envoi)
        const mqttUpdates = [];
        for (const s of [1, 2, 3]) {
            const key = `tel${s}`;
            if (prevTels[key] !== compactedTels[key] || s === targetSlot) {
                if (mqttUpdates.length > 0) {
                    await new Promise((r) => setTimeout(r, 250));
                }
                try {
                    const resMqtt = await sendDevicePhoneNumber(device.device_serial_nbr, s, compactedTels[key]);
                    mqttUpdates.push({ slot: s, ...resMqtt });
                } catch (mqttErr) {
                    mqttUpdates.push({ slot: s, success: false, error: mqttErr.message });
                }
            }
        }
        const mqttAllOk = mqttUpdates.length > 0 && mqttUpdates.every((u) => u.success);

        return res.status(200).json({
            success: true,
            message: mqttAllOk
                ? `Numéro du slot ${targetSlot} supprimé et EEPROM réorganisée via MQTT`
                : `Numéro du slot ${targetSlot} supprimé en base (MQTT indisponible)`,
            device_serial_nbr: device.device_serial_nbr,
            slot: targetSlot,
            deleted_phone: deletedPhone,
            tel_numbers: compactedTels,
            numbers: [
                { slot: 1, number: compactedTels.tel1 },
                { slot: 2, number: compactedTels.tel2 },
                { slot: 3, number: compactedTels.tel3 }
            ],
            mqtt: mqttUpdates
        });
    } catch (error) {
        console.error('Erreur /delete_tel_nmber :', error);
        return res.status(500).json({ success: false, message: 'Erreur interne lors de la suppression du numéro' });
    }
}

app.post('/delete_tel_nmber', authMiddleware, handleDeleteTelNumber);
app.delete('/delete_tel_nmber', authMiddleware, handleDeleteTelNumber);
app.post('/delete_tel_number', authMiddleware, handleDeleteTelNumber);
app.delete('/delete_tel_number', authMiddleware, handleDeleteTelNumber);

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
        if (cleanStatu / s === 'locked' || cleanStatus === 'unlocked') {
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

// 3.1. Route dédiée : Armer le dispositif (via REST + MQTT avec attente de réponse 10s)
app.post('/api/device/arm', authMiddleware, async (req, res) => {
    try {
        const serial = (req.body.device_serial_nbr || req.body.device_sn || '').trim();
        if (!serial) {
            return res.status(400).json({ success: false, message: 'device_serial_nbr ou device_sn obligatoire' });
        }

        // 1- Vérification de la propriété et du statut online du dispositif dans la base de données
        const devCheck = await pool.query(
            `SELECT id, device_serial_nbr, device_name, is_online
             FROM devices
             WHERE UPPER(device_serial_nbr) = UPPER($1) AND user_id = $2`,
            [serial, req.user.userId]
        );

        if (devCheck.rows.length === 0) {
            return res.status(404).json({ success: false, message: 'Dispositif introuvable ou non autorisé' });
        }

        const device = devCheck.rows[0];

        // 2- Si dispositif offline, retourner directement une erreur à l'application "Dispositif hors ligne"
        if (device.is_online === false) {
            return res.status(503).json({
                success: false,
                message: 'Dispositif hors ligne',
                device_sn: device.device_serial_nbr,
                online: false
            });
        }

        // 3 & 4- Envoyer la commande ARM par MQTT et attendre la réponse du dispositif (timeout 10 secondes)
        const mqttReply = await sendDeviceCommandAndWaitResponse(
            device.device_serial_nbr,
            'ARM',
            { user_id: req.user.userId },
            10000
        );

        // 5- Si le dispositif ne répond pas au bout de 10 secondes
        if (!mqttReply.responded || mqttReply.timeout) {
            return res.status(504).json({
                success: false,
                message: 'Le dispositif ne répond pas',
                device_sn: device.device_serial_nbr,
                command: 'ARM',
                timeout: true
            });
        }

        // 6- Interpréter la réponse du dispositif : échec d'armement
        if (!mqttReply.armed) {
            return res.status(409).json({
                success: false,
                message: mqttReply.reason || "Échec de l'armement du dispositif",
                device_sn: device.device_serial_nbr,
                command: 'ARM',
                device_response: mqttReply.data || mqttReply.raw
            });
        }
        /////////////////////////////////////////
        // 5- Armement OK : mise à jour DB (statut locked) + événement + notification FCM
        const nowIso = new Date().toISOString();
        const statusEvent = {
            id: `evt_${Date.now()}`,
            event_type: 'STATUS_LOCKED',
            title: 'Système armé',
            description: 'Système armé par application',
            timestamp: nowIso,
            severity: 'info'
        };

/*
        await pool.query(
            `UPDATE devices
             SET device_status = 'locked',
                 device_events = COALESCE(device_events, '[]'::jsonb) || $1::jsonb
             WHERE id = $2`,
            [JSON.stringify([statusEvent]), device.id]
        );

        await pool.query(
            `INSERT INTO events (device_id, device_sn, event_type, title, description, timestamp, severity)
             VALUES ($1, $2, 'STATUS_LOCKED', 'Système armé', 'Système armé par application', $3, 'info')`,
            [device.id, device.device_serial_nbr, nowIso]
        );


        const fcmResult = await sendDeviceStatusFcm(
            req.user.userId,
            device.device_serial_nbr,
            'locked',
            'ARMED DEVICE',
            `Dispositif ${device.device_name || device.device_serial_nbr} armé`
        );
*/

        return res.status(200).json({
            success: true,
            message: 'Armement OK : dispositif armé avec succès',
            device_sn: device.device_serial_nbr,
            command: 'ARM',
            device_response: mqttReply.data || mqttReply.raw
        });
    } catch (error) {
        console.error('Erreur /api/device/arm :', error);
        return res.status(500).json({ success: false, message: error.message || 'Erreur interne du serveur' });
    }
});

// 3.1. Route dédiée : Désarmer le dispositif (via REST + MQTT avec attente de réponse 10s)
app.post('/api/device/disarm', authMiddleware, async (req, res) => {
    try {
        const serial = (req.body.device_serial_nbr || req.body.device_sn || '').trim();
        if (!serial) {
            return res.status(400).json({ success: false, message: 'device_serial_nbr ou device_sn obligatoire' });
        }

        // 1- Vérification de la propriété et du statut online du dispositif dans la base de données
        const devCheck = await pool.query(
            `SELECT id, device_serial_nbr, device_name, is_online
             FROM devices
             WHERE UPPER(device_serial_nbr) = UPPER($1) AND user_id = $2`,
            [serial, req.user.userId]
        );

        if (devCheck.rows.length === 0) {
            return res.status(404).json({ success: false, message: 'Dispositif introuvable ou non autorisé' });
        }

        const device = devCheck.rows[0];

        // 2- Si dispositif offline, retourner directement une erreur à l'application "Dispositif hors ligne"
        if (device.is_online === false) {
            return res.status(503).json({
                success: false,
                message: 'Dispositif hors ligne',
                device_sn: device.device_serial_nbr,
                online: false
            });
        }

        // 3 & 4- Envoyer la commande DISARM par MQTT et attendre la réponse du dispositif (timeout 10 secondes)
        const mqttReply = await sendDeviceCommandAndWaitResponse(
            device.device_serial_nbr,
            'DISARM',
            { user_id: req.user.userId },
            10000
        );

        // 6- Si le dispositif ne répond pas au bout de 10 secondes
        if (!mqttReply.responded || mqttReply.timeout) {
            return res.status(504).json({
                success: false,
                message: 'Le dispositif ne répond pas',
                device_sn: device.device_serial_nbr,
                command: 'DISARM',
                timeout: true
            });
        }

        // 5- Interpréter la réponse du dispositif : échec d'armement
        if (!mqttReply.disarmed) {
            return res.status(409).json({
                success: false,
                message: mqttReply.reason || "Échec du désarmement du dispositif",
                device_sn: device.device_serial_nbr,
                command: 'DISARM',
                device_response: mqttReply.data || mqttReply.raw
            });
        }

        ///////////////////////////////////////////////////////////////////////////////////////////////////
        // 5- Désasrmement OK : mise à jour DB (statut locked) + événement + notification FCM
        const nowIso = new Date().toISOString();
        const statusEvent = {
            id: `evt_${Date.now()}`,
            event_type: 'STATUS_UNLOCKED',
            title: 'Système désarmé',
            description: 'Système désarmé par application',
            timestamp: nowIso,
            severity: 'info'
        };

/*
        await pool.query(
            `UPDATE devices
             SET device_status = 'unlocked',
                 device_events = COALESCE(device_events, '[]'::jsonb) || $1::jsonb
             WHERE id = $2`,
            [JSON.stringify([statusEvent]), device.id]
        );

       await pool.query(
                   `INSERT INTO events (device_id, device_sn, event_type, title, description, timestamp, severity)
                    VALUES ($1, $2, 'STATUS_UNLOCKED', 'Système désarmé', 'Système désarmé par application', $3, 'info')`,
                   [device.id, device.device_serial_nbr, nowIso]
               );


        const fcmResult = await sendDeviceStatusFcm(
            req.user.userId,
            device.device_serial_nbr,
            'unlocked',
            'DESARMED DEVICE',
            `Dispositif ${device.device_name || device.device_serial_nbr} désarmé`
        );
*/

        return res.status(200).json({
            success: true,
            message: 'Désarmement OK : dispositif désarmé avec succès',
            device_sn: device.device_serial_nbr,
            command: 'DISARM',
            device_response: mqttReply.data || mqttReply.raw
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

// 5. Récupérer les événements d'un dispositif spécifique par son nom (device_name dans le body JSON)
async function handleGetEvents(req, res) {
    try {
        const deviceName = String(
            (req.body && (req.body.device_name || req.body.name)) || ''
        ).trim();
        const userId = req.user.userId;

        if (!deviceName) {
            return res.status(400).json({
                success: false,
                message: 'device_name est obligatoire dans le body JSON'
            });
        }

        const devResult = await pool.query(
            `SELECT id, device_serial_nbr, device_name, COALESCE(device_events, '[]'::jsonb) AS device_events
             FROM devices
             WHERE (UPPER(device_name) = UPPER($1) OR UPPER(device_serial_nbr) = UPPER($1)) AND user_id = $2`,
            [deviceName, userId]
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
                [device.id, device.device_serial_nbr]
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
        console.error('Erreur /get_events :', error);
        return res.status(500).json({
            success: false,
            message: 'Erreur interne du serveur'
        });
    }
}

app.post('/get_events', authMiddleware, handleGetEvents);
app.get('/get_events', authMiddleware, handleGetEvents);

// 5b. Supprimer toutes les notifications / événements d'un dispositif
async function handleClearEvents(req, res) {
    try {
        const body = req.body || {};
        const identifier = String(
            req.params.serial ||
            body.device_serial_nbr ||
            body.device_sn ||
            body.device_name ||
            body.serial ||
            ''
        ).trim();

        if (!identifier) {
            return res.status(400).json({
                success: false,
                message: 'device_serial_nbr est obligatoire'
            });
        }

        const devRes = await pool.query(
            `SELECT id, device_serial_nbr, device_name
             FROM devices
             WHERE (UPPER(device_serial_nbr) = UPPER($1) OR UPPER(device_name) = UPPER($1))
               AND user_id = $2`,
            [identifier, req.user.userId]
        );

        if (devRes.rows.length === 0) {
            return res.status(404).json({
                success: false,
                message: 'Dispositif introuvable ou non autorisé'
            });
        }

        const device = devRes.rows[0];

        await pool.query(
            `UPDATE devices SET device_events = '[]'::jsonb WHERE id = $1`,
            [device.id]
        );

        try {
            await pool.query(
                `DELETE FROM events WHERE device_id = $1 OR UPPER(device_sn) = UPPER($2)`,
                [device.id, device.device_serial_nbr]
            );
        } catch (eventsErr) {
            console.warn('⚠️ [DB] Suppression table events ignorée :', eventsErr.message);
        }

        return res.status(200).json({
            success: true,
            message: 'Notifications supprimées avec succès',
            device_serial_nbr: device.device_serial_nbr
        });
    } catch (error) {
        console.error('Erreur /clear_events :', error);
        return res.status(500).json({
            success: false,
            message: 'Erreur interne lors de la suppression des notifications'
        });
    }
}

app.post('/clear_events', authMiddleware, handleClearEvents);
app.delete('/clear_events', authMiddleware, handleClearEvents);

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

// 7. Renommer un dispositif
async function handleRenameDevice(req, res) {
    try {
        const body = req.body || {};
        const serial = String(body.device_serial_nbr || body.device_sn || '').trim();
        const newName = String(body.device_name || body.new_name || body.name || '').trim();

        if (!serial || !newName) {
            return res.status(400).json({
                success: false,
                message: 'Numéro de série et nouveau nom obligatoires'
            });
        }

        if (newName.length > 100) {
            return res.status(400).json({
                success: false,
                message: 'Le nom du dispositif ne doit pas dépasser 100 caractères'
            });
        }

        const userId = req.user.userId;

        const result = await pool.query(
            `UPDATE devices
             SET device_name = $1
             WHERE UPPER(device_serial_nbr) = UPPER($2)
               AND user_id = $3
             RETURNING id, device_serial_nbr, device_name, device_model, device_status`,
            [newName, serial, userId]
        );

        if (result.rowCount === 0) {
            return res.status(404).json({
                success: false,
                message: 'Dispositif introuvable ou non associé à votre compte'
            });
        }

        return res.status(200).json({
            success: true,
            message: 'Dispositif renommé avec succès',
            device: result.rows[0]
        });

    } catch (error) {
        console.error('Erreur /rename_device :', error);
        return res.status(500).json({
            success: false,
            message: 'Erreur interne du serveur'
        });
    }
}

app.put('/rename_device', authMiddleware, handleRenameDevice);
app.post('/rename_device', authMiddleware, handleRenameDevice);

// 8. Réinitialiser les paramètres système et les numéros de téléphone EEPROM d'un dispositif
async function handleResetSettings(req, res) {
    try {
        const body = req.body || {};
        const serial = String(
            req.params.serial ||
            body.device_serial_nbr ||
            body.device_sn ||
            body.serial ||
            ''
        ).trim();

        if (!serial) {
            return res.status(400).json({
                success: false,
                message: 'device_serial_nbr est obligatoire'
            });
        }

        const userId = req.user.userId;

        const devRes = await pool.query(
            `SELECT id, device_serial_nbr, device_name
             FROM devices
             WHERE UPPER(device_serial_nbr) = UPPER($1) AND user_id = $2`,
            [serial, userId]
        );

        if (devRes.rows.length === 0) {
            return res.status(404).json({
                success: false,
                message: 'Dispositif introuvable ou non associé à votre compte'
            });
        }

        const device = devRes.rows[0];

        // Valeurs par défaut identiques à setEEpromDefaultValues() du firmware STM32
        const defaultConfiguration = {
            nb_mag: 1,
            nb_mvt: 0,
            mag_main: 1,
            radar_name_1: '',
            radar_name_2: '',
            radar_name_3: '',
            mag_name_1: 'M0',
            mag_name_2: '',
            mag_name_3: '',
            arming_delay: 0,
            entry_delay: 0
        };
        const emptyTels = { tel1: '', tel2: '', tel3: '' };

        // 1. Réinitialiser la configuration et les numéros en base PostgreSQL
        await pool.query(
            `UPDATE devices
             SET device_configuration = $1::jsonb,
                 tel_numbers = $2::jsonb
             WHERE id = $3`,
            [JSON.stringify(defaultConfiguration), JSON.stringify(emptyTels), device.id]
        );

        await pool.query(
            `UPDATE users SET phone = NULL WHERE id = $1`,
            [userId]
        );

        // 2. Transmettre la réinitialisation à l'EEPROM du STM32 via MQTT
        const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
        const mqttStatus = { config: false, tel1: false, tel2: false, tel3: false, errors: [] };

        try {
            const cfgRes = await sendDeviceConfiguration(device.device_serial_nbr, defaultConfiguration);
            mqttStatus.config = !!(cfgRes && cfgRes.success);
        } catch (err) {
            mqttStatus.errors.push(`config: ${err.message}`);
        }

        for (const slot of [1, 2, 3]) {
            await sleep(150);
            try {
                const telRes = await sendDevicePhoneNumber(device.device_serial_nbr, slot, '');
                mqttStatus[`tel${slot}`] = !!(telRes && telRes.success);
            } catch (err) {
                mqttStatus.errors.push(`tel${slot}: ${err.message}`);
            }
        }

        const allSent = mqttStatus.config && mqttStatus.tel1 && mqttStatus.tel2 && mqttStatus.tel3;

        return res.status(200).json({
            success: true,
            message: allSent
                ? 'Paramètres et numéros de téléphone réinitialisés avec succès dans l\'EEPROM'
                : 'Paramètres et numéros réinitialisés en base (synchronisation MQTT partielle ou indisponible)',
            device_serial_nbr: device.device_serial_nbr,
            device_name: device.device_name,
            configuration: defaultConfiguration,
            tel_numbers: emptyTels,
            mqtt: mqttStatus
        });
    } catch (error) {
        console.error('Erreur /reset_settings :', error);
        return res.status(500).json({
            success: false,
            message: 'Erreur interne lors de la réinitialisation des paramètres'
        });
    }
}

app.post('/reset_settings', authMiddleware, handleResetSettings);
app.put('/reset_settings', authMiddleware, handleResetSettings);
app.delete('/reset_settings', authMiddleware, handleResetSettings);

// Note : utilise `mailTransporter` déjà configuré en haut de index.js.
// Si tu n'as pas encore défini mailTransporter, décommente le bloc ci-dessous :
/*
const nodemailer = require('nodemailer');
const mailTransporter = nodemailer.createTransport({
    host: process.env.SMTP_HOST,
    port: Number(process.env.SMTP_PORT || 587),
    secure: process.env.SMTP_SECURE === 'true',
    auth: {
        user: process.env.SMTP_USER,
        pass: process.env.SMTP_PASS,
    },
});
*/

// Route de test JSON
app.post('/test_json', (req, res) => {
    return res.json({
        status: 'success',
        body_received: req.body,
    });
});

function getPublicBaseUrl(req) {
    if (process.env.PUBLIC_BASE_URL && process.env.PUBLIC_BASE_URL.trim()) {
        return process.env.PUBLIC_BASE_URL.trim().replace(/\/+$/, '');
    }
    const hostHeader = req.get('host') || `localhost:${PORT}`;
    const isLocalHost = /^(localhost|127\.0\.0\.1)(:\d+)?$/i.test(hostHeader);
    if (isLocalHost) {
        const nets = os.networkInterfaces();
        for (const name of Object.keys(nets)) {
            for (const net of nets[name] || []) {
                if (net.family === 'IPv4' && !net.internal) {
                    return `${req.protocol}://${net.address}:${PORT}`;
                }
            }
        }
    }
    return `${req.protocol}://${hostHeader}`;
}

const usedAutoLoginJtis = new Set();

// Route unique remplaçant /api/forgot-password et /api/reset-password
app.post('/api/request-password-reset', async (req, res) => {
    const { email } = req.body || {};

    if (!email || typeof email !== 'string') {
        return res.status(400).json({ error: 'Adresse e-mail invalide.' });
    }

    const normalizedEmail = email.trim().toLowerCase();

    try {
        const userRes = await pool.query(
            'SELECT id, email, name FROM users WHERE email = $1',
            [normalizedEmail]
        );

        // Évite de révéler si l'utilisateur existe ou non
        if (userRes.rows.length === 0) {
            return res.status(200).json({
                message: 'Si un compte existe avec cet e-mail, un lien de réinitialisation a été envoyé.',
            });
        }

        const rawToken = crypto.randomBytes(32).toString('hex');
        const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
        const expiresAt = new Date(Date.now() + 60 * 60 * 1000); // 1 heure

        await pool.query(
            `UPDATE users
             SET reset_token_hash = $1,
                 reset_token_expires = $2
             WHERE id = $3`,
            [tokenHash, expiresAt, userRes.rows[0].id]
        );

        const publicBaseUrl = getPublicBaseUrl(req);
        const resetLink = `${publicBaseUrl}/reset-password?token=${encodeURIComponent(rawToken)}`;

        await mailTransporter.sendMail({
            from: process.env.MAIL_FROM || process.env.EMAIL_FROM || '"DariSecure" <noreply@darisecure.app>',
            replyTo: process.env.MAIL_REPLY_TO || 'noreply@darisecure.app',
            to: normalizedEmail,
            subject: 'Réinitialisation de votre mot de passe',
            text: [
                'Bonjour,',
                '',
                'Utilisez le lien suivant pour réinitialiser votre mot de passe :',
                resetLink,
                '',
                'Ce lien est valable pendant 1 heure.',
                "Si vous n'êtes pas à l'origine de cette demande, ignorez ce message.",
            ].join('\n'),
            html: `
                <p>Bonjour,</p>
                <p>Cliquez sur le lien ci-dessous pour réinitialiser votre mot de passe :</p>
                <p><a href="${resetLink}">Réinitialiser mon mot de passe</a></p>
                <p>Ce lien est valable pendant 1 heure.</p>
                <p>Si vous n'êtes pas à l'origine de cette demande, ignorez cet e-mail.</p>
            `,
        });

        return res.status(200).json({
            message: 'Si un compte existe avec cet e-mail, un lien de réinitialisation a été envoyé.',
        });
    } catch (err) {
        console.error('Erreur envoi lien réinitialisation :', err);
        return res.status(500).json({
            error: "Impossible d'envoyer le lien de réinitialisation pour le moment.",
            ...(process.env.NODE_ENV !== 'production' && { detail: `${err?.code || ''} ${err?.message || ''}`.trim() }),
        });
    }
});

// Page web de réinitialisation du mot de passe (redirige automatiquement vers l'app Android après ENREGISTRER)
app.get('/reset-password', async (req, res) => {
    const rawToken = typeof req.query.token === 'string' ? req.query.token.trim() : '';
    if (!rawToken) {
        return res.status(400).send('<h2>Lien de réinitialisation invalide.</h2>');
    }

    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
    try {
        const userRes = await pool.query(
            `SELECT email FROM users
             WHERE reset_token_hash = $1
               AND reset_token_expires > NOW()`,
            [tokenHash]
        );

        if (userRes.rows.length === 0) {
            return res.status(400).send(`<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Lien expiré</title>
<style>body{font-family:sans-serif;background:#f5f5f7;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:16px}
.card{background:#fff;padding:28px;border-radius:14px;max-width:420px;width:100%;box-shadow:0 4px 20px rgba(0,0,0,.08);text-align:center}</style>
</head><body><div class="card"><h2>Lien invalide ou expiré</h2><p>Veuillez demander un nouveau lien de réinitialisation depuis l'application DariSecure.</p></div></body></html>`);
        }

        const safeEmail = String(userRes.rows[0].email).replace(/[<>&"']/g, '');
        const safeToken = rawToken.replace(/[^a-f0-9]/gi, '');

        return res.status(200).send(`<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Réinitialiser votre mot de passe</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background:#f5f5f7; display:flex; justify-content:center; align-items:center; min-height:100vh; margin:0; padding:16px; }
  .card { background:#fff; padding:28px; border-radius:14px; max-width:420px; width:100%; box-shadow:0 4px 20px rgba(0,0,0,.08); }
  h2 { margin:0 0 8px; font-size:20px; color:#111; }
  p.sub { margin:0 0 20px; font-size:14px; color:#555; }
  label { display:block; font-size:13px; color:#333; margin-bottom:6px; font-weight:600; }
  input { width:100%; box-sizing:border-box; padding:12px; border:1px solid #ccc; border-radius:8px; font-size:15px; margin-bottom:14px; }
  button { width:100%; padding:13px; background:#000; color:#fff; border:none; border-radius:10px; font-size:15px; font-weight:700; cursor:pointer; }
  button:disabled { background:#999; }
  .err { color:#c62828; font-size:13px; margin-bottom:12px; display:none; }
  .ok { color:#2e7d32; font-size:14px; margin-top:12px; display:none; text-align:center; }
  .open-btn { display:none; margin-top:14px; text-align:center; text-decoration:none; background:#000; color:#fff; padding:13px; border-radius:10px; font-weight:700; }
</style>
</head>
<body>
  <div class="card">
    <h2>Réinitialiser votre mot de passe</h2>
    <p class="sub">Compte : <strong>${safeEmail}</strong></p>
    <div id="err" class="err"></div>
    <form id="resetForm">
      <label for="pw1">Nouveau mot de passe (min. 8 caractères)</label>
      <input id="pw1" type="password" minlength="8" required autocomplete="new-password" />
      <label for="pw2">Confirmer le nouveau mot de passe</label>
      <input id="pw2" type="password" minlength="8" required autocomplete="new-password" />
      <button id="submitBtn" type="submit">ENREGISTRER</button>
    </form>
    <div id="ok" class="ok">Mot de passe mis à jour ! Redirection vers l'application DariSecure...</div>
    <a id="openAppBtn" class="open-btn" href="#">Ouvrir l'application DariSecure</a>
  </div>
  <script>
    const form = document.getElementById('resetForm');
    const errEl = document.getElementById('err');
    const okEl = document.getElementById('ok');
    const openBtn = document.getElementById('openAppBtn');
    const btn = document.getElementById('submitBtn');

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      errEl.style.display = 'none';
      const p1 = document.getElementById('pw1').value.trim();
      const p2 = document.getElementById('pw2').value.trim();
      if (p1.length < 8) {
        errEl.textContent = 'Le mot de passe doit contenir au moins 8 caractères.';
        errEl.style.display = 'block';
        return;
      }
      if (p1 !== p2) {
        errEl.textContent = 'Les mots de passe ne correspondent pas.';
        errEl.style.display = 'block';
        return;
      }
      btn.disabled = true;
      btn.textContent = 'ENREGISTREMENT...';
      try {
        const resp = await fetch('/api/complete-password-reset', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token: '${safeToken}', newPassword: p1 })
        });
        const data = await resp.json();
        if (!resp.ok || !data.success) {
          throw new Error(data.error || data.message || 'Erreur lors de la réinitialisation.');
        }
        form.style.display = 'none';
        okEl.style.display = 'block';
        if (data.appRedirectUrl) {
          openBtn.href = data.appRedirectUrl;
          openBtn.style.display = 'block';
          window.location.href = data.appRedirectUrl;
        }
      } catch (err) {
        errEl.textContent = err.message;
        errEl.style.display = 'block';
        btn.disabled = false;
        btn.textContent = 'ENREGISTRER';
      }
    });
  </script>
</body>
</html>`);
    } catch (error) {
        console.error('Erreur GET /reset-password :', error);
        return res.status(500).send('<h2>Erreur serveur.</h2>');
    }
});

// Validation finale du nouveau mot de passe : met à jour PostgreSQL + Firebase et génère un code de connexion auto
app.post('/api/complete-password-reset', async (req, res) => {
    try {
        const { token, newPassword } = req.body || {};
        if (!token || typeof token !== 'string' || !newPassword || typeof newPassword !== 'string') {
            return res.status(400).json({ success: false, error: 'Paramètres manquants.' });
        }
        if (newPassword.trim().length < 8) {
            return res.status(400).json({ success: false, error: 'Le mot de passe doit contenir au moins 8 caractères.' });
        }
        if (!process.env.JWT_SECRET) {
            return res.status(500).json({ success: false, error: 'Configuration serveur incomplète.' });
        }

        const tokenHash = crypto.createHash('sha256').update(token.trim()).digest('hex');
        const userRes = await pool.query(
            `SELECT id, email, firebase_uid
             FROM users
             WHERE reset_token_hash = $1
               AND reset_token_expires > NOW()`,
            [tokenHash]
        );

        if (userRes.rows.length === 0) {
            return res.status(400).json({ success: false, error: 'Lien de réinitialisation invalide ou expiré.' });
        }

        const user = userRes.rows[0];
        const cleanNewPassword = newPassword.trim();
        const newHash = await bcrypt.hash(cleanNewPassword, 12);

        // 1. Mettre à jour PostgreSQL immédiatement (invalide l'ancien mot de passe sur-le-champ)
        await pool.query(
            `UPDATE users
             SET password_hash = $1,
                 password_synced_at = NOW(),
                 reset_token_hash = NULL,
                 reset_token_expires = NULL
             WHERE id = $2`,
            [newHash, user.id]
        );

        // 2. Mettre à jour Firebase Auth pour rester 100% synchronisé
        if (firebaseAdminReady && firebaseAuth) {
            try {
                let fbUid = user.firebase_uid;
                if (!fbUid) {
                    const fbUser = await firebaseAuth.getUserByEmail(user.email);
                    fbUid = fbUser.uid;
                }
                await firebaseAuth.updateUser(fbUid, { password: cleanNewPassword });
                await pool.query('UPDATE users SET password_synced_at = NOW() WHERE id = $1', [user.id]);
            } catch (fbErr) {
                console.warn('⚠️ [RESET] Synchro mot de passe Firebase :', fbErr.message);
            }
        }

        // 3. Générer un code jetable (2 min) pour la connexion automatique dans l'application Android
        const jti = crypto.randomBytes(16).toString('hex');
        const autoLoginCode = jwt.sign(
            { userId: user.id, email: user.email, purpose: 'auto_login', jti },
            process.env.JWT_SECRET,
            { expiresIn: '2m', issuer: 'avempace-auth' }
        );

        const appRedirectUrl = `darisecure://auto-login?code=${encodeURIComponent(autoLoginCode)}`;
        console.log(`✅ [RESET] Mot de passe réinitialisé pour ${user.email}, redirection auto prête`);

        return res.status(200).json({
            success: true,
            message: 'Mot de passe réinitialisé avec succès.',
            appRedirectUrl
        });
    } catch (error) {
        console.error('Erreur POST /api/complete-password-reset :', error);
        return res.status(500).json({ success: false, error: 'Erreur interne lors de la réinitialisation.' });
    }
});

// Échange du code jetable darisecure://auto-login?code=... contre une session JWT normale
app.post('/api/exchange-auto-login', async (req, res) => {
    try {
        const { code, fcm_token } = req.body || {};
        if (!code || typeof code !== 'string') {
            return res.status(400).json({ success: false, message: 'Code manquant' });
        }
        if (!process.env.JWT_SECRET) {
            return res.status(500).json({ success: false, message: 'Configuration serveur incomplète' });
        }

        let payload;
        try {
            payload = jwt.verify(code.trim(), process.env.JWT_SECRET, { issuer: 'avempace-auth' });
        } catch (jwtErr) {
            return res.status(401).json({ success: false, message: 'Lien de connexion expiré ou invalide' });
        }

        if (payload.purpose !== 'auto_login' || !payload.jti || usedAutoLoginJtis.has(payload.jti)) {
            return res.status(401).json({ success: false, message: 'Code déjà utilisé ou invalide' });
        }
        usedAutoLoginJtis.add(payload.jti);
        setTimeout(() => usedAutoLoginJtis.delete(payload.jti), 3 * 60 * 1000);

        const result = await pool.query(
            `SELECT id, name, email, phone, avatar_url, avatar_image_id
             FROM users
             WHERE id = $1`,
            [payload.userId]
        );
        if (result.rows.length === 0) {
            return res.status(404).json({ success: false, message: 'Utilisateur introuvable' });
        }

        const user = result.rows[0];

        const autoLoginPushInfo = extractPushTokenFromBody(req.body);
        if (autoLoginPushInfo) {
            try {
                await upsertUserPushToken(user.id, autoLoginPushInfo.token, autoLoginPushInfo.platform, autoLoginPushInfo.deviceLabel);
            } catch (fcmErr) {
                console.warn('⚠️ [PUSH] Erreur enregistrement token push (auto-login) :', fcmErr.message);
            }
        }

        const sessionToken = jwt.sign(
            { userId: user.id, email: user.email },
            process.env.JWT_SECRET,
            { expiresIn: '24h', issuer: 'avempace-auth' }
        );

        return res.json({
            success: true,
            message: 'Connexion réussie',
            token: sessionToken,
            user: {
                id: user.id,
                name: user.name,
                email: user.email,
                phone: user.phone || '',
                avatar_url: user.avatar_url || '',
                avatar_image_id: user.avatar_image_id || ''
            }
        });
    } catch (error) {
        console.error('Erreur POST /api/exchange-auto-login :', error);
        return res.status(500).json({ success: false, message: 'Erreur interne lors de la connexion automatique' });
    }
});

// =====================================================
// GESTION DE L'AVATAR (MODE LOCAL)
// =====================================================

// Appel unique simplifié : upload + enregistrement BDD + suppression de l'ancien avatar en une seule requête
app.post("/set_user_picture", authMiddleware, uploadAvatarMiddleware.single('file'), async (req, res) => {
    try {
        if (!req.file) {
            return res.status(400).json({
                success: false,
                message: "Aucun fichier image reçu (champ form-data attendu : 'file')"
            });
        }

        const userId = req.user.userId;
        const imageId = req.file.filename;
        const host = req.get('host') || `localhost:${PORT}`;
        const protocol = req.protocol || 'http';
        const avatarUrl = `${protocol}://${host}/public/uploads/avatars/${imageId}`;

        // Supprimer l'ancien avatar local s'il existe
        const userRes = await pool.query('SELECT avatar_image_id FROM users WHERE id = $1', [userId]);
        const oldImageId = userRes.rows.length > 0 ? userRes.rows[0].avatar_image_id : null;
        if (oldImageId && oldImageId !== imageId) {
            try {
                const oldFilePath = path.join(uploadsDir, oldImageId);
                if (fs.existsSync(oldFilePath)) {
                    fs.unlinkSync(oldFilePath);
                }
            } catch (delErr) {
                console.warn("⚠️ [AVATAR] Erreur suppression ancien fichier :", delErr.message);
            }
        }

        await pool.query(
            'UPDATE users SET avatar_image_id = $1, avatar_url = $2 WHERE id = $3',
            [imageId, avatarUrl, userId]
        );

        console.log(`✓ [AVATAR] Photo de profil mise à jour via /set_user_picture pour user ${userId} : ${avatarUrl}`);

        return res.status(200).json({
            success: true,
            message: 'Photo de profil mise à jour avec succès',
            imageId,
            avatarUrl
        });
    } catch (err) {
        console.error('Erreur /set_user_picture :', err.message);
        return res.status(500).json({ success: false, message: err.message || 'Erreur interne du serveur' });
    }
});

// Déconnexion sécurisée : révoque le JWT actuel et retire UNIQUEMENT le token push du téléphone déconnecté
app.post('/api/logout', authMiddleware, async (req, res) => {
    try {
        const userId = req.user.userId;

        if (req.token) {
            authMiddleware.revokeToken(req.token, req.user.exp);
        }

        const logoutPushInfo = extractPushTokenFromBody(req.body);
        if (logoutPushInfo) {
            try {
                await removeUserPushToken(userId, logoutPushInfo.token);
            } catch (fcmErr) {
                console.warn(`⚠️ [LOGOUT] Erreur suppression token push pour user ${userId} :`, fcmErr.message);
            }
        }

        return res.status(200).json({
            success: true,
            message: 'Déconnexion réussie'
        });
    } catch (error) {
        console.error('Erreur /api/logout :', error.message);
        return res.status(500).json({
            success: false,
            message: 'Erreur interne lors de la déconnexion'
        });
    }
});

// Démarrage serveur (toujours placé APRÈS la déclaration de toutes les routes)
app.listen(PORT, () => {
    console.log(`Serveur démarré sur http://localhost:${PORT}`);
    // Initialisation du client MQTT (connexion, écoute alarm_system, tables + notifications FCM)
    initMqtt({ sendDeviceStatusFcm });
});