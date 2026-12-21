
const jwt = require('jsonwebtoken');

// Liste en mémoire des jetons révoqués (token -> timestamp d'expiration en ms)
const revokedTokens = new Map();

function cleanupRevokedTokens() {
    const now = Date.now();
    for (const [tok, expMs] of revokedTokens.entries()) {
        if (expMs <= now) {
            revokedTokens.delete(tok);
        }
    }
}

function revokeToken(token, expSeconds) {
    if (!token) return;
    cleanupRevokedTokens();
    const expMs = expSeconds ? expSeconds * 1000 : Date.now() + 24 * 60 * 60 * 1000;
    revokedTokens.set(token, expMs);
}

function isTokenRevoked(token) {
    const expMs = revokedTokens.get(token);
    if (!expMs) return false;
    if (expMs <= Date.now()) {
        revokedTokens.delete(token);
        return false;
    }
    return true;
}

function verifyToken(req, res, next) {
    const authHeader = req.headers.authorization;

    // Vérifier la présence du jeton Bearer
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return res.status(401).json({
            success: false,
            message: 'Jeton JWT manquant'
        });
    }

    const token = authHeader.slice(7).trim();

    if (!token) {
        return res.status(401).json({
            success: false,
            message: 'Jeton JWT manquant'
        });
    }

    if (isTokenRevoked(token)) {
        return res.status(401).json({
            success: false,
            message: 'Session déconnectée, veuillez vous reconnecter'
        });
    }

    // Vérifier le jeton
    try {
        const decoded = jwt.verify(
            token,
            process.env.JWT_SECRET,
            {
                issuer: 'avempace-auth',
                algorithms: ['HS256']
            }
        );

        req.user = decoded;
        req.token = token;
        next();

    } catch (error) {
        return res.status(401).json({
            success: false,
            message: 'Jeton invalide ou expiré'
        });
    }
}

verifyToken.revokeToken = revokeToken;
verifyToken.isTokenRevoked = isTokenRevoked;

module.exports = verifyToken;
