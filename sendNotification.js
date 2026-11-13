const admin = require("firebase-admin");

// 1. Charger la clé de compte de service
const serviceAccount = require("./serviceAccountKey.json");

// 2. Initialiser l'application Firebase Admin
admin.initializeApp({
  credential: admin.credential.cert(serviceAccount)
});

// 3. Définir le message
// Remplacez par un vrai token FCM récupéré depuis votre app cliente (Android/Web/iOS)
const registrationToken = "VOTRE_TOKEN_FCM_CLIENT";

const message = {
  notification: {
    title: "Alerte de test",
    body: "Notification envoyée depuis Node.js avec succès !"
  },
  data: {
    customKey: "customValue",
    timestamp: Date.now().toString()
  },
  token: registrationToken
};

// 4. Envoyer via l'API FCM
async function send() {
  try {
    const response = await admin.messaging().send(message);
    console.log("Message envoyé avec succès. ID :", response);
  } catch (error) {
    console.error("Erreur lors de l'envoi :", error);
  }
}

send();