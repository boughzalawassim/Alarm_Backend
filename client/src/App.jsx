
import { useState } from 'react';
import './App.css';

const API = 'http://localhost:8000';

export default function App() {
  const [mode, setMode] = useState('login');
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [token, setToken] = useState('');
  const [user, setUser] = useState(null);
  const [message, setMessage] = useState('');
  const [loading, setLoading] = useState(false);

  async function handleSubmit(e) {
    e.preventDefault();
    setMessage('');
    setLoading(true);

    try {
      const endpoint =
        mode === 'register' ? '/api/register' : '/api/login';

      const body = { email, password };

      if (mode === 'register') {
        body.name = name;
      }

      const response = await fetch(API + endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.message || 'Une erreur est survenue');
      }

      if (mode === 'register') {
        setMessage('Compte créé ! Tu peux maintenant te connecter.');
        setMode('login');
        setPassword('');
      } else {
        setToken(data.token);
        setUser(data.user);
        setMessage(data.message);
      }
    } catch (error) {
      setMessage(error.message || 'Serveur inaccessible');
    } finally {
      setLoading(false);
    }
  }

  async function loadProfile() {
    try {
      const response = await fetch(API + '/api/profile', {
        headers: { Authorization: `Bearer ${token}` },
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.message || 'Impossible de charger le profil');
      }

      setUser(data.user);
      setMessage('Profil actualisé.');
    } catch (error) {
      setMessage(error.message);
    }
  }

  function logout() {
    setToken('');
    setUser(null);
    setPassword('');
    setMessage('Tu es déconnecté.');
  }

  return (
    <main className="page">
      <section className="auth-card">
        <div className="brand">AVEMPACE</div>
        <h1>Authentification</h1>
        <p className="subtitle">
          {token ? 'Ton espace utilisateur' : 'Bienvenue sur ton espace sécurisé'}
        </p>

        {token && user ? (
          <div className="profile">
            <h2>Mon profil</h2>
            <p><strong>Identifiant :</strong> {user.id}</p>
            <p><strong>Nom :</strong> {user.name}</p>
            <p><strong>Email :</strong> {user.email}</p>
            <button onClick={loadProfile} className="secondary">
              Actualiser mon profil
            </button>
            <button onClick={logout} className="logout">
              Déconnexion
            </button>
          </div>
        ) : (
          <>
            <div className="tabs">
              <button
                className={mode === 'login' ? 'active' : ''}
                onClick={() => { setMode('login'); setMessage(''); }}
                type="button"
              >
                Connexion
              </button>
              <button
                className={mode === 'register' ? 'active' : ''}
                onClick={() => { setMode('register'); setMessage(''); }}
                type="button"
              >
                Inscription
              </button>
            </div>

            <form onSubmit={handleSubmit}>
              {mode === 'register' && (
                <label>
                  Nom complet
                  <input
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    required
                    maxLength={100}
                    autoComplete="name"
                    placeholder="Ton nom"
                  />
                </label>
              )}

              <label>
                Adresse e-mail
                <input
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  required
                  maxLength={255}
                  autoComplete="email"
                  placeholder="toi@exemple.com"
                />
              </label>

              <label>
                Mot de passe
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                  minLength={mode === 'register' ? 8 : 1}
                  autoComplete={
                    mode === 'register' ? 'new-password' : 'current-password'
                  }
                  placeholder="Au moins 8 caractères à l'inscription"
                />
              </label>

              <button className="primary" disabled={loading}>
                {loading
                  ? 'Patiente...'
                  : mode === 'register'
                    ? 'Créer mon compte'
                    : 'Se connecter'}
              </button>
            </form>
          </>
        )}

        {message && <p className="message" role="status">{message}</p>}

        <p className="footer">Avempace Auth · Node.js + React</p>
      </section>
    </main>
  );
}
