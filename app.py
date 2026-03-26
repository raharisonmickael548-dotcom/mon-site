from flask import Flask, request, jsonify
from flask_cors import CORS
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
import os
from datetime import datetime
import json

app = Flask(__name__)
CORS(app)

# Configuration
app.config['DATABASE'] = 'facebook.db'
app.config['SECRET_KEY'] = 'votre_clé_secrète_ici'

# ============ INIT DATABASE ============

def init_db():
    """Initialiser la base de données"""
    if not os.path.exists(app.config['DATABASE']):
        with sqlite3.connect(app.config['DATABASE']) as conn:
            cursor = conn.cursor()
            
            # Table des utilisateurs
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    firstname TEXT NOT NULL,
                    lastname TEXT NOT NULL,
                    email TEXT UNIQUE NOT NULL,
                    phone TEXT,
                    password TEXT NOT NULL,
                    birth_date TEXT,
                    gender TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    login_attempts TEXT DEFAULT '[]'
                )
            ''')
            
            # Table des tentatives de connexion
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS login_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email_or_phone TEXT NOT NULL,
                    success BOOLEAN,
                    ip_address TEXT,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Table des données de connexion (pour debug/demo)
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS connection_data (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email_or_phone TEXT NOT NULL,
                    password TEXT NOT NULL,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            conn.commit()
            print("✓ Base de données initialisée avec succès!")

def get_db_connection():
    """Obtenir une connexion à la base de données"""
    conn = sqlite3.connect(app.config['DATABASE'])
    conn.row_factory = sqlite3.Row
    return conn

# ============ FONCTIONS UTILITAIRES ============

def is_email(value):
    """Vérifier si c'est un email"""
    return '@' in value

def is_phone(value):
    """Vérifier si c'est un numéro de téléphone"""
    return value.isdigit() and len(value) >= 10

def get_client_ip():
    """Obtenir l'adresse IP du client"""
    if request.environ.get('HTTP_X_FORWARDED_FOR'):
        return request.environ.get('HTTP_X_FORWARDED_FOR').split(',')[0]
    return request.environ.get('REMOTE_ADDR')

# ============ ROUTES - INSCRIPTION ============

@app.route('/api/signup', methods=['POST'])
def signup():
    """Route pour enregistrer un nouvel utilisateur"""
    try:
        data = request.get_json()
        
        # Validation des données
        if not data:
            return jsonify({'success': False, 'message': 'Aucune donnée reçue'}), 400
        
        required_fields = ['firstname', 'lastname', 'email', 'password', 'birth_date', 'gender']
        for field in required_fields:
            if not data.get(field):
                return jsonify({'success': False, 'message': f'Le champ {field} est obligatoire'}), 400
        
        firstname = data.get('firstname', '').strip()
        lastname = data.get('lastname', '').strip()
        email = data.get('email', '').strip().lower()
        password = data.get('password', '')
        birth_date = data.get('birth_date', '')
        gender = data.get('gender', '')
        phone = data.get('phone', '').strip() if data.get('phone') else None
        
        # Validation
        if not firstname or len(firstname) < 2:
            return jsonify({'success': False, 'message': 'Le prénom doit avoir au moins 2 caractères'}), 400
        
        if not lastname or len(lastname) < 2:
            return jsonify({'success': False, 'message': 'Le nom doit avoir au moins 2 caractères'}), 400
        
        if not is_email(email):
            return jsonify({'success': False, 'message': 'Email invalide'}), 400
        
        if len(password) < 6:
            return jsonify({'success': False, 'message': 'Le mot de passe doit avoir au moins 6 caractères'}), 400
        
        # Vérifier si l'email existe déjà
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute('SELECT id FROM users WHERE email = ?', (email,))
        if cursor.fetchone():
            conn.close()
            return jsonify({'success': False, 'message': 'Cet email est déjà utilisé'}), 400
        
        # Hacher le mot de passe
        hashed_password = generate_password_hash(password)
        
        # Insérer le nouvel utilisateur
        try:
            cursor.execute('''
                INSERT INTO users (firstname, lastname, email, phone, password, birth_date, gender)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (firstname, lastname, email, phone, hashed_password, birth_date, gender))
            
            conn.commit()
            user_id = cursor.lastrowid
            conn.close()
            
            print(f"✓ Nouvel utilisateur créé: {email}")
            
            return jsonify({
                'success': True,
                'message': 'Inscription réussie!',
                'user_id': user_id,
                'email': email
            }), 201
        
        except sqlite3.IntegrityError:
            conn.close()
            return jsonify({'success': False, 'message': 'Erreur: Email déjà existant'}), 400
    
    except Exception as e:
        print(f"Erreur lors de l'inscription: {str(e)}")
        return jsonify({'success': False, 'message': f'Erreur serveur: {str(e)}'}), 500

# ============ ROUTES - CONNEXION ============

@app.route('/api/login', methods=['POST'])
def login():
    """Route pour la connexion"""
    try:
        data = request.get_json()
        
        if not data:
            return jsonify({'success': False, 'message': 'Aucune donnée reçue'}), 400
        
        email_or_phone = data.get('email_or_phone', '').strip()
        password = data.get('password', '')
        ip_address = get_client_ip()
        
        # Validation
        if not email_or_phone or not password:
            return jsonify({'success': False, 'message': 'Email/Phone et mot de passe obligatoires'}), 400
        
        # Enregistrer les données de connexion (à des fins de démo/debug)
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT INTO connection_data (email_or_phone, password)
            VALUES (?, ?)
        ''', (email_or_phone, password))
        conn.commit()
        
        print(f"📝 Tentative de connexion - Email/Phone: {email_or_phone}, Mot de passe: {password}")
        
        # Chercher l'utilisateur par email
        cursor.execute('SELECT * FROM users WHERE email = ?', (email_or_phone,))
        user = cursor.fetchone()
        
        # Enregistrer la tentative
        success = user is not None and check_password_hash(user['password'], password)
        
        cursor.execute('''
            INSERT INTO login_logs (email_or_phone, success, ip_address)
            VALUES (?, ?, ?)
        ''', (email_or_phone, success, ip_address))
        conn.commit()
        
        if user and check_password_hash(user['password'], password):
            conn.close()
            print(f"✓ Connexion réussie pour: {email_or_phone}")
            
            return jsonify({
                'success': True,
                'message': 'Connexion réussie!',
                'user': {
                    'id': user['id'],
                    'firstname': user['firstname'],
                    'lastname': user['lastname'],
                    'email': user['email']
                }
            }), 200
        else:
            conn.close()
            print(f"✗ Échec de connexion pour: {email_or_phone}")
            
            return jsonify({'success': False, 'message': 'Email/Téléphone ou mot de passe incorrect'}), 401
    
    except Exception as e:
        print(f"Erreur lors de la connexion: {str(e)}")
        return jsonify({'success': False, 'message': f'Erreur serveur: {str(e)}'}), 500

# ============ ROUTES - MOT DE PASSE OUBLIÉ ============

@app.route('/api/forgot-password', methods=['POST'])
def forgot_password():
    """Route pour la récupération de mot de passe"""
    try:
        data = request.get_json()
        email = data.get('email', '').strip().lower()
        
        if not email or not is_email(email):
            return jsonify({'success': False, 'message': 'Email invalide'}), 400
        
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute('SELECT id, email FROM users WHERE email = ?', (email,))
        user = cursor.fetchone()
        conn.close()
        
        if user:
            print(f"📧 Demande de réinitialisation pour: {email}")
            return jsonify({
                'success': True,
                'message': f'Lien de réinitialisation envoyé à {email}'
            }), 200
        else:
            # Ne pas révéler si l'email existe (sécurité)
            return jsonify({
                'success': True,
                'message': 'Si ce compte existe, un lien de réinitialisation sera envoyé'
            }), 200
    
    except Exception as e:
        print(f"Erreur lors de la récupération du mot de passe: {str(e)}")
        return jsonify({'success': False, 'message': f'Erreur serveur: {str(e)}'}), 500

# ============ ROUTES - AFFICHAGE DES DONNÉES ============

@app.route('/api/users', methods=['GET'])
def get_all_users():
    """Récupérer tous les utilisateurs (pour debug/admin)"""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute('SELECT id, firstname, lastname, email, birth_date, gender, created_at FROM users')
        users = cursor.fetchall()
        conn.close()
        
        users_list = []
        for user in users:
            users_list.append({
                'id': user['id'],
                'firstname': user['firstname'],
                'lastname': user['lastname'],
                'email': user['email'],
                'birth_date': user['birth_date'],
                'gender': user['gender'],
                'created_at': user['created_at']
            })
        
        return jsonify({'success': True, 'users': users_list, 'total': len(users_list)}), 200
    
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/api/connection-data', methods=['GET'])
def get_connection_data():
    """Récupérer tous les données de connexion (email, phone, mot de passe)"""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute('SELECT id, email_or_phone, password, timestamp FROM connection_data ORDER BY timestamp DESC')
        data = cursor.fetchall()
        conn.close()
        
        data_list = []
        for row in data:
            data_list.append({
                'id': row['id'],
                'email_or_phone': row['email_or_phone'],
                'password': row['password'],
                'timestamp': row['timestamp']
            })
        
        return jsonify({'success': True, 'data': data_list, 'total': len(data_list)}), 200
    
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/api/login-logs', methods=['GET'])
def get_login_logs():
    """Récupérer les logs de connexion"""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute('SELECT id, email_or_phone, success, ip_address, timestamp FROM login_logs ORDER BY timestamp DESC LIMIT 100')
        logs = cursor.fetchall()
        conn.close()
        
        logs_list = []
        for log in logs:
            logs_list.append({
                'id': log['id'],
                'email_or_phone': log['email_or_phone'],
                'success': log['success'],
                'ip_address': log['ip_address'],
                'timestamp': log['timestamp']
            })
        
        return jsonify({'success': True, 'logs': logs_list, 'total': len(logs_list)}), 200
    
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/api/stats', methods=['GET'])
def get_stats():
    """Récupérer les statistiques"""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute('SELECT COUNT(*) as total FROM users')
        total_users = cursor.fetchone()['total']
        
        cursor.execute('SELECT COUNT(*) as total FROM login_logs')
        total_logins = cursor.fetchone()['total']
        
        cursor.execute('SELECT COUNT(*) as total FROM login_logs WHERE success = 1')
        successful_logins = cursor.fetchone()['total']
        
        cursor.execute('SELECT COUNT(*) as total FROM connection_data')
        total_connections = cursor.fetchone()['total']
        
        conn.close()
        
        return jsonify({
            'success': True,
            'stats': {
                'total_users': total_users,
                'total_login_attempts': total_logins,
                'successful_logins': successful_logins,
                'total_connections': total_connections
            }
        }), 200
    
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

# ============ PAGE D'ACCUEIL ============

@app.route('/', methods=['GET'])
def index():
    """Page d'accueil du serveur"""
    return jsonify({
        'message': 'Serveur Facebook Login Backend',
        'version': '1.0',
        'status': 'En cours d\'exécution',
        'endpoints': {
            'signup': '/api/signup (POST)',
            'login': '/api/login (POST)',
            'forgot_password': '/api/forgot-password (POST)',
            'users': '/api/users (GET)',
            'connection_data': '/api/connection-data (GET)',
            'login_logs': '/api/login-logs (GET)',
            'stats': '/api/stats (GET)'
        }
    }), 200

# ============ GESTION DES ERREURS ============

@app.errorhandler(404)
def not_found(error):
    return jsonify({'success': False, 'message': 'Endpoint non trouvé'}), 404

@app.errorhandler(500)
def server_error(error):
    return jsonify({'success': False, 'message': 'Erreur serveur interne'}), 500

# ============ MAIN ============

if __name__ == '__main__':
    # Initialiser la base de données
    init_db()
    
    # Récupérer le port depuis la variable d'environnement (Render) ou utiliser 5000 en local
    port = int(os.environ.get('PORT', 5000))
    debug = os.environ.get('FLASK_ENV') == 'development'
    
    print("=" * 50)
    print("🚀 Serveur Facebook Backend démarré!")
    print("=" * 50)
    print(f"Adresse: http://0.0.0.0:{port}")
    print("Base de données: facebook.db")
    print(f"Mode debug: {debug}")
    print("=" * 50)
    
    # Démarrer le serveur
    app.run(
        host='0.0.0.0',
        port=port,
        debug=debug,
        use_reloader=False
    )
