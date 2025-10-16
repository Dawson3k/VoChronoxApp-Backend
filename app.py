import psycopg2
import bcrypt
import os
from flask import Flask, request, jsonify
from flask_cors import CORS
import jwt
import datetime

# --- Configuration ---
app = Flask(__name__)
# This allows your Swift app to communicate with this server
CORS(app) 

# We will get this from Render's Environment Variables later
# The os.environ.get() is a safe way to read them.
DB_CONNECTION_STRING = os.environ.get("DB_URI", None)
SECRET_KEY = os.environ.get("SECRET_KEY", "default-secret-key")


# --- Database Connection Helper ---
def get_db_connection():
    """Establishes a connection to the database."""
    if not DB_CONNECTION_STRING:
        print("❌ DATABASE URI NOT SET IN ENVIRONMENT!")
        return None
    try:
        conn = psycopg2.connect(DB_CONNECTION_STRING)
        return conn
    except psycopg2.OperationalError as e:
        print(f"❌ Could not connect to the database: {e}")
        return None

# --- API Endpoints ---

@app.route('/register', methods=['POST'])
def register_user():
    """
    Endpoint to register a new user.
    Expects a JSON body with 'username' and 'password'.
    """
    data = request.get_json()
    if not data or not 'username' in data or not 'password' in data:
        return jsonify({"error": "Username and password are required"}), 400

    username = data['username']
    password = data['password']

    password_bytes = password.encode('utf-8')
    salt = bcrypt.gensalt()
    hashed_password = bcrypt.hashpw(password_bytes, salt)

    sql = "INSERT INTO users (username, password_hash) VALUES (%s, %s);"

    conn = get_db_connection()
    if not conn:
        return jsonify({"error": "Database connection failed"}), 500

    try:
        with conn.cursor() as cur:
            cur.execute(sql, (username, hashed_password.decode('utf-8')))
            conn.commit()
            return jsonify({"message": f"User '{username}' registered successfully!"}), 201
    except psycopg2.IntegrityError:
        return jsonify({"error": f"Username '{username}' already exists."}), 409
    except Exception as e:
        return jsonify({"error": f"An error occurred: {e}"}), 500
    finally:
        if conn:
            conn.close()


@app.route('/login', methods=['POST'])
def login_user():
    """
    Endpoint to log a user in.
    Expects a JSON body with 'username' and 'password'.
    Returns an authentication token if successful.
    """
    data = request.get_json()
    if not data or not 'username' in data or not 'password' in data:
        return jsonify({"error": "Username and password are required"}), 400

    username = data['username']
    password = data['password']

    sql = "SELECT password_hash FROM users WHERE username = %s;"

    conn = get_db_connection()
    if not conn:
        return jsonify({"error": "Database connection failed"}), 500

    try:
        with conn.cursor() as cur:
            cur.execute(sql, (username,))
            result = cur.fetchone()

            if result is None:
                return jsonify({"error": "Invalid credentials"}), 401

            stored_hash_bytes = result[0].encode('utf-8')
            password_bytes = password.encode('utf-8')

            if bcrypt.checkpw(password_bytes, stored_hash_bytes):
                token = jwt.encode({
                    'username': username,
                    'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=24)
                }, SECRET_KEY, algorithm="HS256")
                return jsonify({"message": "Login successful!", "token": token})
            else:
                return jsonify({"error": "Invalid credentials"}), 401
    except Exception as e:
        return jsonify({"error": f"An error occurred: {e}"}), 500
    finally:
        if conn:
            conn.close()