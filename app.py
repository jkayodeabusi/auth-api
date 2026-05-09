# app.py
# Three routes:
#   POST /register  → create a new user account
#   POST /login     → verify credentials, return a JWT token
#   GET  /profile   → protected route, only accessible with a valid token

from flask import Flask, request, jsonify
import bcrypt
# bcrypt handles password hashing for us.
# It's the industry standard — used by companies everywhere including Google.

import jwt
# jwt is from the PyJWT library.
# It lets us create and verify JSON Web Tokens.

import datetime
# We need datetime to set token expiry times — tokens shouldn't last forever.

from functools import wraps
# wraps is a helper for building decorators (we'll use this for route protection).

from database import get_connection, init_db

# ─── App Setup ────────────────────────────────────────────────────────────────

app = Flask(__name__)

SECRET_KEY = "super-secret-key-change-this-in-production"
# This is the key used to SIGN and VERIFY JWT tokens.
# Anyone with this key can forge tokens — so in real apps:
#   1. Make it long and random (32+ characters)
#   2. Store it in an environment variable, NEVER hardcode it like this
#   3. Never commit it to Git
# For learning purposes, hardcoding is fine.


# ─── Auth Middleware (Decorator) ──────────────────────────────────────────────

def token_required(f):
    """
    This is a DECORATOR — a function that wraps another function to add behaviour.
    We'll put @token_required above any route that needs authentication.
    It runs BEFORE the route handler, checks the token, and either:
      - passes the user data through (if token is valid)
      - returns 401 Unauthorized (if token is missing or invalid)
    """

    @wraps(f)
    # @wraps(f) preserves the original function's name and docstring.
    # Without it, Flask gets confused because all decorated functions would look the same.

    def decorated(*args, **kwargs):
        # *args and **kwargs pass through any arguments the original route function expects.

        token = None

        # JWT tokens are sent in the request header like this:
        # Authorization: Bearer eyJhbGciOiJIUzI1NiJ9...
        # We need to extract just the token part (after "Bearer ")
        auth_header = request.headers.get("Authorization")
        # request.headers is a dict of all HTTP headers the client sent.

        if auth_header and auth_header.startswith("Bearer "):
            token = auth_header.split(" ")[1]
            # Split "Bearer eyJ..." by space → ["Bearer", "eyJ..."]
            # Index [1] gives us just the token string.

        if not token:
            return jsonify({"error": "token is missing"}), 401
            # 401 = Unauthorized — the client didn't provide credentials

        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
            # jwt.decode() does two things at once:
            #   1. Verifies the signature (was this token made with our SECRET_KEY?)
            #   2. Decodes the payload (gives us back the dict we put in at login)
            # algorithms=["HS256"] → we tell it which algorithm to expect (must match what we used to sign)
            # If anything is wrong, it raises an exception — caught below.

            current_user_id = payload["user_id"]
            # Extract the user_id we stored inside the token at login time.

        except jwt.ExpiredSignatureError:
            return jsonify({"error": "token has expired"}), 401
            # The token was valid but it's past its expiry time.

        except jwt.InvalidTokenError:
            return jsonify({"error": "token is invalid"}), 401
            # Covers tampered tokens, wrong secret key, malformed tokens, etc.

        return f(current_user_id, *args, **kwargs)
        # Token is valid! Call the original route function, passing the user_id as first argument.
        # The route handler can then use current_user_id to know WHO is making the request.

    return decorated
    # Return the wrapper function — this is how decorators work in Python.


# ─── Routes ───────────────────────────────────────────────────────────────────

@app.route("/register", methods=["POST"])
def register():
    """
    POST /register
    Client sends:  { "email": "user@example.com", "password": "secret123" }
    Server responds: success message or error
    """

    data = request.get_json()

    # Validate input — always check before touching the database
    if not data or not data.get("email") or not data.get("password"):
        return jsonify({"error": "email and password are required"}), 400

    email    = data["email"]
    password = data["password"]

    # Basic password strength check — real apps use more rules
    if len(password) < 6:
        return jsonify({"error": "password must be at least 6 characters"}), 400

    # Hash the password BEFORE storing it.
    # bcrypt.hashpw() takes bytes, so we encode the string first.
    # bcrypt.gensalt() generates a random "salt" — extra random data mixed into the hash
    # so that two users with the same password get different hashes.
    password_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())
    # password.encode("utf-8") → converts string "secret123" to bytes b"secret123"
    # bcrypt.gensalt()         → generates something like b"$2b$12$randomstuff..."
    # Result: password_hash    → b"$2b$12$KIXsmV3rq..." (60 bytes, always)

    conn = get_connection()

    try:
        conn.execute(
            "INSERT INTO users (email, password_hash) VALUES (?, ?)",
            (email, password_hash)
            # We store the hash, never the original password.
            # Even if your database gets stolen, attackers can't reverse hashes.
        )
        conn.commit()
        conn.close()
        return jsonify({"message": "user registered successfully"}), 201

    except Exception:
        # If the email already exists, SQLite raises an error because of UNIQUE constraint.
        # We catch it and return a helpful message instead of crashing.
        conn.close()
        return jsonify({"error": "email already registered"}), 409
        # 409 = Conflict — the resource already exists


@app.route("/login", methods=["POST"])
def login():
    """
    POST /login
    Client sends:   { "email": "user@example.com", "password": "secret123" }
    Server responds: { "token": "eyJ..." } if credentials are correct
    """

    data = request.get_json()

    if not data or not data.get("email") or not data.get("password"):
        return jsonify({"error": "email and password are required"}), 400

    email    = data["email"]
    password = data["password"]

    conn = get_connection()

    user = conn.execute(
        "SELECT * FROM users WHERE email = ?", (email,)
    ).fetchone()

    conn.close()

    if user is None:
        # User with this email doesn't exist.
        # We return the same message as wrong password — intentionally vague.
        # Telling attackers "email not found" helps them enumerate valid accounts.
        return jsonify({"error": "invalid email or password"}), 401

    # Verify the password against the stored hash.
    # bcrypt.checkpw() hashes the input and compares — it never decrypts.
    password_matches = bcrypt.checkpw(
        password.encode("utf-8"),  # What the user just typed, as bytes
        user["password_hash"]      # The hash stored in our database
    )

    if not password_matches:
        return jsonify({"error": "invalid email or password"}), 401
        # Same vague message — don't tell them the email was right but password wrong.

    # Credentials are correct — create a JWT token.
    payload = {
        "user_id": user["id"],
        # This is the data we embed in the token.
        # Keep it minimal — tokens are sent with every request.
        # Never put sensitive data (passwords, card numbers) in a token payload.

        "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=24)
        # exp = expiry time. After 24 hours this token stops working.
        # jwt.decode() checks this automatically and raises ExpiredSignatureError.
        # Short expiry = better security. Real apps use 15min access tokens + refresh tokens.
    }

    token = jwt.encode(payload, SECRET_KEY, algorithm="HS256")
    # jwt.encode() signs the payload with our SECRET_KEY using the HS256 algorithm.
    # Returns a string like: "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyX2lkIjoxfQ.abc123..."

    return jsonify({"token": token}), 200


@app.route("/profile", methods=["GET"])
@token_required
# This decorator runs BEFORE get_profile().
# If the token is missing/invalid, it returns 401 and get_profile() never runs.
# If the token is valid, it calls get_profile(current_user_id) with the user's id.
def get_profile(current_user_id):
    """
    GET /profile
    Requires header:  Authorization: Bearer <token>
    Server responds:  the logged-in user's profile data
    """
    # current_user_id was passed in by the @token_required decorator.
    # We know it's a valid, authenticated user — no need to verify again.

    conn = get_connection()

    user = conn.execute(
        "SELECT id, email FROM users WHERE id = ?", (current_user_id,)
        # SELECT id, email — NOT password_hash.
        # Never return password hashes in responses, even hashed ones.
    ).fetchone()

    conn.close()

    if user is None:
        return jsonify({"error": "user not found"}), 404

    return jsonify({
        "id":    user["id"],
        "email": user["email"]
    }), 200


# ─── Entry Point ──────────────────────────────────────────────────────────────

if __name__ == "__main__":
    init_db()       # Create users table if it doesn't exist
    app.run(debug=True)
