# 🔐 User Auth API

A REST API built with Flask that handles user registration, login, and protected routes using bcrypt password hashing and JWT tokens.

---

## 🛠 Tech Stack

- **Python 3**
- **Flask** — web framework
- **SQLite** — lightweight database
- **bcrypt** — password hashing
- **PyJWT** — JSON Web Token generation and verification

---

## 📁 Project Structure

```
auth_api/
├── app.py         # Routes, JWT logic, and auth middleware
├── database.py    # Database connection and setup
└── users.db       # Auto-created on first run
```

---

## ⚙️ Setup & Installation

**1. Clone the repo and navigate into the project folder:**
```bash
git clone https://github.com/YOUR_USERNAME/auth-api.git
cd auth-api
```

**2. Create and activate a virtual environment:**
```bash
python3 -m venv venv
source venv/bin/activate
```

**3. Install dependencies:**
```bash
pip install flask bcrypt pyjwt
```

**4. Run the server:**
```bash
python3 app.py
```

Server runs at `http://127.0.0.1:5000`

---

## 🔌 API Endpoints

| Method | Endpoint | Auth Required | Description |
|--------|----------|---------------|-------------|
| `POST` | `/register` | No | Create a new user account |
| `POST` | `/login` | No | Login and receive a JWT token |
| `GET` | `/profile` | Yes | Get the logged-in user's profile |

---

## 🧪 Testing the API

**Register a new user:**
```bash
curl -X POST http://127.0.0.1:5000/register \
  -H "Content-Type: application/json" \
  -d '{"email": "me@test.com", "password": "hello123"}'
```

**Login:**
```bash
curl -X POST http://127.0.0.1:5000/login \
  -H "Content-Type: application/json" \
  -d '{"email": "me@test.com", "password": "hello123"}'
```

Copy the `token` value from the response.

**Access protected profile route:**
```bash
curl http://127.0.0.1:5000/profile \
  -H "Authorization: Bearer YOUR_TOKEN_HERE"
```

**Access profile without a token (should return 401):**
```bash
curl http://127.0.0.1:5000/profile
```

---

## 📦 Example Responses

**POST /register**
```json
{
  "message": "user registered successfully"
}
```

**POST /login**
```json
{
  "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
}
```

**GET /profile** (with valid token)
```json
{
  "id": 1,
  "email": "me@test.com"
}
```

---

## 📌 HTTP Status Codes Used

| Code | Meaning |
|------|---------|
| `200` | OK — successful login or profile fetch |
| `201` | Created — user registered successfully |
| `400` | Bad Request — missing email or password |
| `401` | Unauthorized — wrong credentials or missing/invalid token |
| `404` | Not Found — user doesn't exist |
| `409` | Conflict — email already registered |

---

## 🔒 Security Notes

- Passwords are hashed with **bcrypt** before storage — never stored as plain text
- JWT tokens expire after **24 hours**
- Login errors are intentionally vague (`"invalid email or password"`) to prevent account enumeration
- The `SECRET_KEY` should be stored in an environment variable in production — never hardcoded

---

## 💡 Concepts Covered

- Password hashing with bcrypt
- JWT token generation and verification
- Stateless authentication
- Protected routes using Python decorators
- Middleware pattern in Flask
