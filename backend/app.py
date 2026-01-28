from flask import Flask, request, jsonify, make_response, session, redirect
from flask_cors import CORS
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash 

app = Flask(__name__)

CORS(app, supports_credentials=True)

app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///users.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db = SQLAlchemy(app)

app.secret_key = 'iamsuperman'

# --- MODELS ---

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)

class Profile(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    admin_name = db.Column(db.String(100), default="Admin User")
    site_name = db.Column(db.String(100), default="builderscouts")
    phone = db.Column(db.String(20), default="+1 (431) 388-3800")
    email = db.Column(db.String(100), default="admin@builderscouts.com")
    address = db.Column(db.Text, default="Winnipeg, Montero")

with app.app_context():
    db.create_all()
    if not Profile.query.first():
        db.session.add(Profile())
        db.session.commit()

@app.after_request
def add_cors_headers(response):
    response.headers.add("Access-Control-Allow-Origin", "*")
    response.headers.add("Access-Control-Allow-Headers", "Content-Type,Authorization")
    response.headers.add("Access-Control-Allow-Methods", "GET,PUT,POST,DELETE,OPTIONS")
    return response

# --- AUTH ROUTES ---

@app.route('/api/login', methods=['POST', 'OPTIONS'])
def login():
    if request.method == 'OPTIONS': return make_response()
    data = request.json
    email, password = data.get('email'), data.get('password')
    user = User.query.filter_by(email=email).first()
    if user and check_password_hash(user.password, password):
        session['email'] = email
        return jsonify({"message": "Login successful!", "user": {"email": user.email}}), 200
    return jsonify({"error": "Invalid email or password"}), 401

@app.route('/api/createuser', methods=['POST', 'OPTIONS'])
def create_user():
    if request.method == 'OPTIONS': return make_response()
    data = request.json
    email, password, confirm = data.get('email'), data.get('password'), data.get('confirm_password')
    if not email or not password: return jsonify({"error": "Required fields missing"}), 400
    if confirm and password != confirm: return jsonify({"error": "Passwords do not match"}), 400
    if User.query.filter_by(email=email).first(): return jsonify({"error": "User already exists"}), 409
    
    new_user = User(email=email, password=generate_password_hash(password))
    db.session.add(new_user)
    db.session.commit()
    session['email'] = email
    return jsonify({"message": "User created"}), 201

# --- LOGOUT ROUTE ---

@app.route('/api/logout', methods=['POST', 'OPTIONS'])
def logout():
    if request.method == 'OPTIONS':
        session.pop('email', None)
        return make_response()
    
     
    return jsonify({
        "status": "success",
        "message": "Logged out successfully. Redirecting..."
    }), 200

# --- PROFILE ROUTES ---

@app.route('/api/profile', methods=['GET'])
def get_profile():
    if 'username' != session:
        return f"Logged in as {session['username']}"
    p = Profile.query.first()
    return jsonify({
        "adminName": p.admin_name,
        "siteName": p.site_name,
        "phone": p.phone,
        "email": p.email,
        "address": p.address
    }), 200

@app.route('/api/profile', methods=['POST', 'OPTIONS'])
def update_profile():
    if request.method == 'OPTIONS': return make_response()
    data = request.json
    p = Profile.query.first()
    
    p.admin_name = data.get('adminName')
    p.site_name = data.get('siteName')
    p.phone = data.get('phone')
    p.email = data.get('email')
    p.address = data.get('address')
    
    db.session.commit()
    return jsonify({"message": "Profile updated"}), 200

if __name__ == '__main__':
    app.run(debug=True, port=8000)