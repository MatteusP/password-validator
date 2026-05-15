import string
import secrets
import re
from flask import Flask, request, jsonify, render_template

app = Flask(__name__)

def check_password_strength(password):
    if len(password) < 8:
        return False, "A senha deve ter pelo menos 8 caracteres."
    if not re.search(r"[A-Z]", password):
        return False, "A senha deve conter pelo menos uma letra maiúscula."
    if not re.search(r"[a-z]", password):
        return False, "A senha deve conter pelo menos uma letra minúscula."
    if not re.search(r"\d", password):
        return False, "A senha deve conter pelo menos um número."
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        return False, "A senha deve conter pelo menos um caractere especial."
    return True, "A senha é segura!"

def generate_secure_password(length=12):
    characters = string.ascii_letters + string.digits + "!@#$%^&*()"
    while True:
        password = ''.join(secrets.choice(characters) for i in range(length))
        is_secure, _ = check_password_strength(password)
        if is_secure:
            return password

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/validate', methods=['POST'])
def validate_password():
    data = request.get_json()
    if not data or 'password' not in data:
        return jsonify({"error": "Senha não fornecida."}), 400
    
    password = data['password']
    is_secure, message = check_password_strength(password)
    
    return jsonify({
        "secure": is_secure,
        "message": message
    })

@app.route('/api/generate', methods=['GET'])
def generate_password():
    length = request.args.get('length', default=12, type=int)
    if length < 8:
        length = 8
    elif length > 128:
        length = 128
        
    password = generate_secure_password(length)
    return jsonify({
        "password": password
    })

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
