import sys
import os
import pytest

# Adicionar o diretório raiz da app ao sys.path para importar o app.py
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'app')))

from app import app, check_password_strength, generate_secure_password

@pytest.fixture
def client():
    app.config['TESTING'] = True
    with app.test_client() as client:
        yield client

def test_check_password_strength_weak_length():
    secure, msg = check_password_strength("Short1!")
    assert not secure
    assert "pelo menos 8 caracteres" in msg

def test_check_password_strength_no_uppercase():
    secure, msg = check_password_strength("lowercase1!")
    assert not secure
    assert "uma letra maiúscula" in msg

def test_check_password_strength_no_lowercase():
    secure, msg = check_password_strength("UPPERCASE1!")
    assert not secure
    assert "uma letra minúscula" in msg

def test_check_password_strength_no_digit():
    secure, msg = check_password_strength("NoDigitsHere!")
    assert not secure
    assert "um número" in msg

def test_check_password_strength_no_special():
    secure, msg = check_password_strength("NoSpecialChar123")
    assert not secure
    assert "um caractere especial" in msg

def test_check_password_strength_secure():
    secure, msg = check_password_strength("SecureP@ssw0rd")
    assert secure
    assert "segura" in msg

def test_generate_secure_password():
    password = generate_secure_password(16)
    assert len(password) == 16
    secure, _ = check_password_strength(password)
    assert secure

def test_api_validate_weak(client):
    response = client.post('/api/validate', json={'password': 'weak'})
    data = response.get_json()
    assert response.status_code == 200
    assert not data['secure']

def test_api_validate_strong(client):
    response = client.post('/api/validate', json={'password': 'StrongP@ssw0rd!123'})
    data = response.get_json()
    assert response.status_code == 200
    assert data['secure']

def test_api_generate(client):
    response = client.get('/api/generate?length=14')
    data = response.get_json()
    assert response.status_code == 200
    assert 'password' in data
    assert len(data['password']) == 14
    
    # Valida se a senha gerada na API passa na função de checagem
    secure, _ = check_password_strength(data['password'])
    assert secure
