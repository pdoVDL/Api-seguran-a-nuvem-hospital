# api_client.py

import requests
import json

# --- 1. CONFIGURAÇÕES ---
# Altere estas variáveis para corresponder ao seu ambiente e usuário.
BASE_URL = "http://127.0.0.1:8000"
USERNAME = "medico_teste"  # Novo usuário para teste
PASSWORD = "senha_teste_456" # Nova senha para o usuário de teste

# Variável para armazenar o token. Começa vazia.
access_token = None

# --- 2. FUNÇÃO DE LOGIN ---
# Esta função envia as credenciais para a API e armazena o token.
def login():
    """Faz login na API, armazena o token e retorna True em sucesso, False em falha."""
    global access_token
    
    print(f"Tentando fazer login como '{USERNAME}'...")
    
    # O endpoint de token do FastAPI espera os dados como 'form data', não como JSON.
    # Por isso, usamos o parâmetro 'data' em vez de 'json'.
    login_payload = {
        'username': USERNAME,
        'password': PASSWORD
    }
    
    try:
        response = requests.post(f"{BASE_URL}/auth/token", data=login_payload)
        
        # Verifica se a requisição foi bem-sucedida
        response.raise_for_status() 
        
        token_data = response.json()
        access_token = token_data['access_token']
        
        print("✅ Login realizado com sucesso! Token armazenado.")
        return True
        
    except requests.exceptions.RequestException as e:
        print(f"❌ Erro no login: {e}")
        if e.response:
            # Adiciona um try/except para o caso da resposta não ser um JSON válido
            try:
                print(f"   Detalhes: {e.response.json()}")
            except json.JSONDecodeError:
                print(f"   Resposta não-JSON: {e.response.text}")
        access_token = None # Garante que o token esteja nulo em caso de falha
        return False

# --- 3. FUNÇÃO PARA CHAMAR ENDPOINT PROTEGIDO ---
# Esta função usa o token armazenado para criptografar dados.
def encrypt_some_data():
    """Chama o endpoint de criptografia e retorna o file_id em caso de sucesso."""
    if not access_token:
        print("⚠️ Não é possível continuar. Faça o login primeiro.")
        return None

    print("\nTentando acessar o endpoint protegido /crypto/encrypt...")
    
    # Monta o cabeçalho de autorização no formato esperado: "Bearer <token>"
    headers = {
        "Authorization": f"Bearer {access_token}"
    }

    # Dados que queremos enviar para criptografar
    encrypt_payload = {
        "filename": "prontuario_automatico.txt",
        "plaintext": "Paciente João da Silva, consulta de rotina."
    }

    try:
        response = requests.post(
            f"{BASE_URL}/crypto/encrypt",
            headers=headers,
            json=encrypt_payload  # Aqui usamos 'json' porque o endpoint espera um corpo JSON
        )
        
        response.raise_for_status()
        
        print("✅ Dados criptografados com sucesso!")
        response_data = response.json()
        print(f"   Resposta da API: {response_data}")
        return response_data.get("file_id")

    except requests.exceptions.RequestException as e:
        print(f"❌ Erro ao acessar endpoint protegido: {e}")
        if e.response:
            print(f"   Status: {e.response.status_code}")
            print(f"   Detalhes: {e.response.json()}")
        return None

# --- 3.5. FUNÇÃO PARA DESCRIPTOGRAFAR UM ARQUIVO ---
def decrypt_file_by_id(file_id: str):
    """Chama o endpoint de descriptografia para um dado file_id."""
    if not access_token:
        print("⚠️ Não é possível descriptografar. Faça o login primeiro.")
        return

    print(f"\nTentando descriptografar o arquivo com ID: {file_id}...")

    headers = {"Authorization": f"Bearer {access_token}"}
    decrypt_payload = {"file_id": file_id}

    try:
        response = requests.post(
            f"{BASE_URL}/crypto/decrypt",
            headers=headers,
            json=decrypt_payload
        )
        response.raise_for_status()
        
        print("✅ Arquivo descriptografado com sucesso!")
        data = response.json()
        print(f"   Nome do Arquivo: {data.get('filename')}")
        print(f"   Conteúdo: {data.get('plaintext')}")

    except requests.exceptions.RequestException as e:
        print(f"❌ Erro ao descriptografar arquivo: {e}")
        if e.response:
            print(f"   Status: {e.response.status_code}")
            print(f"   Detalhes: {e.response.json()}")

# --- 4. EXECUÇÃO DO SCRIPT ---
if __name__ == "__main__":
    # Primeiro, fazemos o login para obter o token
    if login():
        # Se o login foi bem-sucedido, tentamos criptografar os dados.
        file_id = encrypt_some_data()
        
        # Se a criptografia funcionou e obtivemos um file_id,
        # tentamos descriptografar o mesmo arquivo.
        if file_id:
            decrypt_file_by_id(file_id)
    else:
        print("\nExecução interrompida devido à falha no login.")
