# === API Segurança Hospital (Organizada com Routers) ===
# Arquivo reestruturado com os endpoints dentro dos routers

from fastapi import FastAPI, HTTPException, Depends, status, Request, APIRouter
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel, Field
from typing import Optional, List
from passlib.context import CryptContext
from jose import JWTError, jwt
from datetime import datetime, timedelta
import sqlite3
import os
import uuid
import pyotp
from cryptography.fernet import Fernet

# Carrega variáveis de ambiente do arquivo .env
from dotenv import load_dotenv
load_dotenv()

# ---------------- CONFIG ----------------
SECRET_KEY = os.getenv("SECRET_KEY", "uma-chave-secreta-forte-para-desenvolvimento")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60
DB_FILE = "hospital_storage.db"
BACKUP_DIR = "backups"

# A chave Fernet DEVE ser persistente. Carregue-a de uma variável de ambiente.
# Se não existir, a aplicação irá falhar ao iniciar, o que é o comportamento desejado.
FERNET_KEY = os.getenv("FERNET_KEY")
if not FERNET_KEY:
    raise ValueError("A variável de ambiente FERNET_KEY não foi definida! Gere uma com 'Fernet.generate_key().decode()' e configure-a.")

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/token")
fernet = Fernet(FERNET_KEY.encode())

app = FastAPI(title="API Segurança - Hospital", version="1.0")

# Register Routers (Agora depois de declarar todos eles)
# Routers serão incluídos após definição completa

# ---------------- DATABASE INIT ----------------
def init_db():
    # check_same_thread=False é necessário para o FastAPI usar o SQLite.
    conn = sqlite3.connect(DB_FILE, check_same_thread=False)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            username TEXT UNIQUE,
            hashed_password TEXT,
            role TEXT,
            totp_secret TEXT,
            is_active INTEGER
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS audit_log (
            id TEXT PRIMARY KEY,
            ts TEXT,
            user TEXT,
            action TEXT,
            details TEXT
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS files (
            id TEXT PRIMARY KEY,
            owner TEXT,
            filename TEXT,
            encrypted_data BLOB,
            created_at TEXT
        )
    """)
    conn.commit()
    conn.close()

init_db()
os.makedirs(BACKUP_DIR, exist_ok=True)

# ---------------- MODELS ----------------
class UserCreate(BaseModel):
    username: str
    password: str
    role: str = Field(default="user")

class Token(BaseModel):
    access_token: str
    token_type: str

class EncryptRequest(BaseModel):
    filename: str
    plaintext: str

class DecryptRequest(BaseModel):
    file_id: str

class BackupResponse(BaseModel):
    backup_file: str
    ts: str

# ---------------- UTIL ----------------
def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def get_db():
    """Dependência do FastAPI para gerenciar conexões com o banco de dados."""
    conn = sqlite3.connect(DB_FILE, check_same_thread=False)
    try:
        yield conn
    finally:
        conn.close()

def log_audit(db: sqlite3.Connection, user: Optional[str], action: str, details: Optional[str] = None):
    cur = db.cursor()
    cur.execute(
        "INSERT INTO audit_log VALUES (?, ?, ?, ?, ?)",
        (str(uuid.uuid4()), datetime.utcnow().isoformat(), user or "anonymous", action, details or "")
    )
    db.commit()

async def get_current_user(token: str = Depends(oauth2_scheme), db: sqlite3.Connection = Depends(get_db)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Token inválido ou expirado",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise credentials_exception
    except JWTError:
        raise credentials_exception

    cur = db.cursor()
    cur.execute("SELECT id, username, hashed_password, role, totp_secret, is_active FROM users WHERE username=?", (username,))
    row = cur.fetchone()
    if not row:
        raise credentials_exception
    return {"id": row[0], "username": row[1], "role": row[3]}

# ---------------- ROUTERS ----------------
auth_router = APIRouter(prefix="/auth", tags=["Autenticação"])
crypto_router = APIRouter(prefix="/crypto", tags=["Criptografia"])
backup_router = APIRouter(prefix="/backup", tags=["Backup"])
monitor_router = APIRouter(prefix="/monitor", tags=["Monitoramento"])

# ------------ AUTH -------------
@auth_router.post("/register", status_code=201)
def register(u: UserCreate, db: sqlite3.Connection = Depends(get_db)):
    cur = db.cursor()
    try:
        cur.execute("INSERT INTO users VALUES (?, ?, ?, ?, ?, ?)",
                    (str(uuid.uuid4()), u.username, get_password_hash(u.password), u.role, None, 1))
        db.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Usuário já existe")
    return {"username": u.username, "role": u.role}

@auth_router.post("/token", response_model=Token)
def login(form: OAuth2PasswordRequestForm = Depends(), db: sqlite3.Connection = Depends(get_db)):
    cur = db.cursor()
    # Busca o usuário e verifica se ele está ativo
    cur.execute("SELECT hashed_password, is_active FROM users WHERE username=?", (form.username,))
    row = cur.fetchone()

    # Se o usuário não existe, a senha está incorreta, ou o usuário está inativo
    if not row or not verify_password(form.password, row[0]) or not row[1]:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Credenciais inválidas")

    token = create_access_token({"sub": form.username})
    return {"access_token": token, "token_type": "bearer"}

# ------------ CRYPTO -------------
@crypto_router.post("/encrypt")
def encrypt_file(req: EncryptRequest, current=Depends(get_current_user), db: sqlite3.Connection = Depends(get_db)):
    encrypted = fernet.encrypt(req.plaintext.encode())
    file_id = str(uuid.uuid4())

    cur = db.cursor()
    cur.execute("INSERT INTO files VALUES (?, ?, ?, ?, ?)",
                (file_id, current["username"], req.filename, encrypted, datetime.utcnow().isoformat()))
    db.commit()

    return {"file_id": file_id}

@crypto_router.post("/decrypt")
def decrypt_file(req: DecryptRequest, current=Depends(get_current_user), db: sqlite3.Connection = Depends(get_db)):
    cur = db.cursor()
    cur.execute("SELECT owner, filename, encrypted_data FROM files WHERE id=?", (req.file_id,))
    row = cur.fetchone()

    if not row:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Arquivo não encontrado")

    if row[0] != current["username"] and current["role"] != "admin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Sem permissão")

    plaintext = fernet.decrypt(row[2]).decode()
    return {"filename": row[1], "plaintext": plaintext}

# ------------ BACKUP -------------
@backup_router.post("/create", response_model=BackupResponse)
def create_backup(current=Depends(get_current_user)):
    if current["role"] != "admin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Somente admin")

    ts = datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    backup_name = f"backup_{ts}.db"
    path = os.path.join(BACKUP_DIR, backup_name)

    with open(DB_FILE, "rb") as src, open(path, "wb") as dst:
        dst.write(src.read())

    return {"backup_file": backup_name, "ts": ts}

@backup_router.get("/list")
def list_backups(current=Depends(get_current_user)):
    if current["role"] != "admin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Somente admin")
    return sorted(os.listdir(BACKUP_DIR))

# ------------ MONITOR -------------
@monitor_router.get("/health")
def health():
    return {"status": "ok", "time": datetime.utcnow().isoformat()}

@monitor_router.get("/audit")
def audit(current=Depends(get_current_user)):
    # A verificação de 'admin' já está na dependência, mas uma verificação explícita é mais clara.
    if current["role"] != "admin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Somente admin")
    conn = sqlite3.connect(DB_FILE, check_same_thread=False)
    conn.row_factory = sqlite3.Row # Facilita a conversão para dict
    cur = conn.cursor()
    cur.execute("SELECT * FROM audit_log ORDER BY ts DESC LIMIT 200")
    logs = [dict(row) for row in cur.fetchall()]
    conn.close()
    return logs

# Registrar routers no final do arquivo:
app.include_router(auth_router)
app.include_router(crypto_router)
app.include_router(backup_router)
app.include_router(monitor_router)
