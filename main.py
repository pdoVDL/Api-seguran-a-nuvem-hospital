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

# ---------------- CONFIG ----------------
SECRET_KEY = "supersecretkey-change-me"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60
DB_FILE = "hospital_storage.db"
BACKUP_DIR = "backups"
FERNET_KEY = Fernet.generate_key().decode()

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/token")
fernet = Fernet(FERNET_KEY.encode())

app = FastAPI(title="API Segurança - Hospital", version="1.0")

# Register Routers (Agora depois de declarar todos eles)
# Routers serão incluídos após definição completa

# ---------------- DATABASE INIT ----------------
def init_db():
    conn = sqlite3.connect(DB_FILE)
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

def log_audit(user: Optional[str], action: str, details: Optional[str] = None):
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO audit_log VALUES (?, ?, ?, ?, ?)",
        (str(uuid.uuid4()), datetime.utcnow().isoformat(), user or "anonymous", action, details or "")
    )
    conn.commit()
    conn.close()

async def get_current_user(token: str = Depends(oauth2_scheme)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
    except Exception:
        raise HTTPException(status_code=401, detail="Token inválido")

    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute("SELECT id, username, hashed_password, role, totp_secret, is_active FROM users WHERE username=?", (username,))
    row = cur.fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=401, detail="Usuário não encontrado")
    return {"id": row[0], "username": row[1], "role": row[3]}

# ---------------- ROUTERS ----------------
auth_router = APIRouter(prefix="/auth", tags=["Autenticação"])
crypto_router = APIRouter(prefix="/crypto", tags=["Criptografia"])
backup_router = APIRouter(prefix="/backup", tags=["Backup"])
monitor_router = APIRouter(prefix="/monitor", tags=["Monitoramento"])

# ------------ AUTH -------------
@auth_router.post("/register", status_code=201)
def register(u: UserCreate):
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    try:
        cur.execute("INSERT INTO users VALUES (?, ?, ?, ?, ?, ?)",
                    (str(uuid.uuid4()), u.username, get_password_hash(u.password), u.role, None, 1))
        conn.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(400, "Usuário já existe")
    return {"username": u.username, "role": u.role}

@auth_router.post("/token", response_model=Token)
def login(form: OAuth2PasswordRequestForm = Depends()):
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute("SELECT hashed_password FROM users WHERE username=?", (form.username,))
    row = cur.fetchone()

    if not row or not verify_password(form.password, row[0]):
        raise HTTPException(400, "Credenciais inválidas")

    token = create_access_token({"sub": form.username})
    return {"access_token": token, "token_type": "bearer"}

# ------------ CRYPTO -------------
@crypto_router.post("/encrypt")
def encrypt_file(req: EncryptRequest, current=Depends(get_current_user)):
    encrypted = fernet.encrypt(req.plaintext.encode())
    file_id = str(uuid.uuid4())

    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute("INSERT INTO files VALUES (?, ?, ?, ?, ?)",
                (file_id, current["username"], req.filename, encrypted, datetime.utcnow().isoformat()))
    conn.commit()

    return {"file_id": file_id}

@crypto_router.post("/decrypt")
def decrypt_file(req: DecryptRequest, current=Depends(get_current_user)):
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute("SELECT owner, filename, encrypted_data FROM files WHERE id=?", (req.file_id,))
    row = cur.fetchone()

    if not row:
        raise HTTPException(404, "Arquivo não encontrado")

    if row[0] != current["username"] and current["role"] != "admin":
        raise HTTPException(403, "Sem permissão")

    plaintext = fernet.decrypt(row[2]).decode()
    return {"filename": row[1], "plaintext": plaintext}

# ------------ BACKUP -------------
@backup_router.post("/create", response_model=BackupResponse)
def create_backup(current=Depends(get_current_user)):
    if current["role"] != "admin":
        raise HTTPException(403, "Somente admin")

    ts = datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    backup_name = f"backup_{ts}.db"
    path = os.path.join(BACKUP_DIR, backup_name)

    with open(DB_FILE, "rb") as src, open(path, "wb") as dst:
        dst.write(src.read())

    return {"backup_file": backup_name, "ts": ts}

@backup_router.get("/list")
def list_backups(current=Depends(get_current_user)):
    if current["role"] != "admin":
        raise HTTPException(403, "Somente admin")
    return sorted(os.listdir(BACKUP_DIR))

# ------------ MONITOR -------------
@monitor_router.get("/health")
def health():
    return {"status": "ok", "time": datetime.utcnow().isoformat()}

@monitor_router.get("/audit")
def audit(current=Depends(get_current_user)):
    if current["role"] != "admin":
        raise HTTPException(403, "Somente admin")
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute("SELECT * FROM audit_log ORDER BY ts DESC LIMIT 200")
    return cur.fetchall()

# Registrar routers no final do arquivo:
app.include_router(auth_router)
app.include_router(crypto_router)
app.include_router(backup_router)
app.include_router(monitor_router)
