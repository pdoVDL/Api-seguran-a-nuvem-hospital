from fastapi import FastAPI, HTTPException, Depends, status, Request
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
from functools import wraps

# --- CONFIGURAÇÕES (ajuste conforme necessário) ---
SECRET_KEY = os.environ.get("SECRET_KEY", "supersecretkey-change-me")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60
DB_FILE = os.environ.get("DB_FILE", "hospital_storage.db")
BACKUP_DIR = os.environ.get("BACKUP_DIR", "backups")
FERNET_KEY = os.environ.get("FERNET_KEY") or Fernet.generate_key().decode()

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/token")
fernet = Fernet(FERNET_KEY.encode())

app = FastAPI(title="API Segurança - Armazenamento Nuvem (Hospital)",
              description="Endpoints para autenticação, criptografia, backup (SQLite), auditoria e monitoramento. Swagger disponível em /docs.",
              version="1.0")

# --- Utilitários DB simples (SQLite) ---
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

# --- Models ---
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

# --- Segurança e autenticação ---

def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

def log_audit(user: Optional[str], action: str, details: Optional[str] = None):
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute("INSERT INTO audit_log(id, ts, user, action, details) VALUES (?, ?, ?, ?, ?)",
                (str(uuid.uuid4()), datetime.utcnow().isoformat(), user or "anonymous", action, details or ""))
    conn.commit()
    conn.close()

async def get_current_user(token: str = Depends(oauth2_scheme)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise credentials_exception
    except JWTError:
        raise credentials_exception
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute("SELECT id, username, hashed_password, role, totp_secret, is_active FROM users WHERE username = ?", (username,))
    row = cur.fetchone()
    conn.close()
    if not row:
        raise credentials_exception
    user = {"id": row[0], "username": row[1], "role": row[3], "totp_secret": row[4], "is_active": bool(row[5])}
    return user

# --- Endpoints ---
@app.post("/register", status_code=201)
def register(u: UserCreate):
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    hashed = get_password_hash(u.password)
    user_id = str(uuid.uuid4())
    try:
        cur.execute("INSERT INTO users(id, username, hashed_password, role, totp_secret, is_active) VALUES (?, ?, ?, ?, ?, ?)",
                    (user_id, u.username, hashed, u.role, None, 1))
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        raise HTTPException(status_code=400, detail="Username already exists")
    conn.close()
    log_audit(u.username, "register", f"role={u.role}")
    return {"id": user_id, "username": u.username, "role": u.role}

@app.post("/token", response_model=Token)
def login(form_data: OAuth2PasswordRequestForm = Depends()):
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute("SELECT id, username, hashed_password, role, totp_secret, is_active FROM users WHERE username = ?", (form_data.username,))
    row = cur.fetchone()
    conn.close()
    if not row or not verify_password(form_data.password, row[2]):
        log_audit(form_data.username, "login_failed")
        raise HTTPException(status_code=400, detail="Incorrect username or password")
    # If user has TOTP enabled, require field "otp" in password? For demo we skip mixing form fields; production should use JSON body with otp.
    access_token = create_access_token(data={"sub": form_data.username})
    log_audit(form_data.username, "login_success")
    return {"access_token": access_token, "token_type": "bearer"}

@app.post("/enable_totp")
async def enable_totp(current_user: dict = Depends(get_current_user)):
    secret = pyotp.random_base32()
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute("UPDATE users SET totp_secret = ? WHERE username = ?", (secret, current_user["username"]))
    conn.commit()
    conn.close()
    uri = pyotp.totp.TOTP(secret).provisioning_uri(name=current_user["username"], issuer_name="HospitalCloud")
    log_audit(current_user["username"], "enable_totp")
    return {"totp_secret": secret, "otp_auth_uri": uri}

@app.post("/encrypt_file")
async def encrypt_file(req: EncryptRequest, current_user: dict = Depends(get_current_user)):
    encrypted = fernet.encrypt(req.plaintext.encode())
    file_id = str(uuid.uuid4())
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute("INSERT INTO files(id, owner, filename, encrypted_data, created_at) VALUES (?, ?, ?, ?, ?)",
                (file_id, current_user["username"], req.filename, encrypted, datetime.utcnow().isoformat()))
    conn.commit()
    conn.close()
    log_audit(current_user["username"], "encrypt_file", f"file_id={file_id} filename={req.filename}")
    return {"file_id": file_id}

@app.post("/decrypt_file")
async def decrypt_file(req: DecryptRequest, current_user: dict = Depends(get_current_user)):
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute("SELECT owner, filename, encrypted_data FROM files WHERE id = ?", (req.file_id,))
    row = cur.fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="File not found")
    owner = row[0]
    if owner != current_user["username"] and current_user["role"] != "admin":
        log_audit(current_user["username"], "unauthorized_decrypt_attempt", f"file_id={req.file_id}")
        raise HTTPException(status_code=403, detail="Not allowed")
    plaintext = fernet.decrypt(row[2]).decode()
    log_audit(current_user["username"], "decrypt_file", f"file_id={req.file_id}")
    return {"filename": row[1], "plaintext": plaintext}

@app.get("/audit_logs")
async def get_audit_logs(current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute("SELECT id, ts, user, action, details FROM audit_log ORDER BY ts DESC LIMIT 500")
    rows = cur.fetchall()
    conn.close()
    return [{"id": r[0], "ts": r[1], "user": r[2], "action": r[3], "details": r[4]} for r in rows]

@app.post("/backup", response_model=BackupResponse)
async def create_backup(current_user: dict = Depends(get_current_user)):
    # Only admins can create backups
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    ts = datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    backup_name = f"backup_{ts}.db"
    backup_path = os.path.join(BACKUP_DIR, backup_name)
    # Simple sqlite file copy
    try:
        with open(DB_FILE, 'rb') as src, open(backup_path, 'wb') as dst:
            dst.write(src.read())
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Backup failed: {e}")
    log_audit(current_user["username"], "create_backup", backup_name)
    return {"backup_file": backup_name, "ts": ts}

@app.get("/backups", response_model=List[str])
async def list_backups(current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    files = sorted([f for f in os.listdir(BACKUP_DIR) if f.endswith('.db')], reverse=True)
    return files

@app.post("/restore/{backup_file}")
async def restore_backup(backup_file: str, current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    backup_path = os.path.join(BACKUP_DIR, backup_file)
    if not os.path.exists(backup_path):
        raise HTTPException(status_code=404, detail="Backup not found")
    # caution: overwrites live DB
    with open(backup_path, 'rb') as src, open(DB_FILE, 'wb') as dst:
        dst.write(src.read())
    log_audit(current_user["username"], "restore_backup", backup_file)
    return {"status": "restored", "backup": backup_file}

@app.get("/health")
def health():
    return {"status": "ok", "time": datetime.utcnow().isoformat()}

# --- Middleware para log de requests (exemplo simples) ---
@app.middleware("http")
async def add_process_time_header(request: Request, call_next):
    # Log básico de cada requisição
    user = request.headers.get('authorization', 'anonymous')
    log_audit(user, 'http_request', f"path={request.url.path} method={request.method}")
    response = await call_next(request)
    return response

