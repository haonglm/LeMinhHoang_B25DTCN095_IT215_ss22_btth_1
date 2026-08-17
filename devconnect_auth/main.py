import os
from datetime import datetime, timedelta, timezone
from dotenv import load_dotenv
import bcrypt
import jwt
from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from sqlalchemy import Column, Integer, String, create_engine
from sqlalchemy.orm import declarative_base, sessionmaker, Session

load_dotenv()

SECRET_KEY = os.getenv("SECRET_KEY", "123456")
ALGORITHM = os.getenv("ALGORITHM", "HS256")
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", 30))

DATABASE_URL = "sqlite:///./devconnect.db"
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, index=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)

Base.metadata.create_all(bind=engine)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# SCHEMAS 
class UserAuth(BaseModel):
    username: str
    password: str

class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"

app = FastAPI()
security = HTTPBearer()

# ĐĂNG KÝ TÀI KHOẢN 
@app.post("/api/register", status_code=status.HTTP_201_CREATED)
def register(data: UserAuth, db: Session = Depends(get_db)):
    # Kiểm tra tồn tại 
    existing_user = db.query(User).filter(User.username == data.username).first()
    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="tên đã tồn tại"
        )
    
    # Tạo salt ngẫu nhiên và băm mật khẩu bằng Bcrypt
    salt = bcrypt.gensalt()
    hashed_pwd = bcrypt.hashpw(data.password.encode("utf-8"), salt).decode("utf-8")

    # Lưu username và hashed_password vào database
    new_user = User(username=data.username, hashed_password=hashed_pwd)
    db.add(new_user)
    db.commit()

    return {
        "message": "tạo tài khoản thành công",
        "username": new_user.username
    }

# ĐĂNG NHẬP VÀ CẤP PHÁT JWT 
@app.post("/api/login", response_model=TokenResponse)
def login(data: UserAuth, db: Session = Depends(get_db)):
    # Tìm user trong database
    user = db.query(User).filter(User.username == data.username).first()

    # Định nghĩa lỗi 401 chung để không lộ thông tin
    invalid_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="tên hoặc mk không chính xác",
        headers={"WWW-Authenticate": "Bearer"},
    )

    if not user:
        raise invalid_exception

    # So khớp mật khẩu bằng bcrypt.checkpw
    is_valid = bcrypt.checkpw(
        data.password.encode("utf-8"), 
        user.hashed_password.encode("utf-8")
    )
    if not is_valid:
        raise invalid_exception

    # Tạo Payload chứa các claim tiêu chuẩn: sub, iat, exp
    now = datetime.now(timezone.utc)
    iat_time = int(now.timestamp())
    exp_time = int((now + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)).timestamp())

    payload = {
        "sub": user.username,
        "iat": iat_time,
        "exp": exp_time
    }

    # Ký token bằng thuật toán HS256 và SECRET_KEY từ .env
    token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)

    return {"access_token": token, "token_type": "bearer"}

# API THỬ NGHIỆM
@app.get("/api/profile")
def get_profile(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials  # Tự động trích xuất chuỗi token sau chữ Bearer

    auth_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Token không hợp lệ hoặc đã hết hạn",
        headers={"WWW-Authenticate": "Bearer"},
    )

    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise auth_exception
    except jwt.PyJWTError:
        raise auth_exception

    return {"message": f"Welcome, {username}!"}