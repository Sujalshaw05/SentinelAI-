"""Authentication for SentinelAI FastAPI: supports both local JWT/OAuth2 and Firebase Google ID tokens."""

import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Generator, Optional

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
from passlib.context import CryptContext
from sqlalchemy.orm import Session

from .models import SessionLocal, User, utcnow

SECRET_KEY = os.getenv("JWT_SECRET_KEY") or secrets.token_urlsafe(32)
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("JWT_EXPIRE_MINUTES", "60"))
FIREBASE_PROJECT_ID = os.getenv("FIREBASE_PROJECT_ID")

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/token", auto_error=False)

_firebase_auth = None
if FIREBASE_PROJECT_ID:
    try:
        import firebase_admin
        from firebase_admin import auth as fb_auth

        if not firebase_admin._apps:
            firebase_admin.initialize_app(options={"projectId": FIREBASE_PROJECT_ID})
        _firebase_auth = fb_auth
    except Exception:
        _firebase_auth = None


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def authenticate_user(db: Session, email: str, password: str) -> Optional[User]:
    user = db.query(User).filter(User.email == email).first()
    if not user or not user.password_hash or not verify_password(password, user.password_hash):
        return None
    user.last_login_at = utcnow()
    db.commit()
    return user


def create_access_token(subject: str, role: str = "analyst") -> str:
    expire = datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    payload = {"sub": subject, "role": role, "exp": expire}
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def upsert_firebase_user(db: Session, uid: str, email: str, name: Optional[str]) -> User:
    user = db.query(User).filter(User.uid == uid).first()
    if not user:
        user = db.query(User).filter(User.email == email).first()
    if user:
        user.uid = uid
        user.email = email
        if name:
            user.display_name = name
        user.last_login_at = utcnow()
    else:
        user = User(
            uid=uid,
            email=email,
            display_name=name or email.split("@")[0],
            role="analyst",
            last_login_at=utcnow(),
        )
        db.add(user)
    db.commit()
    db.refresh(user)
    return user


def get_current_user(
    token: Optional[str] = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
) -> User:
    credentials_exc = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Unauthorized: Missing or invalid bearer token",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if not token:
        raise credentials_exc

    # 1. Try Firebase ID token verification when configured
    if _firebase_auth is not None:
        try:
            decoded = _firebase_auth.verify_id_token(token)
            uid = decoded.get("uid") or decoded.get("sub")
            email = decoded.get("email") or "analyst@sentinel.local"
            name = decoded.get("name")
            if uid:
                return upsert_firebase_user(db, uid, email, name)
        except Exception:
            pass

    # 2. Fallback to local HS256 JWT issued by /auth/token
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        email: Optional[str] = payload.get("sub")
        if email is None:
            raise credentials_exc
    except JWTError as exc:
        raise credentials_exc from exc

    user = db.query(User).filter(User.email == email).first()
    if user is None:
        raise credentials_exc
    return user
