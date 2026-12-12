from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.user import ROLES, User
from app.security import create_token, hash_password, verify_password

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=60)
    password: str = Field(min_length=1, max_length=200)


class UserIn(BaseModel):
    username: str = Field(min_length=3, max_length=60)
    full_name: str = Field(default="", max_length=120)
    password: str = Field(min_length=8, max_length=200)
    role: str = Field(default="staff", pattern="^(admin|staff|viewer)$")


def _public(u: User) -> dict:
    return {"id": u.id, "username": u.username, "full_name": u.full_name, "role": u.role}


@router.post("/login")
def login(body: LoginIn, db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.username == body.username))
    if user is None or not verify_password(body.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Wrong username or password.")
    return {"access_token": create_token(user.username, user.role), "token_type": "bearer", "user": _public(user)}


# The demo guest is not a database user: it exists only inside its signed token.
DEMO_USER = {"id": 0, "username": "guest", "full_name": "Demo visitor", "role": "viewer"}


@router.post("/demo")
def demo_login():
    """Public "Try the demo" login: a read-only (viewer) session with no password, so visitors
    can explore the live system. Turned off with DEMO_LOGIN=false."""
    from app.config import settings
    if not settings.DEMO_LOGIN:
        raise HTTPException(status_code=404, detail="The demo login is turned off.")
    return {"access_token": create_token(DEMO_USER["username"], DEMO_USER["role"]),
            "token_type": "bearer", "user": DEMO_USER}


@router.get("/me")
def me(request: Request, db: Session = Depends(get_db)):
    if request.state.user.get("sub") == DEMO_USER["username"] and request.state.user.get("role") == "viewer":
        return DEMO_USER
    user = db.scalar(select(User).where(User.username == request.state.user["sub"]))
    if user is None:
        raise HTTPException(status_code=401, detail="User no longer exists.")
    return _public(user)


@router.get("/users")
def list_users(request: Request, db: Session = Depends(get_db)):
    _require_admin(request)
    return [_public(u) for u in db.scalars(select(User).order_by(User.username))]


@router.post("/users", status_code=201)
def create_user(body: UserIn, request: Request, db: Session = Depends(get_db)):
    _require_admin(request)
    if db.scalar(select(User).where(User.username == body.username)):
        raise HTTPException(status_code=409, detail="Username already exists.")
    user = User(username=body.username, full_name=body.full_name, role=body.role,
                password_hash=hash_password(body.password))
    db.add(user)
    db.commit()
    return _public(user)


def _require_admin(request: Request):
    if request.state.user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Only an admin can manage users.")


def ensure_admin(db: Session, username: str, password: str) -> bool:
    """Create the first admin account if no user exists. Returns True if created."""
    if db.scalar(select(User).limit(1)) is not None:
        return False
    db.add(User(username=username, full_name="Administrator", role="admin", password_hash=hash_password(password)))
    db.commit()
    return True


__all__ = ["router", "ensure_admin", "ROLES"]
