from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.core.auth import authenticate, create_access_token
from app.db.session import get_session
from app.schemas.auth import LoginRequest, TokenResponse

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login", response_model=TokenResponse)
def login(body: LoginRequest, request: Request, session: Session = Depends(get_session)) -> TokenResponse:
    user = authenticate(session, body.username, body.password)
    token, expires_in = create_access_token(user, request.app.state.settings)
    return TokenResponse(access_token=token, expires_in=expires_in)
