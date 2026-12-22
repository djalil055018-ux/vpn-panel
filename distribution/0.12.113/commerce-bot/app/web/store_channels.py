"""Authenticated channel settings for one shop. Owner decisions use a separate API."""
from typing import Literal
from uuid import UUID

from fastapi import FastAPI, Header, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError

from app.db.session import SessionFactory
from app.models.affiliate import ResellerProfile
from app.services.seller_auth import authorized_seller
from app.services.store_channels import channels, change_channels
from app.web.store_directory import require_directory_key


class ChannelRequest(BaseModel):
    model_config=ConfigDict(extra="forbid",hide_input_in_errors=True)
    version: int=Field(ge=0,le=2147483646,strict=True)
    action: Literal["publish","request","submit","approve","reject","disconnect"]
    name: str | None=Field(default=None,max_length=64)
    description: str | None=Field(default=None,max_length=240)
    accent: str | None=Field(default=None,max_length=7)
    site_enabled: bool | None=Field(default=None,strict=True)
    username: str | None=Field(default=None,max_length=33)


class OwnerReview(ChannelRequest):
    owner_account_id: UUID
    token: SecretStr | None=Field(default=None,max_length=128)


async def _read(request, model):
    if request.headers.get("content-type","").split(";")[0].lower()!="application/json":
        raise HTTPException(415,"Нужен JSON")
    raw=bytearray()
    async for chunk in request.stream():
        if len(raw)+len(chunk)>4096:
            raise HTTPException(413,"Слишком большой запрос")
        raw.extend(chunk)
    try:
        data = model.model_validate_json(raw)
    except ValidationError:
        # Never echo submitted form or a validation object's raw input.
        raise HTTPException(422,"Проверьте поля формы") from None
    fields = {
        "publish": {"name", "description", "accent", "site_enabled"},
        "request": {"username"},
        "submit": {"token"},
    }.get(data.action, set())
    permitted = {"version", "action"} | fields
    if model is OwnerReview:
        permitted.add("owner_account_id")
    if data.model_fields_set - permitted:
        raise HTTPException(422, "Неожиданные поля формы")
    return data


def register_channels(app: FastAPI):
    @app.api_route("/api/internal/pauk/seller/channels",methods=["GET","PATCH"],include_in_schema=False)
    async def seller_channels(request: Request,response: Response,authorization: str | None=Header(default=None),
                              x_pauk_store_directory_key: str=Header(default="")):
        require_directory_key(x_pauk_store_directory_key)
        response.headers["Cache-Control"]="private, no-store"
        async with SessionFactory() as session:
            login,profile=await authorized_seller(session,authorization)
            if request.method=="GET":
                return await channels(session,profile)
            data=await _read(request,ChannelRequest)
            return await change_channels(session,profile.id,data,seller_user_id=login.owner_user_id)

    @app.api_route("/api/internal/pauk/seller-admin/{profile_id}/channels",methods=["GET","PATCH"],include_in_schema=False)
    async def admin_channels(profile_id: int,request: Request,response: Response,
                             x_pauk_store_directory_key: str=Header(default="")):
        require_directory_key(x_pauk_store_directory_key)
        response.headers["Cache-Control"]="private, no-store"
        async with SessionFactory() as session:
            profile=await session.get(ResellerProfile,profile_id)
            if not profile:
                raise HTTPException(404,"Магазин не найден")
            if request.method=="GET":
                return await channels(session,profile)
            data=await _read(request,OwnerReview)
            return await change_channels(session,profile.id,data,owner_id=data.owner_account_id)
