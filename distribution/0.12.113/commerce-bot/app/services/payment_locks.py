"""Connection-scoped PostgreSQL locks survive commits during provisioning."""
import hashlib
from contextlib import asynccontextmanager
from sqlalchemy import text
from fastapi import HTTPException
from app.db.session import engine,SessionFactory

@asynccontextmanager
async def locked_session(key):
    async with engine.connect() as connection:
        lock=int.from_bytes(hashlib.sha256(key.encode()).digest()[:8],"big",signed=True)
        acquired=False
        try:
            async with SessionFactory(bind=connection) as session:
                acquired=bool(await session.scalar(text("SELECT pg_try_advisory_lock(:key)"),{"key":lock}))
                if not acquired:raise HTTPException(409,"Операция выполняется. Повторите через несколько секунд")
                yield session
        finally:
            await connection.rollback()
            if acquired:
                await connection.execute(text("SELECT pg_advisory_unlock(:key)"),{"key":lock})
                await connection.commit()
