from datetime import datetime
from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey, Integer, JSON, String, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column
from app.db.base import Base

SELLER_ACTIVE_STATUSES=('ACTIVE','APPROVED')


class SellerLoginChallenge(Base):
    __tablename__='seller_login_challenges'
    public_id: Mapped[str]=mapped_column(String(40),primary_key=True)
    claim_hash: Mapped[str]=mapped_column(String(64),nullable=False,index=True)
    client_key: Mapped[str]=mapped_column(String(64),nullable=False,index=True)
    expected_slug: Mapped[str | None]=mapped_column(String(40))
    profile_id: Mapped[int | None]=mapped_column(ForeignKey('reseller_profiles.id',ondelete='CASCADE'))
    owner_user_id: Mapped[int | None]=mapped_column(ForeignKey('telegram_users.id',ondelete='CASCADE'))
    expires_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),nullable=False,index=True)
    confirmed_at: Mapped[datetime | None]=mapped_column(DateTime(timezone=True))
    consumed_at: Mapped[datetime | None]=mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),server_default=func.now())


class SellerSession(Base):
    __tablename__='seller_sessions'
    token_hash: Mapped[str]=mapped_column(String(64),primary_key=True)
    profile_id: Mapped[int]=mapped_column(ForeignKey('reseller_profiles.id',ondelete='CASCADE'),index=True)
    owner_user_id: Mapped[int]=mapped_column(ForeignKey('telegram_users.id',ondelete='CASCADE'),index=True)
    expires_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),nullable=False,index=True)
    revoked_at: Mapped[datetime | None]=mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),server_default=func.now())


class ResellerPlanPrice(Base):
    __tablename__='reseller_plan_prices'
    __table_args__=(CheckConstraint('price_rub>=0 AND price_stars>=0 AND price_stars%2=0 AND version>0',name='reseller_price_values'),)
    profile_id: Mapped[int]=mapped_column(ForeignKey('reseller_profiles.id',ondelete='CASCADE'),primary_key=True)
    plan_id: Mapped[int]=mapped_column(ForeignKey('plans.id',ondelete='CASCADE'),primary_key=True)
    price_rub: Mapped[int]=mapped_column(Integer,nullable=False)
    price_stars: Mapped[int]=mapped_column(Integer,nullable=False)
    version: Mapped[int]=mapped_column(Integer,nullable=False,default=1)
    updated_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),server_default=func.now(),onupdate=func.now())


class ResellerPriceAudit(Base):
    __tablename__='reseller_price_audits'
    id: Mapped[int]=mapped_column(primary_key=True)
    profile_id: Mapped[int]=mapped_column(ForeignKey('reseller_profiles.id',ondelete='CASCADE'),index=True)
    actor_user_id: Mapped[int]=mapped_column(ForeignKey('telegram_users.id',ondelete='RESTRICT'))
    plan_id: Mapped[int]=mapped_column(ForeignKey('plans.id',ondelete='RESTRICT'))
    before_data: Mapped[dict]=mapped_column(JSON,nullable=False)
    after_data: Mapped[dict]=mapped_column(JSON,nullable=False)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),server_default=func.now())


class ResellerShoppingContext(Base):
    __tablename__='reseller_shopping_contexts'
    user_id: Mapped[int]=mapped_column(ForeignKey('telegram_users.id',ondelete='CASCADE'),primary_key=True)
    profile_id: Mapped[int]=mapped_column(ForeignKey('reseller_profiles.id',ondelete='CASCADE'),index=True)
    expires_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),nullable=False)
    updated_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),server_default=func.now(),onupdate=func.now())


class ResellerOrderTerms(Base):
    __tablename__='reseller_order_terms'
    __table_args__=(UniqueConstraint('order_id',name='uq_reseller_order_terms_order'),
        UniqueConstraint('web_order_id',name='uq_reseller_order_terms_web_order'),
        CheckConstraint('(order_id IS NOT NULL) <> (web_order_id IS NOT NULL)',name='reseller_order_source'),
        CheckConstraint('owner_share_bps=5000 AND seller_share_bps=5000',name='reseller_split_half'))
    id: Mapped[int]=mapped_column(primary_key=True)
    order_id: Mapped[int | None]=mapped_column(ForeignKey('orders.id',ondelete='CASCADE'))
    web_order_id: Mapped[int | None]=mapped_column(ForeignKey('web_orders.id',ondelete='CASCADE'))
    profile_id: Mapped[int]=mapped_column(ForeignKey('reseller_profiles.id',ondelete='RESTRICT'),index=True)
    seller_user_id: Mapped[int]=mapped_column(ForeignKey('telegram_users.id',ondelete='RESTRICT'),index=True)
    buyer_user_id: Mapped[int | None]=mapped_column(ForeignKey('telegram_users.id',ondelete='SET NULL'),index=True)
    owner_share_bps: Mapped[int]=mapped_column(Integer,nullable=False,default=5000)
    seller_share_bps: Mapped[int]=mapped_column(Integer,nullable=False,default=5000)
    plan_snapshot: Mapped[dict]=mapped_column(JSON,nullable=False)
    hold_days: Mapped[int]=mapped_column(Integer,nullable=False)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),server_default=func.now())


class ResellerCommission(Base):
    __tablename__='reseller_commissions'
    __table_args__=(CheckConstraint('gross_minor>0 AND minor_scale>0 AND gross_minor=owner_minor+seller_minor AND owner_minor=seller_minor',name='reseller_commission_half'),
        CheckConstraint("(currency='RUB' AND minor_scale=100) OR (currency='XTR' AND minor_scale=1)",name='reseller_commission_currency'))
    id: Mapped[int]=mapped_column(primary_key=True)
    terms_id: Mapped[int]=mapped_column(ForeignKey('reseller_order_terms.id',ondelete='RESTRICT'),nullable=False,unique=True)
    profile_id: Mapped[int]=mapped_column(ForeignKey('reseller_profiles.id',ondelete='RESTRICT'),index=True)
    seller_user_id: Mapped[int]=mapped_column(ForeignKey('telegram_users.id',ondelete='RESTRICT'),index=True)
    currency: Mapped[str]=mapped_column(String(8),nullable=False,index=True)
    minor_scale: Mapped[int]=mapped_column(Integer,nullable=False)
    gross_minor: Mapped[int]=mapped_column(BigInteger,nullable=False)
    owner_minor: Mapped[int]=mapped_column(BigInteger,nullable=False)
    seller_minor: Mapped[int]=mapped_column(BigInteger,nullable=False)
    status: Mapped[str]=mapped_column(String(24),nullable=False,default='CREDITED',index=True)
    available_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),nullable=False,index=True)
    paid_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),nullable=False)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),server_default=func.now())
    reversed_at: Mapped[datetime | None]=mapped_column(DateTime(timezone=True))


class ResellerAccountBinding(Base):
    __tablename__='reseller_account_bindings'
    remote_id: Mapped[int]=mapped_column(BigInteger,primary_key=True)
    profile_id: Mapped[int]=mapped_column(ForeignKey('reseller_profiles.id',ondelete='RESTRICT'),index=True)
    buyer_user_id: Mapped[int]=mapped_column(ForeignKey('telegram_users.id',ondelete='RESTRICT'),index=True)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),server_default=func.now())


class ResellerManagementAudit(Base):
    __tablename__='reseller_management_audits'
    id: Mapped[int]=mapped_column(primary_key=True)
    profile_id: Mapped[int]=mapped_column(ForeignKey('reseller_profiles.id',ondelete='RESTRICT'),index=True)
    owner_account_id: Mapped[str]=mapped_column(String(36),nullable=False)
    before_data: Mapped[dict]=mapped_column(JSON,nullable=False)
    after_data: Mapped[dict]=mapped_column(JSON,nullable=False)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),server_default=func.now())


class ResellerOwnerPriceAudit(Base):
    __tablename__='reseller_owner_price_audits'
    id: Mapped[int]=mapped_column(primary_key=True)
    profile_id: Mapped[int]=mapped_column(ForeignKey('reseller_profiles.id',ondelete='RESTRICT'),index=True)
    plan_id: Mapped[int]=mapped_column(ForeignKey('plans.id',ondelete='RESTRICT'))
    owner_account_id: Mapped[str]=mapped_column(String(36),nullable=False)
    before_data: Mapped[dict]=mapped_column(JSON,nullable=False)
    after_data: Mapped[dict]=mapped_column(JSON,nullable=False)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),server_default=func.now())
