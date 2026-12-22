"""Validate a private tenant-operator bundle without importing admin credentials."""
from datetime import datetime,timezone,timedelta
import json
import re
from urllib.parse import urlsplit
from uuid import UUID

FIELDS={'VPN_PLATFORM_BASE_URL','VPN_PLATFORM_API_TOKEN','VPN_PLATFORM_TENANT_ID',
        'SUBSCRIPTION_PUBLIC_URL','DEFAULT_SQUAD_UUIDS'}


def groups(value):
    if isinstance(value,str):value=json.loads(value) if value.startswith('[') else value.split(',')
    if not isinstance(value,list) or not value:raise ValueError('Operator bundle needs its native access plan')
    return [str(UUID(str(item).strip())) for item in value]


def merge(merchant,bundle,now=None):
    if not isinstance(merchant,dict):raise ValueError('Merchant configuration must be a JSON object')
    if (not isinstance(bundle,dict) or set(bundle)!={'schema','environment','credential_id','role','expires_at'}
            or type(bundle['schema']) is not int or bundle['schema']!=1 or bundle['role']!='operator'):
        raise ValueError('Use a private native operator bundle, not an administrative credential')
    values=bundle['environment']
    if not isinstance(values,dict) or set(values)!=FIELDS:raise ValueError('Unexpected native operator bundle fields')
    token=values['VPN_PLATFORM_API_TOKEN']
    if not isinstance(token,str) or not re.fullmatch(r'vpt1_[A-Za-z0-9_-]{43}',token):
        raise ValueError('The commerce service must use a scoped tenant operator token')
    if any(not isinstance(v,str) for v in [values['VPN_PLATFORM_TENANT_ID'],bundle['credential_id'],bundle['expires_at']]):
        raise ValueError('Invalid native credential identifiers or expiry')
    tenant=str(UUID(values['VPN_PLATFORM_TENANT_ID']));UUID(bundle['credential_id'])
    allowed=groups(values['DEFAULT_SQUAD_UUIDS'])
    if len(allowed)!=1:raise ValueError('The native bridge bundle must identify one access plan')
    for key in ['VPN_PLATFORM_BASE_URL','SUBSCRIPTION_PUBLIC_URL']:
        value=values[key]
        if not isinstance(value,str) or any(c.isspace() for c in value):raise ValueError('Invalid native HTTPS origin')
        parsed=urlsplit(value)
        if (parsed.scheme!='https' or not parsed.hostname or parsed.username or parsed.password
                or parsed.path not in {'','/'} or parsed.query or parsed.fragment):
            raise ValueError('The native operator bundle must use HTTPS origins')
    expires=datetime.fromisoformat(bundle['expires_at'].replace('Z','+00:00'))
    now=now or datetime.now(timezone.utc)
    if expires.tzinfo is None or not now+timedelta(hours=1)<expires<=now+timedelta(days=366):
        raise ValueError('Native operator credential is expired or has an invalid expiry')
    result=dict(merchant)
    for key,value in values.items():
        expected=groups(value) if key=='DEFAULT_SQUAD_UUIDS' else tenant if key=='VPN_PLATFORM_TENANT_ID' else value
        if key in result:
            current=groups(result[key]) if key=='DEFAULT_SQUAD_UUIDS' else result[key]
            if current!=expected:raise ValueError('Merchant configuration conflicts with native bundle: '+key)
        result[key]=expected
    return result
