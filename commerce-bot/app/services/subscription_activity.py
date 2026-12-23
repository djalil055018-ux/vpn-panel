"""Read confirmed subscription downloads; no credential is sent to the report."""
from datetime import datetime
import hmac
import os
import re
from urllib.parse import urlsplit

import httpx

from app.core.config import get_settings


def endpoint():
    origin = urlsplit(get_settings().vpn_platform_base_url)
    key = os.environ.get('PAUK_STORE_DIRECTORY_KEY', '')
    if origin.scheme != 'https' or not origin.hostname or origin.path not in ('','/') or origin.username or origin.password or len(key) < 32:
        raise ValueError('Activity connection unavailable')
    return origin.geturl().rstrip('/')+'/_internal/subscription-activity', {'X-Pauk-Store-Directory-Key':key}


async def read_activity():
    try:
        url, headers = endpoint()
        async with httpx.AsyncClient(timeout=3, follow_redirects=False) as client:
            response = await client.get(url, headers=headers)
        response.raise_for_status()
        result = response.json()
        if not isinstance(result.get('accounts'), dict) or not result.get('started_at') or result.get('tenant_id') != get_settings().vpn_platform_tenant_id:
            return None
        return result
    except Exception:
        return None


def branded_origin(headers):
    key = os.environ.get('PAUK_STORE_DIRECTORY_KEY', '')
    proof = headers.get('x-pauk-subscription-proof','')
    if len(key) >= 32 and hmac.compare_digest(key.encode(),proof.encode()) and headers.get('x-pauk-subscription-entry') == 'current':
        return 'current'
    return 'legacy'


async def record_brand_update(account_id: int, origin: str):
    try:
        url, headers = endpoint()
        async with httpx.AsyncClient(timeout=3, follow_redirects=False) as client:
            response = await client.post(url, headers=headers, json={'account_id':account_id,'origin':origin})
        response.raise_for_status()
    except Exception:
        # An observation outage must not affect subscription delivery.
        pass


def relay_headers(upstream_url: str):
    upstream = urlsplit(upstream_url)
    origin = urlsplit(get_settings().vpn_platform_base_url)
    key = os.environ.get('PAUK_STORE_DIRECTORY_KEY','')
    if upstream.scheme == 'https' and upstream.netloc == origin.netloc and not upstream.username and not upstream.password and len(key) >= 32:
        return {'X-Pauk-Subscription-Relay':key}
    return {}


def is_profile_request(headers, content_type, format=''):
    ua = headers.get('user-agent','')
    app = re.search(r'INCY|Happ|Hiddify|v2RayTun|v2rayNG|v2rayN|Neko|Clash|Mihomo|sing-box|Stash|Shadowrocket',ua,re.I)
    return ('text/html' not in content_type.lower() and not re.search(r'PAUK-(Probe|Health|Migration-Test)',ua,re.I)
            and format.lower() not in ('browser','info') and (app or ('text/html' not in headers.get('accept','').lower() and headers.get('rsc') != '1')))


def transition(accounts, activity):
    if activity is None:
        return {'status':'unavailable','current_at':None,'legacy_at':None}
    current, legacy, still_legacy = [], [], False
    for account in accounts:
        events = activity['accounts'].get(str(account), {})
        new = events.get('current',{}).get('last')
        old = events.get('legacy',{}).get('last')
        if new:
            current.append(datetime.fromisoformat(new.replace('Z','+00:00')))
        if old:
            legacy.append(datetime.fromisoformat(old.replace('Z','+00:00')))
            if not new or datetime.fromisoformat(old.replace('Z','+00:00')) > datetime.fromisoformat(new.replace('Z','+00:00')):
                still_legacy = True
    status = 'both' if current and still_legacy else 'current' if current else 'legacy' if legacy else 'unknown'
    return {'status':status,'current_at':max(current).isoformat() if current else None,
            'legacy_at':max(legacy).isoformat() if legacy else None}
