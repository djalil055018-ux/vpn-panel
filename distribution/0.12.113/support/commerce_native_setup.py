"""Resumable issuance of one native commerce operator; no customer mutations.

API, protected-file operations and fault checkpoints are injected so the exact
credential-loss/replay paths can be exercised against a real local controller.
"""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
import secrets
from uuid import UUID


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()


def identifier(value):
    canonical = str(UUID(value))
    if canonical != value:
        raise ValueError('Use canonical UUID identifiers')
    return canonical


class Setup:
    def __init__(self, safety, native_config, api, folder, output, checkpoint=lambda phase: None):
        self.safety, self.native, self.api = safety, native_config, api
        self.folder, self.output, self.checkpoint = folder, output, checkpoint
        self.state_path = folder / 'setup.json'
        self.credential_path = folder / 'operator.json'

    def read(self, path):
        raw = self.safety.read_file(path, limit=1024*1024)
        if path.stat().st_mode & 0o777 != 0o600:
            raise RuntimeError('Operator setup files must have mode0600')
        return json.loads(raw)

    def save(self, state, phase):
        state['phase'] = phase
        self.safety.atomic_json(self.state_path, state)
        self.checkpoint(phase)

    def check(self, tenant, plan):
        identifier(tenant); identifier(plan)
        tenants = self.api('GET', '/api/v1/tenants')['tenants']
        if not any(item['id'] == tenant for item in tenants):
            raise RuntimeError('Selected native tenant is unavailable')
        selected = self.api('GET', '/api/v1/access-plans/' + plan)
        if selected['tenant_id'] != tenant or selected['id'] != plan or selected['enabled'] is not True:
            raise RuntimeError('Select an enabled access plan belonging to this tenant')

    def verify(self, bundle):
        self.native.merge({}, bundle)
        who = self.api('GET', '/api/v1/tenant/me', token=bundle['environment']['VPN_PLATFORM_API_TOKEN'])
        if (who['tenant_id'] != bundle['environment']['VPN_PLATFORM_TENANT_ID']
                or who['credential_id'] != bundle['credential_id'] or who['role'] != 'operator'
                or datetime.fromisoformat(who['expires_at'].replace('Z', '+00:00')) !=
                   datetime.fromisoformat(bundle['expires_at'].replace('Z', '+00:00'))):
            raise RuntimeError('Issued operator credential does not match its private bundle')

    def issue(self, tenant, plan, panel_origin, subscription_origin):
        self.check(tenant, plan)
        request = {'tenant': tenant, 'plan': plan, 'panel_origin': panel_origin,
                   'subscription_origin': subscription_origin, 'output': str(self.output)}
        if self.state_path.exists():
            state = self.read(self.state_path)
            if state.get('schema') != 1 or state.get('request') != request:
                raise RuntimeError('A different native setup is already recorded; it was preserved')
            if (not re.fullmatch(r'[a-f0-9]{48}', state.get('nonce', ''))
                    or state.get('credential_name') != 'pauk-commerce-' + state['nonce']):
                raise RuntimeError('Invalid native setup ownership journal')
            if state.get('phase') not in {'planned', 'issue_intent', 'ready'}:
                raise RuntimeError('Unknown native setup journal phase')
        else:
            if self.output.exists() or self.credential_path.exists():
                raise RuntimeError('An existing unowned operator bundle was preserved')
            nonce = secrets.token_hex(24)
            state = {'schema': 1, 'nonce': nonce, 'request': request,
                     'credential_name': 'pauk-commerce-' + nonce,
                     'expires_at': (datetime.now(timezone.utc) + timedelta(days=364)).isoformat()}
            self.save(state, 'planned')
        # This endpoint is replay-safe and rejects imported/different bot profiles.
        # It creates no client, plan or subscription and never rotates a token.
        native = self.api('POST', '/api/v1/tenants/' + tenant + '/bot/native',
                          {'subscription_base': subscription_origin + '/sub/', 'access_plan_id': plan})
        if native != {'tenant_id': tenant, 'access_plan_id': plan, 'squad_id': plan,
                      'subscription_base': subscription_origin + '/sub/'}:
            raise RuntimeError('Native bot bridge response differs from the selected configuration')
        if not self.credential_path.exists():
            self.save(state, 'issue_intent')
            # A successful POST can lose its one-time response during interruption.
            # Revoke only credentials with THIS durable random ownership name;
            # unrelated pre-existing tokens are never adopted or revoked.
            credentials = self.api('GET', '/api/v1/tenants/' + tenant + '/api-tokens')['credentials'] or []
            for item in credentials:
                if item.get('name') != state['credential_name']:
                    continue
                identifier(item['id'])
                if item['tenant_id'] != tenant or item['role'] != 'operator':
                    raise RuntimeError('Credential ownership conflict; no token was revoked')
                if item.get('revoked_at') is None:
                    self.api('POST', '/api/v1/tenant-api-tokens/' + item['id'] + '/revoke', {})
            result = self.api('POST', '/api/v1/tenants/' + tenant + '/api-tokens',
                              {'name': state['credential_name'], 'role': 'operator',
                               'expires_at': state['expires_at']})
            self.checkpoint('issued_before_save')
            credential = result['credential']
            if (credential['tenant_id'] != tenant or credential['role'] != 'operator'
                    or credential['name'] != state['credential_name'] or credential.get('revoked_at') is not None):
                raise RuntimeError('Unexpected issued credential metadata; no bundle exported')
            bundle = {'schema': 1, 'credential_id': credential['id'], 'role': 'operator',
                      'expires_at': credential['expires_at'], 'environment': {
                          'VPN_PLATFORM_BASE_URL': panel_origin, 'SUBSCRIPTION_PUBLIC_URL': subscription_origin,
                          'VPN_PLATFORM_API_TOKEN': result['token'], 'VPN_PLATFORM_TENANT_ID': tenant,
                          'DEFAULT_SQUAD_UUIDS': [plan]}}
            self.verify(bundle)
            self.safety.atomic_json(self.credential_path, bundle)
            self.checkpoint('credential_saved')
        bundle = self.read(self.credential_path)
        expected = bundle.get('environment', {})
        if (expected.get('VPN_PLATFORM_BASE_URL') != panel_origin
                or expected.get('SUBSCRIPTION_PUBLIC_URL') != subscription_origin
                or expected.get('VPN_PLATFORM_TENANT_ID') != tenant
                or expected.get('DEFAULT_SQUAD_UUIDS') != [plan]):
            raise RuntimeError('Saved operator bundle differs from this setup')
        self.verify(bundle)
        raw = encoded(bundle)
        if self.output.exists():
            if self.safety.read_file(self.output) != raw or self.output.stat().st_mode & 0o777 != 0o600:
                raise RuntimeError('Existing output bundle changed; it was preserved')
        else:
            self.safety.atomic_bytes(self.output, raw)
        self.checkpoint('bundle_exported')
        state['credential_id'] = bundle['credential_id']
        state['bundle_sha256'] = hashlib.sha256(raw).hexdigest()
        self.save(state, 'ready')
        return {'status': 'ready', 'role': 'operator', 'tenant_id': tenant,
                'credential_id': bundle['credential_id'], 'expires_at': bundle['expires_at'],
                'bundle_file': str(self.output)}
