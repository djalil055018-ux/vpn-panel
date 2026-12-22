"""Bind a shop TLS exchange to the installed merchant, seller and vault receipts."""
import json
import os
from pathlib import Path

FILES = ('certificate.pem', 'private-key.pem')
MODES = dict(zip(FILES, (0o644, 0o600)))
ENV = Path('/etc/pauk-commerce')
INSTALL = Path('/var/lib/pauk-commerce/installation.json')
PENDING = Path('/var/lib/pauk-commerce-maintenance/pending.json')
SITE = Path('/etc/nginx/sites-available/pauk-commerce')
ENABLED = Path('/etc/nginx/sites-enabled/pauk-commerce')
OPERATION = 'pauk-commerce-tls-v1'


def require(ok):
    if not ok:
        raise ValueError('Unexpected commerce renewal state')


def pretty(value):
    return (json.dumps(value, sort_keys=True, indent=2)+'\n').encode()


class Receipts:
    """Derive exact before/after bytes. No key or arbitrary destination in the fence."""
    def __init__(self, io, tls, *, root=Path('/')):
        self.io, self.tls = io, tls
        local = lambda path: root / str(path).lstrip('/')
        self.live, self.pending = local(ENV/'tls'), local(PENDING)
        self.install = local(INSTALL)
        self.seller = local(ENV/'seller-links.json')
        self.vault = local(ENV/'vault-pair.json')
        self.site, self.enabled = local(SITE), local(ENABLED)
        self.paths = (self.install, self.seller, self.vault)
        self.io.rec.parents(self.install.parent)
        self.io.rec.parents(self.live.parent)
        self.io.rec.parents(self.enabled.parent)
        current = self.documents()
        self.merchant = json.loads(current[self.install])
        m = self.merchant
        require(m['phase']=='ready' and m['version']=='2.1.26' and m['project']=='pauk-commerce')
        require(m['tls']['mode']=='supplied' and set(m['tls'])=={'mode','certificate_sha256','private_key_sha256'})
        require((m['tls_certificate'],m['tls_key']) == tuple(str(ENV/'tls'/n) for n in FILES))
        self.links = None if current[self.seller] is None else json.loads(current[self.seller])
        self.pair = None if current[self.vault] is None else json.loads(current[self.vault])
        if self.links is not None:
            require(self.links['role']=='commerce' and self.links['purpose']=='pauk-seller-links-v1')
        if self.pair is not None:
            require(self.pair['phase']=='ready' and self.pair['blueprint']['layout']=='commerce')
            require(str(INSTALL) in self.pair['blueprint']['source_files'])
        else:
            require(not os.path.lexists(local('/etc/pauk-panel-vault')))
        self.fixed = {}
        for path in (SITE, ENV/'nginx-site.conf', ENV/'commerce.env', ENV/'runtime.json',
                     ENV/'nginx-proxy-headers.conf', ENV/'panel-pairing.json', ENV/'backup.json',
                     ENV/'seller-links.conf'):
            p = local(path)
            if path == ENV/'seller-links.conf' and self.links is None:
                self.fixed[p] = None
            else:
                self.fixed[p] = io.metadata(p)
        self.suffix = ''.join(tls.digest(self.fixed[local(ENV/name)][0]) for name in
                              ('panel-pairing.json', 'nginx-proxy-headers.conf'))
        # Normalize only the dependent digests. All other bytes, including
        # seller settings and vault host identities, are part of the fence.
        normalized = self.variant(dict.fromkeys(FILES, '0'*64))
        identity = {str(k): None if v is None else tls.digest(v) for k,v in normalized.items()}
        for p, item in self.fixed.items():
            identity[str(p)] = None if item is None else [tls.digest(item[0]),item[1]]
        self.binding = tls.digest(tls.encode(identity))
        self.check_site()

    def check_site(self):
        require(self.enabled.is_symlink() and self.enabled.lstat().st_uid == 0
                and os.path.normpath(ENABLED.parent/os.readlink(self.enabled)) == str(SITE))
        for p, expected in self.fixed.items():
            if expected is None:
                require(not os.path.lexists(p))
            else:
                require(self.io.metadata(p)==expected)

    def documents(self):
        return {p:self.io.metadata(p,mode=0o600)[0] if os.path.lexists(p) else None for p in self.paths}

    def variant(self, hashes):
        tls = self.tls
        install = pretty(dict(self.merchant, tls=dict(mode='supplied', certificate_sha256=hashes[FILES[0]],
                                                     private_key_sha256=hashes[FILES[1]])))
        doc = {self.install:install, self.seller:None, self.vault:None}
        h = tls.digest(install)
        if self.links is not None:
            key = tls.digest(('pauk-seller-link-shop-v1:'+h+self.suffix).encode())
            doc[self.seller] = tls.encode(dict(self.links,binding_sha256=key))
        if self.pair is not None:
            plan = self.pair['blueprint']
            source = {**plan['source_files'],str(INSTALL):h}
            doc[self.vault] = tls.encode(dict(self.pair,blueprint=dict(plan,source_files=source)))
        return doc

    def assert_pair(self, pair):
        self.check_site()
        require(self.documents()==self.variant(self.tls.hashes(pair, FILES)))

    def options(self, record):
        return self.variant(record['before']), self.variant(record['after'])

    def check(self, record):
        before, after = self.options(record)
        actual = self.documents()
        if record['phase'] == 'preparing':
            require(before == actual)
        elif record['phase'] == 'committed':
            require(after == actual)
        else:
            require(all(actual[p] in (before[p],after[p]) for p in self.paths))

    def publish(self, tx, record, forward):
        before, after = self.options(record)
        source,target = (before,after) if forward else (after,before)
        for path in self.paths if forward else reversed(self.paths):
            tx.guard(record)
            actual = self.documents()[path]
            if actual == target[path]:
                continue
            require(actual == source[path] and actual is not None and target[path] is not None)
            self.io.publish(path,target[path],0o600,previous=actual)
            tx.checkpoint(('published-' if forward else 'restored-')+path.name)
        tx.guard(record)
        self.assert_pair(tx.pair())


def transaction(files, confirm, *, checkpoint=lambda stage: None):
    class ShopRotation(files.tls.Rotation):
        operation = OPERATION
        prefix = '.pauk-commerce-tls-'
        modes = MODES
        files = FILES

        def guard(self, record):
            super().guard(record)
            files.check(record)

        def before_reload(self, record, *, forward):
            files.publish(self,record,forward)

        def resume_commit(self, record):
            # Confirmation preceded the durable commit. At cold boot the app
            # cannot start while fenced. Recheck all bytes before clearing it.
            self.guard(record)
            files.assert_pair(self.pair())

        def apply(self, before, after):
            files.assert_pair(before)
            super().apply(before, after)

    return ShopRotation(files.io,files.pending,files.binding,files.check_site,confirm,
                        root=files.live,checkpoint=checkpoint)
