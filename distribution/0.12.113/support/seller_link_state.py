"""An opt-in /s/ overlay for one managed PAUK HTTPS site.

The controller owns the regular installer, runtime and backup locks. This
transaction never changes shop settings, the observer database, or the pinned
installation journal. All generated files live under existing backup roots.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import time

VERSION = 'pauk-seller-links-v1'
ROOTS = {'native': Path('/etc/vpn-platform'), 'commerce': Path('/etc/pauk-commerce')}
SITES = {'native':'pauk-platform','commerce':'pauk-commerce'}
ANCHOR = {'native': b'    location ^~ /sub/ {\n',
          'commerce': b'    location / {\n        include /etc/pauk-commerce/nginx-proxy-headers.conf;\n'}
FENCES = {'native':Path('/var/lib/vpn-platform/web-write-boundary/pending.json'),
          'commerce':Path('/var/lib/pauk-commerce-maintenance/pending.json')}


def wait_for_backup(acquire, timeout=90):
    """Wait for a scheduled transfer. Never retry protected work or a failed job."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            return acquire()
        except BlockingIOError:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise
            time.sleep(min(0.5, remaining))


def require(ok, message='Unexpected seller link state. Original files preserved.'):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(',',':'))+'\n').encode()


def decode(raw):
    obj = json.loads(raw)
    require(isinstance(obj,dict) and encode(obj) == raw)
    return obj


def domains(values):
    require(isinstance(values,(list,tuple)) and len(values) <= 16)
    for name in values:
        require(isinstance(name,str) and name.isascii() and '.' in name and len(name) <= 253
                and all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?',part)
                        for part in name.split('.')), 'Use bare DNS names for previous origins.')
    names = sorted(s.lower() for s in values)
    require(len(names) == len(set(names)), 'A previous origin is listed twice.')
    return names


def insertion(role):
    return ('    include '+str(ROOTS[role]/'seller-links.conf')+';\n').encode()


def overlay(role, raw):
    anchor = ANCHOR[role]
    require(raw.count(anchor)==1 and b'seller-links.conf' not in raw)
    return raw.replace(anchor, insertion(role)+anchor, 1)


def strip_overlay(role, raw):
    mark = insertion(role)
    require(raw.count(mark)==1 and raw.count(mark+ANCHOR[role])==1)
    original = raw.replace(mark,b'',1)
    require(overlay(role,original)==raw)
    return original


class Links:
    def __init__(self, io, role, binding, renderer, *, checkpoint=lambda stage: None):
        self.io, self.role, self.binding = io, role, binding
        self.renderer, self.checkpoint = renderer, checkpoint
        self.env = io.path(ROOTS[role])
        self.private = self.env/'seller-links.conf'
        self.state = self.env/'seller-links.json'
        self.site = io.path(Path('/etc/nginx/sites-available')/SITES[role])
        self.enabled = io.path(Path('/etc/nginx/sites-enabled')/SITES[role])
        self.pending = io.path(FENCES[role])
        self.saved = self.env/'nginx-site.conf' if role=='commerce' else None
        self.anchor = binding.sha256 if role=='native' else binding.binding_sha256
        require(re.fullmatch('[a-f0-9]{64}',self.anchor))
        self.io.rec.parents(self.env)

    def actual(self, path):
        if not os.path.lexists(path):
            return None
        return self.io.metadata(path)

    def active_site(self):
        self.io.rec.parents(self.enabled.parent)
        require(self.enabled.is_symlink() and self.enabled.lstat().st_uid==0)
        logical = Path('/etc/nginx/sites-enabled')/SITES[self.role]
        require(os.path.normpath(logical.parent/os.readlink(self.enabled))==
                '/etc/nginx/sites-available/'+SITES[self.role], 'Unexpected enabled Nginx site.')
        raw,mode = self.io.metadata(self.site)
        require(mode in (0o600,0o640,0o644))
        return raw,mode

    def parts(self, names):
        if names is None:
            return {self.private:None,self.state:None}
        require(domains(names)==names)
        if self.role=='native':
            include = self.renderer.panel(self.binding,names)
        else:
            require(not names)
            include = self.binding.private
        record = dict(purpose=VERSION,role=self.role,previous=names,
                      binding_sha256=self.anchor,include_sha256=digest(include))
        return {self.private:(include,0o600),self.state:(encode(record),0o600)}

    def profile(self):
        # Reconstruct each byte from installer inputs, including the private
        # include. A sidecar is never accepted just because its hash is valid.
        state = self.actual(self.state)
        names = None
        if state is not None:
            names = decode(state[0])['previous']
            require(isinstance(names,list))
        for p,item in self.parts(names).items():
            require(self.actual(p)==item,'Seller link inputs differ from their installation.')
        return names

    def baseline(self, original, mode, names):
        files = self.parts(names)
        site = original if names is None else overlay(self.role, original)
        if self.saved is not None:
            require(mode==self.binding.mode)
            files[self.saved] = (site,self.binding.saved_mode)
        files[self.site] = (site,mode)
        return files

    def assert_files(self, expected):
        self.active_site()
        for path, pair in expected.items():
            require(self.actual(path)==pair,'Existing Nginx or seller settings have changed.')

    def marker(self, old, new, original, mode):
        return encode(dict(operation=VERSION,role=self.role,binding_sha256=self.anchor,
                           before=old,after=new,site=digest(original),mode=mode))

    def publish(self, target, previous, desired):
        live = self.actual(target)
        require(live in (previous,desired), 'A concurrent file change was preserved.')
        if live == desired:
            return
        if desired is None:
            target.unlink()
            self.io.rec.sync(target.parent)
        else:
            require(previous is None or previous[1] == desired[1])
            self.io.publish(target,*desired,previous=previous[0] if previous else None)
        self.checkpoint('published-'+target.name)

    def switch(self, before, after, guard, reload_site, confirm):
        # Validate all inputs before changing even one, including on recovery.
        self.active_site()
        require(self.actual(self.pending)==(guard,0o600))
        for path in after:
            require(self.actual(path) in (before[path],after[path]),
                    'A concurrent edit prevents switching seller links.')
        if after[self.private]:
            self.publish(self.private,before[self.private],after[self.private])
        if self.saved:
            self.publish(self.saved,before[self.saved],after[self.saved])
        self.publish(self.site,before[self.site],after[self.site])
        require(self.actual(self.pending)==(guard,0o600))
        reload_site()
        self.checkpoint('reloaded')
        confirm(after[self.private] is not None)
        self.checkpoint('confirmed')
        if after[self.private] is None:
            self.publish(self.private,before[self.private],None)
        self.publish(self.state,before[self.state],after[self.state])
        self.assert_files(after)
        require(self.actual(self.pending)==(guard,0o600))
        self.pending.unlink()
        self.io.rec.sync(self.pending.parent)

    def operate(self, action, original, mode, previous, reload_site, confirm):
        require(action in ('check','enable','disable','recover'))
        require(previous is None or (self.role=='native' and action=='enable'))
        mode_live = self.active_site()[1]
        require(mode==mode_live)
        if os.path.lexists(self.pending.parent):
            self.io.ensure_directory(self.pending.parent,0o700)
        marker = self.actual(self.pending)
        if action=='recover':
            if marker is not None:
                obj = decode(marker[0])
                require(obj.get('operation')==VERSION and obj.get('role')==self.role and
                        'before' in obj and 'after' in obj,
                        'Another operation owns the maintenance marker.')
                old,new = obj['before'],obj['after']
                require(old != new and marker==(self.marker(old,new,original,mode),0o600),
                        'Another operation owns the maintenance marker.')
                self.switch(self.baseline(original,mode,new),self.baseline(original,mode,old),
                            marker[0],reload_site,confirm)
                return dict(enabled=old is not None,changed=True,recovered=True)
            action='check'
        require(marker is None, 'Finish the existing operation before changing seller links.')
        old = self.profile()
        before = self.baseline(original,mode,old)
        self.assert_files(before)
        new = old
        if action=='enable':
            new = domains(previous) if previous is not None else (old or [])
        if action=='disable':
            new = None
        if new == old:
            confirm(old is not None)
            return dict(enabled=old is not None,changed=False)
        after = self.baseline(original,mode,new)
        self.io.ensure_directory(self.pending.parent,0o700,create=True)
        guard = self.marker(old,new,original,mode)
        self.io.publish(self.pending,guard,0o600)
        self.checkpoint('marked')
        try:
            self.switch(before,after,guard,reload_site,confirm)
        except Exception:
            # Even a failed reload may have switched worker generations.
            # Roll back only our two exact file sets, never customer data.
            if self.actual(self.pending)==(guard,0o600):
                self.switch(after,before,guard,reload_site,confirm)
            raise
        return dict(enabled=new is not None,changed=True)


def observer_overlay(io,binding,renderer):
    links = Links(io,'native',binding,renderer)
    require(not os.path.lexists(links.pending) or
            io.check_marker(io.receipt()), 'Finish the seller link transaction first.')
    return links.profile() is not None
