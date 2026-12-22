"""Validate an explicit completed proxy migration without changing old evidence."""
from pathlib import Path
import json,re,stat


def binding(journal,safety):
    pointer=journal.get('proxy_successor')
    if pointer is None:return None
    if (not isinstance(pointer,dict) or set(pointer)!={'path','sha256'}
            or not isinstance(pointer['path'],str) or not Path(pointer['path']).is_absolute()
            or not re.fullmatch(r'[a-f0-9]{64}',pointer.get('sha256',''))):
        raise RuntimeError('Invalid proxy successor reference')
    path=Path(pointer['path']);raw=safety.read_file(path,limit=1024*1024)
    if stat.S_IMODE(path.stat().st_mode)!=0o600 or safety.sha(path)!=pointer['sha256']:
        raise RuntimeError('Completed proxy migration receipt changed')
    value=json.loads(raw)
    if (type(value.get('schema')) is not int or value['schema']!=1 or value.get('operation')!='pauk-caddy-to-nginx'
            or value.get('status')!='complete' or value.get('update_nonce')!=journal['nonce']
            or value.get('candidate_image')!=journal['candidate_image']
            or not re.fullmatch(r'[a-f0-9]{48}',value.get('nonce',''))):
        raise RuntimeError('Proxy migration belongs to another or unfinished update')
    proxy=value.get('proxy',{});backup=value.get('backup_config')
    if (not isinstance(proxy,dict) or set(proxy)!={'kind','path','after_sha256','after'}
            or proxy.get('kind')!='nginx' or not isinstance(proxy.get('path'),str)
            or not Path(proxy['path']).is_absolute() or not re.fullmatch(r'[a-f0-9]{64}',proxy.get('after_sha256',''))):
        raise RuntimeError('Invalid migrated Nginx configuration reference')
    for meta in [proxy['after'],backup]:
        if (not isinstance(meta,dict) or set(meta)!={'sha256','uid','gid','mode'}
                or not re.fullmatch(r'[a-f0-9]{64}',meta.get('sha256',''))
                or type(meta.get('uid')) is not int or meta['uid']!=0
                or type(meta.get('gid')) is not int or meta['gid']<0
                or type(meta.get('mode')) is not int or meta['mode']&0o022):
            raise RuntimeError('Invalid protected proxy migration metadata')
    target=Path(proxy['path']);safety.read_file(target);info=target.stat()
    actual={'sha256':safety.sha(target),'uid':info.st_uid,'gid':info.st_gid,'mode':stat.S_IMODE(info.st_mode)}
    if actual!=proxy['after'] or actual['sha256']!=proxy['after_sha256']:
        raise RuntimeError('Migrated proxy configuration changed outside its workflow')
    return {'proxy':proxy,'backup_config':backup,'receipt':pointer}
