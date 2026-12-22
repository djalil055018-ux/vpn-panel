import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import sys
import time
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('portable_health_tested',ROOT/'distribution/0.12.113/support/backup_health.py')
h=importlib.util.module_from_spec(spec);spec.loader.exec_module(h)

AT = "2026-11-22T04:00:00+00:00"
REC = {"state": "verified", "id": "20261122T031534Z-84a1a31d", "created_at": "2026-11-22T03:17:00+00:00",
       "verified_at": "2026-11-22T03:20:00+00:00", "manifest_sha256": "a"*64, "size_bytes": 1024, "tables": 103}
JOB = {"state": "idle", "scheduled": True, "started_at": "2026-11-22T03:59:00+00:00", "finished_at": "2026-11-22T03:59:20+00:00", "next_at": "2026-11-22T05:00:00+00:00"}


def fixtures():
    p = {"schema": 1, "role": "panel", "generated_at": AT, "local": copy.deepcopy(REC),
         "vault": {**copy.deepcopy(REC), "copies": 7}, "blocked": False,
         "jobs": {key: copy.deepcopy(JOB) for key in ("backup", "sync", "audit")}}
    b = copy.deepcopy(p); b["role"] = "bot"
    return p, b


class Evidence(unittest.TestCase):
    def test_peer_output_is_bounded_while_reading_and_deadline_reaps_child(self):
        self.assertEqual(h.bounded_command([sys.executable,"-c","print('ok')"]),b"ok\n")
        with self.assertRaises(ValueError):
            h.bounded_command([sys.executable,"-c","print('x'*20000)"])
        with self.assertRaises(ValueError):
            h.bounded_command([sys.executable,"-c","raise SystemExit(2)"])
        started=time.monotonic()
        with self.assertRaises(TimeoutError):
            h.bounded_command([sys.executable,"-c","import time;time.sleep(10)"],timeout=.15)
        self.assertLess(time.monotonic()-started,3)

    def test_verified_requires_fresh_matching_peer_and_live_automation(self):
        p, b = fixtures()
        self.assertEqual(h.card(p, b, AT)["state"], "verified")
        b["vault"]["manifest_sha256"] = "b"*64
        self.assertEqual(h.card(p, b, AT)["state"], "copy_pending")
        b["vault"]["manifest_sha256"] = "a"*64
        b["vault"]["id"] = "20261122T031535Z-84a1a31d"
        self.assertEqual(h.card(p, b, AT)["state"], "copy_pending")

    def test_old_receipts_do_not_hide_failed_jobs_or_missing_peer(self):
        p,b=fixtures();p["jobs"]["backup"]["state"]="failed"
        self.assertEqual(h.card(p,b,AT)["state"],"backup_failed")
        p,b=fixtures();p["jobs"]["sync"]["state"]="failed"
        self.assertEqual(h.card(p,b,AT)["state"],"copy_failed")
        p,b=fixtures();b["jobs"]["audit"]["state"]="failed"
        self.assertEqual(h.card(p,b,AT)["state"],"copy_failed")
        p,b=fixtures();b["generated_at"]="2026-11-22T03:50:00Z"
        self.assertEqual(h.card(p,b,AT)["state"],"peer_unavailable")
        self.assertIsNone(h.card(p,b,AT)["copied_at"])
        self.assertEqual(h.card(p,None,AT)["state"],"peer_unavailable")

    def test_pending_fence_never_disappears_by_age(self):
        p,b=fixtures();p["blocked"]=True;p["jobs"]["backup"]["state"]="failed"
        self.assertEqual(h.card(p,b,AT)["state"],"blocked")

    def test_stale_missing_invalid_future_and_in_progress(self):
        p,b=fixtures();p["local"]["created_at"]="2026-11-19T03:00:00Z"
        self.assertEqual(h.card(p,b,AT)["state"],"stale")
        p,b=fixtures();p["local"]["created_at"]="2090-01-01T00:00:00Z"
        self.assertEqual(h.card(p,b,AT)["state"],"invalid")
        p,b=fixtures();b["generated_at"]="2090-01-01T00:00:00Z"
        self.assertEqual(h.card(p,b,AT)["state"],"peer_unavailable")
        p,b=fixtures();b["vault"]["verified_at"]="2090-01-01T00:00:00Z"
        self.assertEqual(h.card(p,b,AT)["state"],"invalid")
        p,b=fixtures();p["jobs"]["backup"]["state"]="running"
        self.assertEqual(h.card(p,b,AT)["state"],"running")
        p["local"]=h.empty_record();self.assertEqual(h.card(p,b,AT)["state"],"running")
        p["jobs"]["backup"]["state"]="idle";self.assertEqual(h.card(p,b,AT)["state"],"missing")
        p,b=fixtures();b["jobs"]["audit"]["state"]="running";b["jobs"]["audit"]["finished_at"]=None
        self.assertEqual(h.card(p,b,AT)["state"],"running")

    def test_old_audit_and_disabled_timer_are_not_verified(self):
        p,b=fixtures();b["jobs"]["audit"]["finished_at"]="2026-11-22T00:00:00Z"
        self.assertEqual(h.card(p,b,AT)["state"],"audit_stale")
        p,b=fixtures();b["jobs"]["audit"]["scheduled"]=False
        self.assertEqual(h.card(p,b,AT)["state"],"automation_off")

    def test_closed_schema_does_not_forward_secrets_or_arbitrary_text(self):
        p,b=fixtures();self.assertEqual(h.validate_raw(p,"panel"),p)
        for change in [lambda x:x.update(token="secret"),lambda x:x["jobs"]["sync"].update(error="secret"),lambda x:x["local"].update(id="../../secret"),lambda x:x["local"].update(manifest_sha256="secret"),lambda x:x["local"].update(tables=True),lambda x:x["local"].update(verified_at=None),lambda x:x.update(role="bot")]:
            value=copy.deepcopy(p);change(value)
            with self.assertRaises(ValueError):h.validate_raw(value,"panel")
        for raw in ('{"x":1,"x":2}', '{"x":NaN}'):
            with self.assertRaises(ValueError):h.decode(raw)
        card=h.card(p,b,AT)
        self.assertNotIn("manifest_sha256",json.dumps(card));self.assertNotIn("id",card)

    def test_systemd_running_requires_actual_pid(self):
        def data(pid="0",active="active",result="success",code="0"):
            return f"Id=job.service\nLoadState=loaded\nActiveState={active}\nMainPID={pid}\nResult={result}\nExecMainStatus={code}\nExecMainStartTimestamp=Sun 2026-11-22 03:00:00 UTC\nExecMainExitTimestamp=Sun 2026-11-22 03:01:00 UTC\n\nId=job.timer\nActiveState=active\nUnitFileState=enabled\nNextElapseUSecRealtime=Sun 2026-11-22 05:00:00 UTC\n"
        with patch.object(subprocess,"check_output",return_value=data()):
            self.assertEqual(h.unit("job.service","job.timer")["state"],"idle")
        with patch.object(subprocess,"check_output",return_value=data("10","activating")):
            self.assertEqual(h.unit("job.service","job.timer")["state"],"running")
        with patch.object(subprocess,"check_output",return_value=data(result="exit-code",code="1")):
            self.assertEqual(h.unit("job.service","job.timer")["state"],"failed")


class CardConsistency(unittest.TestCase):
    def pairs(self):
        for bot in (False, True):
            p, b = fixtures()
            yield (b, p) if bot else (p, b)

    def test_running_jobs_only_change_the_copy_they_service(self):
        for source, target in self.pairs():
            for job in ("audit", "backup", "sync"):
                source["jobs"][job]["state"] = "running"
                self.assertEqual(h.card(source, target, AT)["state"], "verified" if job=="audit" else "running")
                self.assertEqual(h.card(target, source, AT)["state"], "running" if job=="audit" else "verified")
                source["jobs"][job]["state"] = "idle"

    def test_attestation_requires_nonempty_local_and_vault_evidence(self):
        for source, target in self.pairs():
            for data, key in [(source["local"],"size_bytes"),(target["vault"],"copies"),(target["vault"],"size_bytes")]:
                old = data[key]
                data[key] = 0
                self.assertEqual(h.card(source,target,AT)["state"], "invalid")
                self.assertEqual(h.card(target,source,AT)["state"], "verified")
                data[key] = old

    def test_same_manifest_cannot_change_snapshot_time(self):
        for source, target in self.pairs():
            target["vault"].update(created_at="2026-11-18T03:17:00Z")
            self.assertEqual(h.card(source,target,AT)["state"], "invalid")
            # UTC-equivalent representations, independently verified time, encrypted size
            # and legacy table count need not match byte for byte.
            target["vault"].update(created_at="2026-11-22T06:17:00+03:00",verified_at="2026-11-22T03:30:45Z",
                                    size_bytes=1415,tables=107)
            self.assertEqual(h.card(source,target,AT)["state"], "verified")

    def test_verification_order_respects_clock_tolerance(self):
        for source, target in self.pairs():
            for delta, state in [("03:19:30","verified"),("03:19:29.999","invalid")]:
                target["vault"]["verified_at"]="2026-11-22T"+delta+"Z"
                self.assertEqual(h.card(source,target,AT)["state"],state)
            target["vault"]["verified_at"]=REC["verified_at"]
            for delta, state in [("03:16:30","verified"),("03:16:29.999","invalid")]:
                source["local"]["verified_at"]="2026-11-22T"+delta+"Z"
                self.assertEqual(h.card(source,target,AT)["state"],state)

    def test_observation_cannot_confirm_future_verification(self):
        for source, target in self.pairs():
            target["generated_at"]="2026-11-22T03:58:00Z"
            target["vault"]["verified_at"]="2026-11-22T03:58:31Z"
            self.assertEqual(h.card(source,target,AT)["state"], "invalid")
            target["generated_at"]=AT
            source["generated_at"]="2026-11-22T03:57:00Z"
            source["local"]["verified_at"]="2026-11-22T03:57:31Z"
            self.assertEqual(h.card(source,target,AT)["state"], "invalid")

    def test_audit_cannot_end_before_it_starts_or_after_observation(self):
        for source,target in self.pairs():
            target["generated_at"]="2026-11-22T03:58:00Z"
            for finished,state in [("03:58:30","verified"),("03:58:30.001","audit_stale"),
                                   ("03:56:30","verified"),("03:56:29.999","audit_stale")]:
                target["jobs"]["audit"].update(started_at="2026-11-22T03:57:00Z",finished_at="2026-11-22T"+finished+"Z")
                self.assertEqual(h.card(source,target,AT)["state"],state)

    def test_observation_snapshot_and_audit_boundaries(self):
        from datetime import datetime, timedelta
        def stamp(seconds):
            return (datetime.fromisoformat(AT)-timedelta(seconds=seconds)).isoformat()
        for source, target in self.pairs():
            target["jobs"]["audit"].update(started_at=stamp(340),finished_at=stamp(320))
            for offset, state in [(300,"verified"),(300.001,"peer_unavailable"),(-30,"verified"),(-30.001,"peer_unavailable")]:
                target["generated_at"]=stamp(offset)
                self.assertEqual(h.card(source,target,AT)["state"],state)
            target["generated_at"]=AT
            for offset, state in [(7200,"verified"),(7200.001,"audit_stale")]:
                target["jobs"]["audit"].update(started_at=stamp(offset+10),finished_at=stamp(offset))
                self.assertEqual(h.card(source,target,AT)["state"],state)
            target["jobs"]["audit"].update(started_at=stamp(11),finished_at=stamp(1))
            for offset, state in [(129600,"verified"),(129600.001,"stale")]:
                target["vault"]["created_at"]=source["local"]["created_at"]=stamp(offset)
                self.assertEqual(h.card(source,target,AT)["state"],state)


class ProtectedFiles(unittest.TestCase):
    def test_full_native_snapshot_counts_all_tables_and_refuses_a_downgraded_proof(self):
        import os
        if os.geteuid()!=0:self.skipTest('Root-owned filesystem fixture')
        with tempfile.TemporaryDirectory(prefix='pauk-health-native-',dir='/run') as td:
            root=Path(td);p=root/REC['id'];p.mkdir(mode=0o700)
            for name in ['database.dump','configuration.tgz']:(p/name).write_bytes(b'x')
            value={'id':p.name,'status':'verified','created_at':REC['created_at'],'verified_at':REC['verified_at'],
                'tables':{'schema.table'+str(i):{} for i in range(107)},'table_reference_policy':2,
                'restored_counts':{'clients':70},
                'postgres_restore':{'restored':True,'source_snapshot_matched':True,'network':'none','host_mounts':0,'tables':107},
                'files':{n:{'size_bytes':1} for n in ['database.dump','configuration.tgz']}}
            def read(v):
                (p/'manifest.json').write_text(json.dumps(v))
                with patch.object(h,'records',return_value=[p]):return h.local_backup('panel')
            self.assertEqual(read(value)['tables'],107)
            for key,wrong in [('tables',7),('source_snapshot_matched',False),('host_mounts',1),('network','host')]:
                bad=copy.deepcopy(value);bad['postgres_restore'][key]=wrong
                self.assertEqual(read(bad)['state'],'invalid')
            for key in ['tables','table_reference_policy']:
                bad=copy.deepcopy(value);del bad[key]
                self.assertEqual(read(bad)['state'],'invalid')

            missing=copy.deepcopy(value)
            del missing['tables'],missing['table_reference_policy']
            for ok in (True,False):
                missing['postgres_restore']['source_snapshot_matched']=ok
                self.assertEqual(read(missing)['state'],'invalid')
            del missing['postgres_restore']
            missing['schema_version']=2
            self.assertEqual(read(missing)['tables'],1)
            for k,v in [('host_mounts',False),('tables',True)]:
                bad=copy.deepcopy(value);bad['postgres_restore'][k]=v
                self.assertEqual(read(bad)['state'],'invalid')
            for name in ('database.dump','configuration.tgz'):
                (p/name).unlink()
                self.assertEqual(read(value)['state'],'invalid')
                (p/name).write_bytes(b'')
                bad=copy.deepcopy(value);bad['files'][name]['size_bytes']=0
                self.assertEqual(read(bad)['state'],'invalid')
                (p/name).write_bytes(b'x')

    def test_bot_archive_uses_twelve_digits_and_local_creation_time(self):
        import os
        if os.geteuid()!=0:self.skipTest('Root-owned filesystem fixture')
        with tempfile.TemporaryDirectory(prefix='pauk-health-commerce-',dir='/run') as td:
            store=Path(td)
            item=store/(REC['id']+'2af3')
            item.mkdir(mode=0o700)
            files={'database.dump':b'aa','configuration.tgz':b'bbb'}
            for name,data in files.items():(item/name).write_bytes(data)
            m=dict(schema_version=2,id=item.name,created_at=REC['created_at'],status='verified',
                   files={k:{'size':len(v)} for k,v in files.items()},
                   postgres_restore=dict(restored=True,source_snapshot_matched=True,tables=11,network='none',host_mounts=0))
            (item/'manifest.json').write_text(json.dumps(m))
            with patch.dict(h.LOCAL_ROOTS,bot=td):
                r=h.local_backup('bot')
            self.assertEqual(r['state'],'verified')
            self.assertEqual((r['id'],r['verified_at'],r['tables'],r['size_bytes']),(item.name,r['created_at'],11,5))
            p,b=fixtures()
            b['local']=r
            p['vault']=dict(r,copies=2,verified_at=REC['verified_at'],size_bytes=192)
            self.assertEqual(h.card(h.validate_raw(b,'bot'),h.validate_raw(p,'panel'),AT)['state'],'verified')

    def test_received_empty_records_fail_on_the_affected_card_only(self):
        import hashlib, os
        if os.geteuid()!=0:self.skipTest('Root-owned filesystem fixture')
        with tempfile.TemporaryDirectory(prefix='pauk-health-vault-',dir='/run') as td:
            base=Path(td)/'pauk-panel-vault'
            part=base/'sealed'/REC['id']
            part.mkdir(parents=True,mode=0o700)
            (base/'status').mkdir(mode=0o700)
            manifest=json.dumps({'id':part.name,'created_at':REC['created_at']}).encode()
            (part/'manifest.json').write_bytes(manifest)
            def receive(size,tables):
                receipt=dict(id=part.name,status='verified',verified_at=REC['verified_at'],size=size,tables=tables,
                        manifest_sha256=hashlib.sha256(manifest).hexdigest(),
                        encrypted=True,signature_verified=True,source_snapshot_matched=True)
                (part/'payload.gpg').write_bytes(b'x'*size)
                (part/'verification.json').write_text(json.dumps(receipt))
                (base/'status'/(part.name+'.json')).write_text(json.dumps(receipt))
                with patch.object(h,'VAULT_ROOT',Path(td)):
                    return h.received_backup('panel')
            self.assertEqual(receive(64,107)['state'],'verified')
            for n,m in [(0,107),(64,0)]:
                p,b=fixtures();b['vault']=receive(n,m)
                self.assertEqual(b['vault']['state'],'invalid')
                h.validate_raw(b,'bot')
                self.assertEqual(h.card(p,b,AT)['state'],'copy_failed')
                self.assertEqual(h.card(b,p,AT)['state'],'verified')

    def test_fresh_commerce_uses_its_actual_backup_units_and_maintenance_marker(self):
        old=h.LAYOUT;h.LAYOUT='commerce'
        try:
            with patch.object(h,'local_backup',return_value=h.empty_record()),patch.object(h,'received_backup',return_value={**h.empty_record(),'copies':0}),patch.object(h,'unit',return_value=JOB) as unit,patch.object(h.os.path,'lexists',side_effect=lambda p:p=='/var/lib/pauk-commerce-maintenance/pending.json'):
                result=h.collect('bot')
            self.assertTrue(result['blocked'])
            self.assertEqual(unit.call_args_list[0].args,('pauk-commerce-backup.service','pauk-commerce-backup.timer'))
        finally:h.LAYOUT=old

    def test_native_in_progress_keeps_previous_saved_evidence_but_invalid_metadata_fails_closed(self):
        import os
        if os.geteuid()!=0:self.skipTest("Root-owned filesystem fixture")
        with tempfile.TemporaryDirectory(prefix="pauk-health-checkpoint-",dir="/run") as td:
            root=Path(td);new=root/"20261122T040000Z-1234abcd";old=root/REC["id"]
            new.mkdir(mode=0o700);old.mkdir(mode=0o700)
            for name in ("database.dump","configuration.tgz"):(old/name).write_bytes(b"x")
            manifest={"id":old.name,"status":"verified","created_at":REC["created_at"],"verified_at":REC["verified_at"],"restored_counts":{"clients":71},"files":{name:{"size_bytes":1} for name in ("database.dump","configuration.tgz")}}
            (old/"manifest.json").write_text(json.dumps(manifest))
            with patch.object(h,"records",return_value=[new,old]):
                self.assertEqual(h.local_backup("panel")["id"],old.name)
                (new/"manifest.json").write_text(json.dumps({"status":"created","id":new.name}))
                self.assertEqual(h.local_backup("panel")["id"],old.name)
                (new/"manifest.json").write_text("invalid JSON")
                self.assertEqual(h.local_backup("panel")["state"],"invalid")

    def test_nofollow_fifo_size_permissions_and_atomic_closed_output(self):
        import os,stat
        if os.geteuid()!=0:self.skipTest("Root-owned filesystem fixture")
        # Root-owned protected tmpfs runtime, no production directories.
        with tempfile.TemporaryDirectory(prefix="pauk-health-test-",dir="/run") as td:
            root=Path(td);file=root/"metadata.json";file.write_text('{"safe":true}');file.chmod(0o600)
            self.assertEqual(h.json_file(file),{"safe":True})
            link=root/"link";link.symlink_to(file)
            with self.assertRaises(OSError):h.read(link)
            fifo=root/"fifo";os.mkfifo(fifo)
            with self.assertRaises(ValueError):h.read(fifo)
            with self.assertRaises(ValueError):h.read(file,2)
            file.chmod(0o666)
            with self.assertRaises(ValueError):h.read(file)
            file.chmod(0o600);os.link(file,root/"hardlink")
            with self.assertRaises(ValueError):h.read(file)
            out=root/"health.json";h.atomic(out,{"status":"ok"},0)
            self.assertEqual(stat.S_IMODE(out.stat().st_mode),0o640)
            self.assertEqual(h.json_file(out),{"status":"ok"})
            root.chmod(0o777)
            with self.assertRaises(ValueError):h.atomic(out,{"status":"ok"},0)
            root.chmod(0o700)


if __name__=="__main__":unittest.main()
