import assert from 'node:assert/strict';
import test from 'node:test';
import { watchBackupHealth } from '../src/lib/backup-health-clock.ts';
import { backupExpiryTimes, backupHealthAt, parseBackupHealth } from '../src/lib/backup-health-schema.ts';
const at=Date.parse('2026-11-22T04:00:00Z');
const card={role:'panel',state:'verified',local_at:'2026-11-22T03:00:00Z',local_verified_at:'2026-11-22T03:01:00Z',copied_at:'2026-11-22T03:02:00Z',audited_at:'2026-11-22T03:50:00Z',next_backup_at:'2026-11-23T02:00:00Z',next_copy_at:'2026-11-22T04:20:00Z',copies:7,size_bytes:4096,tables:103};
const fixture=()=>({schema:1,generated_at:'2026-11-22T03:59:00Z',cards:[{...card},{...card,role:'bot',tables:89}]});
test('old observations never render current green state',()=>{
  assert.equal(parseBackupHealth(fixture(),at).fresh,true);
  const stale=fixture();stale.generated_at='2026-11-22T03:50:00Z';assert.equal(parseBackupHealth(stale,at).fresh,false);
  stale.generated_at='2090-01-01T00:00:00Z';assert.equal(parseBackupHealth(stale,at).fresh,false);
});
test('closed public schema rejects secret fields, duplicates, bad counts and partial proof',()=>{
  for (const change of [x=>x.token='secret',x=>x.cards[0].path='/root/secret',x=>x.cards[1].role='panel',x=>x.cards[0].tables=true,x=>x.cards[0].tables=-1,x=>x.cards[0].state='green',x=>x.cards[0].copied_at=null,x=>x.cards[0].copied_at='2090-01-01T00:00:00Z',x=>x.cards[0].local_at='not a date',x=>x.cards[0].copies=0]) {
    const value=fixture();change(value);assert.throws(()=>parseBackupHealth(value,at));
  }
});
test('missing peer and failed states are retained without fake dates',()=>{
  const value=fixture();value.cards[1]={...card,role:'bot',state:'peer_unavailable',copies:0,tables:0,size_bytes:0,local_at:null,local_verified_at:null,copied_at:null,audited_at:null,next_backup_at:null,next_copy_at:null};
  assert.equal(parseBackupHealth(value,at).cards[1].state,'peer_unavailable');
});

const iso = ms => new Date(ms).toISOString();
const hour = 3600_000;

test('ageing a fresh observation independently expires the snapshot, audit and report',()=>{
  const value=fixture();
  value.generated_at=iso(at);
  value.cards[0].local_at=iso(at-36*hour+1500);
  value.cards[1].audited_at=iso(at-2*hour+3000);
  const original=structuredClone(value);
  const data=parseBackupHealth(value,at);
  const states=offset=>backupHealthAt(data,at+offset).cards.map(c=>c.state);
  assert.deepEqual(states(1500),['verified','verified']);
  assert.deepEqual(states(1501),['stale','verified']);
  assert.deepEqual(states(3000),['stale','verified']);
  assert.deepEqual(states(3001),['stale','audit_stale']);
  assert.deepEqual(backupExpiryTimes(data,at),[at+1501,at+3001,at+300001]);
  assert.equal(backupHealthAt(data,at+300000).fresh,true);
  assert.equal(backupHealthAt(data,at+300001).fresh,false);
  assert.deepEqual(value,original);
  assert.deepEqual(data.cards,original.cards);
});

test('a newly generated summary cannot renew a stale copy or stale audit',()=>{
  const value=fixture();
  value.cards[0].local_at=iso(at-36*hour-1);
  value.cards[1].audited_at=iso(at-2*hour-1);
  assert.deepEqual(parseBackupHealth(value,at).cards.map(c=>c.state),['stale','audit_stale']);
  value.cards[0].state='backup_failed';
  value.cards[1].state='automation_off';
  assert.deepEqual(parseBackupHealth(value,at).cards.map(c=>c.state),['backup_failed','automation_off']);
});

test('out-of-order evidence is isolated by role and clock tolerance',()=>{
  const value=fixture();
  value.cards[0].local_verified_at='2026-11-22T05:59:30+03:00';
  assert.equal(parseBackupHealth(value,at).cards[0].state,'verified');
  value.cards[0].local_verified_at='2026-11-22T02:59:29.999Z';
  assert.deepEqual(parseBackupHealth(value,at).cards.map(c=>c.state),['invalid','verified']);
  value.cards[1].copied_at='2026-11-22T03:00:29Z';
  assert.equal(parseBackupHealth(value,at).cards[1].state,'invalid');
  value.cards[1].copied_at='2026-11-22T03:59:31Z';
  assert.equal(parseBackupHealth(value,at).cards[1].state,'invalid');
  value.cards[1].copied_at='2026-11-22T03:59:30Z';
  assert.equal(parseBackupHealth(value,at).cards[1].state,'verified');
});

test('calendar checks reject dates JavaScript can normalize and permit a leap day',()=>{
  for (const bad of ['2026-02-29','2026-02-31','2026-04-31','1900-02-29','0000-01-01']) {
    const value=fixture();value.cards[1].local_at=bad+'T12:00:00Z';
    assert.throws(()=>parseBackupHealth(value,at));
  }
  const value=fixture();
  value.cards[1].next_copy_at='2028-02-29T11:30:45.123456+03:00';
  assert.equal(parseBackupHealth(value,at).fresh,true);
  value.generated_at='2026-11-21T24:00:00Z';
  assert.throws(()=>parseBackupHealth(value,at));
  assert.throws(()=>parseBackupHealth(fixture(),NaN));
});

test('stale or future observations never recover without a new server read',()=>{
  const value=fixture();value.generated_at=iso(at+30001);
  const report=parseBackupHealth(value,at);
  assert.equal(report.fresh,false);
  assert.equal(backupHealthAt(report,at+30001).fresh,false);
  assert.deepEqual(backupExpiryTimes(report,at),[]);
  assert.deepEqual(backupExpiryTimes(null,at),[]);
  value.generated_at=iso(at+30000);
  assert.equal(parseBackupHealth(value,at).fresh,true);
});

function clockFixture(expiry=[]) {
  const page=Object.assign(new EventTarget(),{visibilityState:'visible'});
  const schedules=new Map();
  let time=0,wall=12345678,mono=0,seq=0,polls=0;
  const host=Object.assign(new EventTarget(),{
    setTimeout(cb,delay){assert.ok(delay>0);schedules.set(++seq,{cb,due:time+delay});return seq},
    clearTimeout(id){schedules.delete(id)}
  });
  const ages=[];
  const cancel=watchBackupHealth(at,expiry.map(t=>t+at),ms=>ages.push(ms-at),()=>polls++,page,host,()=>wall,()=>mono);
  return {ages,host,cancel,polls:()=>polls,count:()=>schedules.size,
    visibility(state){page.visibilityState=state;page.dispatchEvent(new Event('visibilitychange'))},
    advance(delta,calendar=delta,perf=delta){
      time+=delta;wall+=calendar;mono+=perf;
      for(const [id,t] of schedules) if(t.due<=time){schedules.delete(id);t.cb()}
    }
  };
}

test('polling expires evidence even without a single response and cleans up on unmount',()=>{
  const c=clockFixture([1000,60000,300001]);
  c.advance(999);assert.deepEqual(c.ages,[]);
  c.advance(1);assert.deepEqual(c.ages,[1000]);assert.equal(c.polls(),0);
  c.advance(59000);assert.equal(c.polls(),1);
  c.advance(240001);assert.deepEqual(c.ages,[1000,60000,300001]);assert.equal(c.polls(),2);
  assert.equal(c.count(),1);
  c.cancel();c.advance(90000);c.visibility('visible');c.host.dispatchEvent(new Event('online'));
  assert.equal(c.polls(),2);assert.equal(c.count(),0);
});

test('hidden tabs do not poll, waking from sleep expires old data immediately',()=>{
  const c=clockFixture([1000,300001]);
  c.visibility('hidden');c.advance(400000,400000,0);
  assert.equal(c.polls(),0);assert.equal(c.count(),0);
  c.visibility('visible');
  assert.equal(c.polls(),1);assert.deepEqual(c.ages,[400000]);
  c.host.dispatchEvent(Object.assign(new Event('pageshow'),{persisted:true}));
  c.host.dispatchEvent(new Event('online'));
  assert.equal(c.polls(),3);assert.equal(c.count(),1);c.cancel();
});

test('a backwards wall clock cannot prolong a green result',()=>{
  const c=clockFixture([2000]);
  c.advance(2000,-2*hour,2000);
  assert.deepEqual(c.ages,[2000]);c.cancel();
});
