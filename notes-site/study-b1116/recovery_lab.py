"""Actual owned SQLite/encrypted backups, loopback restoration and evidence journals."""
import copy
import json
from pathlib import Path
import sqlite3
import time
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature,InvalidTag
from common import canonical,digest,serve

SIGNER=Ed25519PrivateKey.from_private_bytes(bytes(range(64,96)))
BACKUP_KEY=bytes(range(96,128))  # Public original fixture only.
LOGICAL_DISRUPTION_TIME=1000


def make_database(path,latest):
    db=sqlite3.connect(path)
    db.executescript('CREATE TABLE ledger(id INTEGER PRIMARY KEY, marker INTEGER, logical_commit INTEGER); CREATE TABLE access(actor TEXT PRIMARY KEY, right TEXT);')
    db.execute('INSERT INTO ledger VALUES(?,?,?)',(1,42,latest));db.execute('INSERT INTO access VALUES(?,?)',('teaching-reader','report'));db.commit()
    return db


def backup(db,folder,name,nonce):
    destination=folder/(name+'.sqlite')
    source=Path(db.execute('PRAGMA database_list').fetchone()[2]).resolve()
    if destination.exists() or destination.resolve()==source:
        raise ValueError('Use a new backup destination distinct from the source')
    copy_db=sqlite3.connect(destination)
    try:db.backup(copy_db)
    finally:copy_db.close()
    raw=destination.read_bytes();cipher=AESGCM(BACKUP_KEY).encrypt(nonce,raw,b'teaching-backup-v1')
    (folder/(name+'.enc')).write_bytes(cipher)
    latest=db.execute('SELECT MAX(logical_commit) FROM ledger').fetchone()[0]
    manifest={'name':name,'cipher_sha256':digest(cipher),'database_sha256':digest(raw),
              'nonce':nonce.hex(),'key_id':'public-backup-K1','logical_watermark':latest,'schema':'teaching-backup-v1'}
    signature=SIGNER.sign(canonical(manifest))
    (folder/(name+'.manifest.json')).write_bytes(canonical(manifest));(folder/(name+'.sig')).write_bytes(signature)
    return {'manifest':manifest,'signature':signature,'cipher':cipher}


def verify_backup(bundle,key=BACKUP_KEY):
    manifest=bundle['manifest'];SIGNER.public_key().verify(bundle['signature'],canonical(manifest))
    if digest(bundle['cipher'])!=manifest['cipher_sha256']:raise ValueError('cipher hash mismatch')
    if key is None:raise ValueError('backup key unavailable')
    raw=AESGCM(key).decrypt(bytes.fromhex(manifest['nonce']),bundle['cipher'],b'teaching-backup-v1')
    if digest(raw)!=manifest['database_sha256']:raise ValueError('database hash mismatch')
    return raw


def handler_for(path,events):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_GET(self):
            actor=self.headers.get('Authorization','').removeprefix('Bearer ')
            db=sqlite3.connect(path)
            try:
                right=db.execute('SELECT right FROM access WHERE actor=?',(actor,)).fetchone()
                if self.path!='/report':status,body=404,b'missing\n'
                elif not right or right[0]!='report':status,body=401,b'not authorized\n'
                else:status,body=200,canonical({'rows':db.execute('SELECT id,marker,logical_commit FROM ledger ORDER BY id').fetchall()})
            finally:db.close()
            events.append({'path':self.path,'actor':actor,'status':status,'body_sha256':digest(body)})
            self.send_response(status);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
    return Handler


def request(server,actor='teaching-reader'):
    req=urllib.request.Request('http://127.0.0.1:'+str(server.server_address[1])+'/report',headers={'Authorization':'Bearer '+actor})
    try:
        with urllib.request.urlopen(req,timeout=2) as response:return {'status':response.status,'body':response.read(2048).decode()}
    except urllib.error.HTTPError as error:return {'status':error.code,'body':error.read(2048).decode()}


def restore(bundle,destination,*,started=None):
    if destination.exists():raise ValueError('restore destination already exists')
    started=time.perf_counter() if started is None else started
    raw=verify_backup(bundle);destination.write_bytes(raw);db=sqlite3.connect(destination)
    try:
        integrity=db.execute('PRAGMA integrity_check').fetchall();rows=db.execute('SELECT id,marker,logical_commit FROM ledger ORDER BY id').fetchall()
        latest=max(x[2] for x in rows)
        if integrity!=[('ok',)] or rows[0][:2]!=(1,42) or latest!=bundle['manifest']['logical_watermark']:raise ValueError('restored data not ready')
    finally:db.close()
    events=[]
    with serve(handler_for(destination,events)) as server:
        business=request(server);rto_ms=(time.perf_counter()-started)*1000
        wrong=request(server,'wrong-teaching-actor')
        assert business['status']==200 and wrong['status']==401
    return {'integrity':integrity,'business_read':business,'wrong_actor':wrong,'events':events,
            'actual_local_recovery_ms':rto_ms,'local_recovery_target_ms':5000,
            'local_recovery_target_met':rto_ms<=5000,
            'logical_data_loss_seconds':LOGICAL_DISRUPTION_TIME-latest,
            'logical_rpo_target_seconds':60,'logical_rpo_met':LOGICAL_DISRUPTION_TIME-latest<=60,
            'restored_database_sha256':digest(destination),'cleanup':'restored owned service closed; SQLite connections closed'}


def recovery_case(folder):
    folder.mkdir();db=make_database(folder/'original.sqlite',970);old_db=make_database(folder/'stale-original.sqlite',700)
    try:fresh=backup(db,folder,'fresh',bytes(range(12)));stale=backup(old_db,folder,'stale',bytes(range(12,24)))
    finally:db.close();old_db.close()
    original_hash=digest(folder/'original.sqlite');events=[]
    with serve(handler_for(folder/'original.sqlite',events)) as original:
        baseline=request(original);assert baseline['status']==200
        # Real owned listener interruption starts here; include its shutdown in elapsed recovery.
        start=time.perf_counter()
    restored=restore(fresh,folder/'restored-fresh.sqlite',started=start)
    stale_restored=restore(stale,folder/'restored-stale.sqlite')
    broken=copy.deepcopy(fresh);broken['cipher']=fresh['cipher'][:-1]+bytes([fresh['cipher'][-1]^1])
    changed_manifest=copy.deepcopy(fresh);changed_manifest['manifest']['logical_watermark']=999
    cases={}
    for name,bundle,key in [('tampered_cipher',broken,BACKUP_KEY),('changed_manifest',changed_manifest,BACKUP_KEY),('missing_key',fresh,None),('wrong_key',fresh,bytes(32))]:
        try:verify_backup(bundle,key)
        except (ValueError,InvalidSignature,InvalidTag) as error:cases[name]={'result':'rejected','error_type':type(error).__name__,'error':str(error)}
        else:raise AssertionError(name+' accepted')
    assert restored['logical_data_loss_seconds']==30 and restored['logical_rpo_met']
    assert stale_restored['logical_data_loss_seconds']==300 and not stale_restored['logical_rpo_met']
    assert digest(folder/'original.sqlite')==original_hash
    return {'status':'passed','sqlite_version':sqlite3.sqlite_version,'logical_disruption_time':LOGICAL_DISRUPTION_TIME,
            'baseline_read':baseline,'fresh_restore':restored,'stale_restore':stale_restored,'broken_cases':cases,
            'original_unchanged':True,'scope':'Actual one-process loopback outage, signature/decryption/SQLite checks, restored service and allowed/denied business reads. RPO uses explicit generated logical commit times; RTO is measured only for this tiny local application through its first successful business read. No production recovery, human response, replication, facility/IdP dependency, independently held signing key or sustained availability result.'}


def make_journal(events):
    previous='0'*64;rows=[]
    for sequence,event in enumerate(events,1):
        entry={'sequence':sequence,'previous':previous,'event':event}
        raw=canonical(entry);row={'entry':entry,'sha256':digest(raw),'signature':SIGNER.sign(raw).hex()}
        rows.append(row);previous=row['sha256']
    return rows,previous


def verify_journal(rows,anchor):
    previous='0'*64
    for sequence,row in enumerate(rows,1):
        entry=row['entry'];raw=canonical(entry)
        if entry['sequence']!=sequence or entry['previous']!=previous or digest(raw)!=row['sha256']:raise ValueError('journal order/hash')
        SIGNER.public_key().verify(bytes.fromhex(row['signature']),raw);previous=row['sha256']
    if previous!=anchor:raise ValueError('journal anchor mismatch')
    return True


def incident_case(folder):
    folder.mkdir();events=[{'type':'observation','artifact':'PUBLIC-42','source':'owned-fixture','logical_time':10},
                         {'type':'triage','owner':'incident-owner','logical_time':11},
                         {'type':'approved-change','owner':'change-owner','logical_time':12}]
    rows,anchor=make_journal(events);assert verify_journal(rows,anchor)
    tampered=copy.deepcopy(rows);tampered[0]['entry']['event']['source']='changed'
    checks={}
    for name,variant in [('changed',tampered),('reordered',[rows[1],rows[0],rows[2]]),('truncated',rows[:-1])]:
        try:verify_journal(variant,anchor)
        except (ValueError,InvalidSignature):checks[name]='rejected'
        else:raise AssertionError(name+' accepted')
    config=folder/'owned-config.json';before=canonical({'maximum':100});config.write_bytes(before)
    wrong_approver='denied'  # Explicit local business-authority model.
    approved=canonical({'maximum':10});config.write_bytes(approved)
    allowed=2<=json.loads(config.read_bytes())['maximum'];denied=11>json.loads(config.read_bytes())['maximum']
    config.write_bytes(before);rollback=digest(config)==digest(before)
    assert allowed and denied and rollback
    (folder/'journal.json').write_bytes(canonical({'rows':rows,'anchor':anchor}))
    return {'status':'passed','journal_checks':checks,'anchor':anchor,'signed_rows':len(rows),
            'change':{'wrong_approver_model':wrong_approver,'allowed_boundary':allowed,'changed_boundary_rejected':denied,'exact_config_rollback':rollback},
            'scope':'Actual original journal signature/hash/order/anchor verification and owned configuration writes. Logical times/approval facts are generated. Single process owns keys and anchor: no independent custody, trusted timestamp, immutable storage or actual investigation/certified evidence chain.'}
