"""Original signed-assertion fixture; not an OIDC provider or general JWT library."""
import base64
import binascii
import json
import sqlite3
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature
from common import canonical,digest,serve

NOW=1000  # Explicit injected logical clock; no wall-clock expiry experiment.
ISSUER='https://issuer.teaching.invalid'
AUDIENCE='owned-loopback-app'


def encode(raw):return base64.urlsafe_b64encode(raw).rstrip(b'=').decode('ascii')
def decode(value):
    if not value or len(value)>4096 or '=' in value:raise ValueError('invalid encoding')
    try:
        raw=base64.b64decode(value+'='*((-len(value))%4),altchars=b'-_',validate=True)
    except (ValueError,binascii.Error) as error:raise ValueError('invalid encoding') from error
    if encode(raw)!=value:raise ValueError('noncanonical encoding')
    return raw


def unique_json(raw):
    def pairs(items):
        row={}
        for key,value in items:
            if key in row:raise ValueError('duplicate field')
            row[key]=value
        return row
    try:return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:(_ for _ in ()).throw(ValueError('nonfinite JSON')))
    except (json.JSONDecodeError,UnicodeDecodeError) as error:raise ValueError('invalid JSON') from error


class Identity:
    def __init__(self,path):
        self.keys={'K1':Ed25519PrivateKey.from_private_bytes(bytes(range(32))),
                   'K2':Ed25519PrivateKey.from_private_bytes(bytes(range(32,64)))}
        self.trusted={'K1':self.keys['K1'].public_key()}
        self.db=sqlite3.connect(path,check_same_thread=False)
        self.db.executescript('CREATE TABLE principal(id TEXT PRIMARY KEY, active INTEGER, owner TEXT); CREATE TABLE entitlement(principal TEXT, right TEXT, PRIMARY KEY(principal,right)); CREATE TABLE revoked(jti TEXT PRIMARY KEY);')
        self.db.executemany('INSERT INTO principal VALUES(?,?,?)',[('alice',1,'manager'),('builder',1,'service-owner')])
        self.db.executemany('INSERT INTO entitlement VALUES(?,?)',[('alice','profile'),('alice','export'),('builder','build')]);self.db.commit()
        self.used_nonces=set()
    def issue(self,sub='alice',kid='K1',**changes):
        header={'alg':'EdDSA','typ':'teaching+jwt','kid':kid}
        payload={'iss':ISSUER,'aud':AUDIENCE,'iat':NOW,'nbf':NOW,'exp':NOW+60,'sub':sub,
                 'jti':'session-'+sub,'token_use':'workload' if sub=='builder' else 'human','nonce':'N42'}
        payload.update(changes)
        signing=(encode(canonical(header))+'.'+encode(canonical(payload))).encode('ascii')
        return signing.decode()+'.'+encode(self.keys[kid].sign(signing))
    def verify(self,token,*,now=NOW,token_use='human',consume_nonce=False):
        if not isinstance(token,str) or len(token)>8192 or token.count('.')!=2:raise ValueError('framing')
        a,b,c=token.split('.')
        header=unique_json(decode(a));payload=unique_json(decode(b));signature=decode(c)
        if not isinstance(header,dict) or set(header)!={'alg','typ','kid'} or header['alg']!='EdDSA' or header['typ']!='teaching+jwt' or header['kid'] not in self.trusted:
            raise ValueError('untrusted header/key')
        self.trusted[header['kid']].verify(signature,(a+'.'+b).encode('ascii'))
        if not isinstance(payload,dict) or set(payload)!={'iss','aud','iat','nbf','exp','sub','jti','token_use','nonce'}:raise ValueError('claim shape')
        if payload['iss']!=ISSUER or payload['aud']!=AUDIENCE or payload['token_use']!=token_use:raise ValueError('issuer/audience/type')
        if any(type(payload[k]) is not int for k in ['iat','nbf','exp']) or not payload['iat']<=payload['nbf']<=now<payload['exp'] or payload['exp']-payload['iat']>60:raise ValueError('time bounds')
        if any(not isinstance(payload[k],str) or not 1<=len(payload[k])<=120 for k in ['sub','jti','nonce']):raise ValueError('claim value')
        if consume_nonce:
            nonce=(payload['iss'],payload['sub'],payload['nonce'])
            if nonce in self.used_nonces:raise ValueError('nonce replay')
            self.used_nonces.add(nonce)
        return payload
    def access(self,token,right,*,token_use='human'):
        try:claims=self.verify(token,token_use=token_use)
        except (ValueError,InvalidSignature,TypeError):return 401
        if self.db.execute('SELECT 1 FROM revoked WHERE jti=?',(claims['jti'],)).fetchone():return 401
        active=self.db.execute('SELECT active,owner FROM principal WHERE id=?',(claims['sub'],)).fetchone()
        if not active or not active[0] or not active[1]:return 403
        return 200 if self.db.execute('SELECT 1 FROM entitlement WHERE principal=? AND right=?',(claims['sub'],right)).fetchone() else 403
    def revoke(self,jti):
        self.db.execute('INSERT OR IGNORE INTO revoked VALUES(?)',(jti,));self.db.commit()
    def remove_right(self,sub,right):
        self.db.execute('DELETE FROM entitlement WHERE principal=? AND right=?',(sub,right));self.db.commit()
    def disable(self,sub):
        self.db.execute('UPDATE principal SET active=0 WHERE id=?',(sub,));self.db.commit()
    def close(self):self.db.close()


def run(folder):
    folder.mkdir(); identity=Identity(folder/'identity.db');events=[]
    token=identity.issue();workload=identity.issue('builder')
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_GET(self):
            operation={'/report':('export','human'),'/profile':('profile','human'),'/job':('build','workload')}.get(self.path)
            status=identity.access(self.headers.get('Authorization','').removeprefix('Bearer '),operation[0],token_use=operation[1]) if operation else 404
            body=b'MARKER 42\n' if status==200 else b'not authorized\n'
            events.append({'operation':self.path,'status':status})
            self.send_response(status);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
    try:
        with serve(Handler) as server:
            def get(path,credential):
                request=urllib.request.Request('http://127.0.0.1:'+str(server.server_address[1])+path,headers={'Authorization':'Bearer '+credential})
                try:
                    with urllib.request.urlopen(request,timeout=2) as response:return {'status':response.status,'body_sha256':digest(response.read(128))}
                except urllib.error.HTTPError as error:return {'status':error.code,'body_sha256':digest(error.read(128))}
            before=get('/report',token);profile_before=get('/profile',token)
            identity.remove_right('alice','export')
            after_mover=get('/report',token);profile_after=get('/profile',token)
            still_signed=identity.verify(token)['sub']=='alice'
            identity.revoke('session-alice');after_revoke=get('/profile',token)
            fresh=identity.issue(jti='fresh-alice');fresh_profile=get('/profile',fresh)
            identity.disable('alice');after_leaver=get('/profile',fresh)
            build_before=get('/job',workload);wrong_type=get('/job',fresh)
            identity.db.execute('UPDATE principal SET owner=NULL WHERE id=?',('builder',));identity.db.commit()
            owner_missing=get('/job',workload)
        assert [x['status'] for x in [before,after_mover,profile_after,after_revoke,fresh_profile,after_leaver,build_before,wrong_type,owner_missing]]==[200,403,200,401,200,403,200,401,403]
        assert profile_before==profile_after and still_signed
        variants={
          'wrong_issuer':identity.issue(iss='https://other.teaching.invalid'),
          'wrong_audience':identity.issue(aud='other-app'),
          'expired_logical_clock':identity.issue(exp=NOW),
          'future_logical_clock':identity.issue(nbf=NOW+1),
          'boolean_expiry':identity.issue(exp=True),
          'wrong_token_type':workload,
          'untrusted_K2':identity.issue(kid='K2')}
        verification={}
        for name,value in variants.items():
            try:identity.verify(value)
            except (ValueError,InvalidSignature):verification[name]='rejected'
            else:raise AssertionError(name+' accepted')
        a,b,c=token.split('.')
        none=encode(canonical({'alg':'none','typ':'teaching+jwt','kid':'K1'}))+'.'+b+'.'+c
        changed=bytearray(decode(c));changed[0]^=1
        for name,value in [('alg_none',none),('changed_signature',a+'.'+b+'.'+encode(bytes(changed))),('malformed','..')]:
            try:identity.verify(value)
            except (ValueError,InvalidSignature):verification[name]='rejected'
            else:raise AssertionError(name+' accepted')
        nonce=identity.issue(nonce='ONE-USE')
        identity.verify(nonce,consume_nonce=True)
        try:identity.verify(nonce,consume_nonce=True)
        except ValueError:verification['nonce_replay']='rejected'
        else:raise AssertionError('nonce replay accepted')
        identity.trusted['K2']=identity.keys['K2'].public_key()
        rotated=identity.issue(kid='K2');assert identity.verify(rotated)['sub']=='alice'
        del identity.trusted['K1']
        try:identity.verify(token)
        except ValueError:old_key='rejected after trust removal'
        else:raise AssertionError('retired key accepted')
        (folder/'PUBLIC-TEACHING-assertion.txt').write_text(token+'\n')
        record={'status':'passed','sqlite_version':sqlite3.sqlite_version,'logical_clock':NOW,
          'session':{'before':before,'after_mover':after_mover,'profile_before':profile_before,'profile_after':profile_after,
                     'signature_still_valid_after_mover':still_signed,'after_session_revoke':after_revoke,'fresh_session_profile':fresh_profile,'after_leaver':after_leaver},
          'workload':{'before':build_before,'human_token_job':wrong_type,'missing_owner':owner_missing},
          'assertion_checks':verification,'key_rotation':{'new_trusted_key':'accepted','old_key':old_key},
          'events':events,'cleanup':'Owned loopback socket closed, thread joined and SQLite connection closed.',
          'scope':'Actual Ed25519 verification, owned SQLite authorization/revocation and HTTP outcomes. Injected logical expiry clock, original fixed-claim assertion profile. No complete OIDC/SAML protocol, native directory/IdP lifecycle, browser, refresh/logout propagation, production provisioning or independent access review.'}
    finally:identity.close()
    (folder/'identity-run.json').write_bytes(canonical(record));return record
