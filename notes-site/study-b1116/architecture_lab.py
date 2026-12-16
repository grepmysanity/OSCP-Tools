"""Owned authenticated encryption/key lifecycle and real loopback TLS boundaries."""
from datetime import datetime,timezone
import ipaddress
import json
import ssl
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
from cryptography.exceptions import InvalidTag
from common import canonical,digest,serve


def key_case(folder):
    folder.mkdir()
    # Public deterministic fixture keys/nonces, deliberately unsuitable for deployment.
    keys={'old':bytes(range(32)),'new':bytes(range(32,64))}
    clear=b'PUBLIC TEACHING RECORD 42';aad=b'asset=A42;purpose=teaching'
    old={'kid':'old','nonce':bytes(range(12)).hex(),'aad':aad.hex()}
    old['ciphertext']=AESGCM(keys['old']).encrypt(bytes.fromhex(old['nonce']),clear,aad).hex()
    new={'kid':'new','nonce':bytes(range(12,24)).hex(),'aad':aad.hex()}
    new['ciphertext']=AESGCM(keys['new']).encrypt(bytes.fromhex(new['nonce']),clear,aad).hex()
    def decrypt(envelope,available):
        return AESGCM(available[envelope['kid']]).decrypt(bytes.fromhex(envelope['nonce']),bytes.fromhex(envelope['ciphertext']),bytes.fromhex(envelope['aad']))
    assert decrypt(old,keys)==decrypt(new,keys)==clear
    try:decrypt(old,{'new':keys['new']})
    except KeyError:missing='key unavailable before decrypt'
    else:raise AssertionError('old backup without key accepted')
    changed=dict(new,ciphertext=new['ciphertext'][:-2]+'00' if new['ciphertext'][-2:]!='00' else new['ciphertext'][:-2]+'01')
    try:decrypt(changed,keys)
    except InvalidTag:tamper='authenticated rejection'
    else:raise AssertionError('changed ciphertext accepted')
    old_path=folder/'old-envelope.json';old_path.write_bytes(canonical(old))
    (folder/'new-envelope.json').write_bytes(canonical(new))
    (folder/'PUBLIC-TEACHING-keys.json').write_bytes(canonical({k:v.hex() for k,v in keys.items()}))
    return {'status':'passed','old_and_new_plaintext_sha256':digest(clear),'old_backup_sha256':digest(old_path),
            'old_backup_without_old_key':missing,'changed_new_ciphertext':tamper,
            'retained_old_key_restores_backup':decrypt(old,keys)==clear,
            'scope':'Actual public AES-GCM fixture/key lookup. Rotation preserves old-key recovery dependency. Public keys/unique one-run nonces are not production key management, an HSM or verified cryptographic erasure.'}


def write_certificate(folder,name,scalar,issuer_cert=None,issuer_key=None,*,ca=False,server=False):
    key=ec.derive_private_key(scalar,ec.SECP256R1())
    subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)])
    issuer=issuer_cert.subject if issuer_cert else subject
    builder=(x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
             .serial_number(scalar).not_valid_before(datetime(2026,1,1,tzinfo=timezone.utc))
             .not_valid_after(datetime(2030,1,1,tzinfo=timezone.utc))
             .add_extension(x509.BasicConstraints(ca=ca,path_length=0 if ca else None),critical=True))
    if server:
        builder=builder.add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]),critical=False)
    if not ca:
        builder=builder.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH]),critical=False)
    from cryptography.hazmat.primitives import hashes
    cert=builder.sign(issuer_key or key,hashes.SHA256())
    (folder/(name+'.pem')).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (folder/(name+'-key.pem')).write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    return cert,key


def tls_case(folder):
    folder.mkdir()
    ca,ca_key=write_certificate(folder,'teaching-ca',4242,ca=True)
    write_certificate(folder,'server',4243,ca,ca_key,server=True)
    write_certificate(folder,'authorized',4244,ca,ca_key)
    write_certificate(folder,'unentitled',4245,ca,ca_key)
    write_certificate(folder,'wrong-ca',4246,ca=True)
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(folder/'server.pem',folder/'server-key.pem')
    context.load_verify_locations(folder/'teaching-ca.pem');context.verify_mode=ssl.CERT_REQUIRED
    events=[]
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_GET(self):
            peer=self.connection.getpeercert();cn=dict(x[0] for x in peer['subject']).get('commonName')
            status=200 if cn=='authorized' and self.path=='/marker' else 403
            body=b'MARKER 42\n' if status==200 else b'not entitled\n'
            events.append({'subject':cn,'path':self.path,'status':status,'tls_version':self.connection.version(),'cipher':self.connection.cipher()[0]})
            self.send_response(status);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
    def client(name=None,trust='teaching-ca'):
        ctx=ssl.create_default_context(cafile=folder/(trust+'.pem'));ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        if name:ctx.load_cert_chain(folder/(name+'.pem'),folder/(name+'-key.pem'))
        return ctx
    with serve(Handler,context) as server:
        port=server.server_address[1]
        def request(ctx,host='127.0.0.1'):
            try:
                with urllib.request.urlopen('https://'+host+':'+str(port)+'/marker',context=ctx,timeout=2) as response:
                    return {'status':response.status,'body':response.read(128).decode()}
            except urllib.error.HTTPError as error:return {'status':error.code,'body':error.read(128).decode()}
            except (urllib.error.URLError,ssl.SSLError) as error:return {'status':'TLS error','error':str(error)}
        good=request(client('authorized'));unentitled=request(client('unentitled'));missing=request(client())
        untrusted=request(client('authorized','wrong-ca'));wrong_hostname=request(client('authorized'),'localhost')
        assert good['status']==200 and good['body']=='MARKER 42\n' and unentitled['status']==403
        assert missing['status']==untrusted['status']==wrong_hostname['status']=='TLS error'
    return {'status':'passed','openssl':ssl.OPENSSL_VERSION,'authorized':good,'valid_cert_without_entitlement':unentitled,
            'missing_client_cert':missing,'wrong_trust_anchor':untrusted,'wrong_hostname':wrong_hostname,
            'events':events,'cleanup':'owned server socket closed and thread joined',
            'scope':'Actual Python/OpenSSL TLS on loopback with original public teaching certificates and a local CN allowlist. No production PKI, cert revocation/OCSP, cloud firewall, facility, mutual identity federation or zero-trust deployment evaluated.'}


def protection_decision(subject_level,object_level,operation,model):
    if model=='confidentiality':return subject_level>=object_level if operation=='read' else subject_level<=object_level
    if model=='integrity':return subject_level<=object_level if operation=='read' else subject_level>=object_level
    raise ValueError('unsupported teaching model')


def model_case():
    rows=[{'model':m,'subject':2,'object':3,'operation':op,'allowed_in_model':protection_decision(2,3,op,m)}
          for m in ['confidentiality','integrity'] for op in ['read','write']]
    assert [r['allowed_in_model'] for r in rows]==[False,True,True,False]
    return {'status':'passed','evidence_kind':'original simplified lattice model','rows':rows,
            'scope':'This model omits categories, trusted subjects and other model properties; no kernel MAC, complete Bell–LaPadula/Biba implementation or Clark–Wilson enforcement.'}
