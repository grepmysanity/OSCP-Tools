"""CC0-1.0. Generated OOXML/PDF provenance leads; no internet lookup."""
import hashlib
from pathlib import Path
import json
from urllib.parse import urlsplit
import zipfile
import xml.etree.ElementTree as ET

NS = {'cp': 'http://schemas.openxmlformats.org/package/2006/metadata/core-properties', 'dc': 'http://purl.org/dc/elements/1.1/', 'dcterms': 'http://purl.org/dc/terms/'}
for prefix, namespace in NS.items():
    ET.register_namespace(prefix, namespace)
CONTENT_TYPES = '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/></Types>'


def xml(raw):
    if len(raw) > 65536 or b'<!doctype' in raw.lower() or b'<!entity' in raw.lower():
        raise ValueError('XML outside teaching limits.')
    return ET.fromstring(raw)


def inspect_docx(path):
    if path.stat().st_size > 1024*1024:
        raise ValueError('Container too large.')
    with zipfile.ZipFile(path) as archive:
        infos = archive.infolist()
        if len(infos) > 32 or len({i.filename for i in infos}) != len(infos) or sum(i.file_size for i in infos) > 1024*1024:
            raise ValueError('Container outside teaching limits.')
        if any(i.filename.startswith('/') or '\\' in i.filename or '..' in Path(i.filename).parts or i.flag_bits & 1 for i in infos):
            raise ValueError('Unsupported member path/encryption.')
        core = xml(archive.read('docProps/core.xml'))
        rels = xml(archive.read('word/_rels/document.xml.rels'))
        creator = core.find('dc:creator', NS)
        created = core.find('dcterms:created', NS)
        links = [node.attrib['Target'] for node in rels if node.attrib.get('TargetMode') == 'External' and node.attrib.get('Type', '').endswith('/hyperlink')]
        hosts = sorted({urlsplit(link).hostname for link in links if urlsplit(link).scheme in ['http', 'https'] and urlsplit(link).hostname})
        return {'file': path.name, 'bytes': path.stat().st_size, 'sha256': hashlib.sha256(path.read_bytes()).hexdigest(), 'creator_claim': None if creator is None else creator.text, 'created_claim': None if created is None else created.text, 'hyperlinks': links, 'host_leads': hosts, 'links_followed': 0}


def generate_docx(path, creator, host):
    core = ET.Element('{'+NS['cp']+'}coreProperties')
    ET.SubElement(core, '{'+NS['dc']+'}creator').text = creator
    ET.SubElement(core, '{'+NS['dcterms']+'}created', {'{http://www.w3.org/2001/XMLSchema-instance}type': 'dcterms:W3CDTF'}).text = '2022-01-01T00:00:00Z'
    rels = '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="https://'+host+'/catalog" TargetMode="External"/></Relationships>'
    parts = {'[Content_Types].xml': CONTENT_TYPES.encode(), '_rels/.rels': b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/></Relationships>', 'docProps/core.xml': ET.tostring(core, encoding='utf-8', xml_declaration=True), 'word/document.xml': b'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Original public teaching document.</w:t></w:r></w:p></w:body></w:document>', 'word/_rels/document.xml.rels': rels.encode()}
    with zipfile.ZipFile(path, 'x', compression=zipfile.ZIP_DEFLATED) as archive:
        for name, raw in sorted(parts.items()):
            info = zipfile.ZipInfo(name, (2026, 10, 6, 0, 0, 0)); info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, raw)


def run(output):
    from reportlab.pdfgen import canvas
    from pypdf import PdfReader
    output.mkdir()
    register = {'api.teaching.invalid': {'owner': 'Owned fixture A', 'status': 'current', 'observed_at': '2026-10-06'}, 'archive.teaching.invalid': {'owner': 'Archived fixture', 'status': 'retired', 'observed_at': '2026-10-06'}}
    records = []
    for name, creator, host in [('current.docx', 'PUBLIC-AUTHOR', 'api.teaching.invalid'), ('stale.docx', 'PREVIOUS-EDITOR', 'archive.teaching.invalid')]:
        path = output/name; generate_docx(path, creator, host)
        r = inspect_docx(path)
        r['register_checks'] = {h: register.get(h, {'status': 'unverified'}) for h in r['host_leads']}
        records.append(r)
    path = output/'teaching.pdf'
    pdf = canvas.Canvas(str(path), invariant=1); pdf.setAuthor('PUBLIC-AUTHOR'); pdf.setTitle('Generated provenance fixture')
    pdf.drawString(72, 740, 'PUBLIC fixture: api.teaching.invalid is a lead, not ownership proof.')
    pdf.save()
    metadata = PdfReader(path).metadata
    record = {'status': 'passed', 'docx': records, 'pdf': {'file': path.name, 'sha256': hashlib.sha256(path.read_bytes()).hexdigest(), 'author_claim': metadata.author, 'title_claim': metadata.title}, 'owned_asset_register': register, 'external_requests': 0, 'limit': 'Register is original teaching ground truth, not DNS or independent organization verification. Author/date fields can be copied or edited.'}
    (output/'asset-register.json').write_text(json.dumps(register, indent=2)+'\n')
    return record
