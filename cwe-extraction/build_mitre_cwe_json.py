#!/usr/bin/env python3
"""Create an exact-source six-CWE JSON knowledge base from MITRE's official XML.

Usage:
  python3 build_mitre_cwe_json.py path/to/699.xml.zip
  python3 build_mitre_cwe_json.py path/to/699.xml

Get the Software Development XML.zip from https://cwe.mitre.org/data/downloads.html

Output remains a six-entry array. Each entry includes catalog/source provenance,
technical nuance (when present), and resolved bibliography references. SHA-256
identifies the local input file; it does not authenticate its origin.
"""
import hashlib
import json
import re
import sys
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

CWE_IDS = ('22', '78', '89', '94', '502', '798')


def get_xml_bytes(path):
    if path.suffix.lower() == '.zip':
        with zipfile.ZipFile(path) as archive:
            names = [name for name in archive.namelist() if name.lower().endswith('.xml')]
            if not names:
                raise ValueError('ZIP contains no XML file')
            return archive.read(names[0])
    return path.read_bytes()


def normalize_text(node):
    if node is None:
        return None
    # Keeps original source wording; only collapses XML layout whitespace.
    text = ' '.join(''.join(node.itertext()).split())
    return text or None


def build_records(root, source_metadata):
    """Extract the selected weaknesses without changing the source wording."""
    ns = {'c': root.tag.split('}')[0][1:]} if root.tag.startswith('{') else {}
    prefix = 'c:' if ns else ''
    provenance = {
        'catalog_name': root.get('Name'),
        'catalog_version': root.get('Version'),
        'catalog_date': root.get('Date'),
        **source_metadata,
    }
    bibliography = {}
    for reference in root.findall('./' + prefix + 'External_References/' + prefix + 'External_Reference', ns):
        details = {'authors': []}
        for field in reference:
            # Preserve optional bibliography fields such as edition and publication dates.
            name = field.tag.rsplit('}', 1)[-1].lower()
            if name == 'author':
                details['authors'].append(normalize_text(field))
            else:
                details[name] = normalize_text(field)
        bibliography[reference.get('Reference_ID')] = details
    items = {}
    for weakness in root.findall('.//' + prefix + 'Weakness', ns):
        cwe_id = weakness.get('ID')
        if cwe_id not in CWE_IDS:
            continue
        consequences = []
        for consequence in weakness.findall('./' + prefix + 'Common_Consequences/' + prefix + 'Consequence', ns):
            consequences.append({
                'scopes': [normalize_text(x) for x in consequence.findall('./' + prefix + 'Scope', ns)],
                'impacts': [normalize_text(x) for x in consequence.findall('./' + prefix + 'Impact', ns)],
                'note': normalize_text(consequence.find('./' + prefix + 'Note', ns)),
            })
        mitigations = []
        for mitigation in weakness.findall('./' + prefix + 'Potential_Mitigations/' + prefix + 'Mitigation', ns):
            mitigations.append({
                'phases': [normalize_text(x) for x in mitigation.findall('./' + prefix + 'Phase', ns)],
                'strategy': normalize_text(mitigation.find('./' + prefix + 'Strategy', ns)),
                'description': normalize_text(mitigation.find('./' + prefix + 'Description', ns)),
                'effectiveness': normalize_text(mitigation.find('./' + prefix + 'Effectiveness', ns)),
                'effectiveness_notes': normalize_text(mitigation.find('./' + prefix + 'Effectiveness_Notes', ns)),
            })
        items[cwe_id] = {
            'cwe_id': 'CWE-' + cwe_id,
            'name': weakness.get('Name'),
            'description': normalize_text(weakness.find('./' + prefix + 'Description', ns)),
            'extended_description': normalize_text(weakness.find('./' + prefix + 'Extended_Description', ns)),
            'technical_nuance': normalize_text(weakness.find('./' + prefix + 'Technical_Nuance', ns)),
            'common_consequences': consequences,
            'potential_mitigations': mitigations,
            'source_url': 'https://cwe.mitre.org/data/definitions/' + cwe_id + '.html',
            'provenance': dict(provenance),
        }
        # Include explicitly listed references and citations embedded in retained text.
        # Some inline citations are absent from the weakness's References element.
        sections = {}
        for reference in weakness.findall('./' + prefix + 'References/' + prefix + 'Reference', ns):
            reference_id = reference.get('External_Reference_ID')
            if not reference_id:
                raise ValueError('Reference without External_Reference_ID in CWE-' + cwe_id)
            sections.setdefault(reference_id, [])
            section = reference.get('Section')
            if section and section not in sections[reference_id]:
                sections[reference_id].append(section)
        inline_ids = re.findall(r'\bREF-\d+\b', json.dumps(items[cwe_id], ensure_ascii=False))
        for reference_id in inline_ids:
            sections.setdefault(reference_id, [])
        items[cwe_id]['references'] = [
            {
                'reference_id': reference_id,
                'sections': sections[reference_id],
                'resolved': reference_id in bibliography,
                'details': bibliography.get(reference_id),
            }
            for reference_id in sorted(sections, key=lambda value: int(value.removeprefix('REF-')))
        ]
    missing = [c for c in CWE_IDS if c not in items]
    if missing:
        raise ValueError('Missing CWE IDs in XML: ' + ', '.join(missing) + '. Try a comprehensive XML view.')
    return [items[c] for c in CWE_IDS]


def main():
    if len(sys.argv) not in (2, 3):
        raise SystemExit('Usage: python3 build_mitre_cwe_json.py /path/to/699.xml.zip [output.json]')
    source = Path(sys.argv[1])
    output = Path(sys.argv[2]) if len(sys.argv) == 3 else Path('mitre_cwe_rag.json')
    root = ET.fromstring(get_xml_bytes(source))
    records = build_records(root, {
        'source_file': source.name,
        'source_format': 'zip' if source.suffix.lower() == '.zip' else 'xml',
        'source_sha256': hashlib.sha256(source.read_bytes()).hexdigest(),
    })
    output.write_text(json.dumps(records, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    print(f'Wrote {len(records)} CWE entries to {output}')


if __name__ == '__main__':
    main()
