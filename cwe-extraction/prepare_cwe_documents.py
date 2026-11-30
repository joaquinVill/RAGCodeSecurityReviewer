#!/usr/bin/env python3
"""Prepare one readable document per CWE from build_mitre_cwe_json.py output.

Usage (from the repository root):
  python3 cwe-extraction/prepare_cwe_documents.py \
    cwe-extraction/mitre_cwe_rag.json cwe-extraction/cwe_documents.json

Output: an array of {document_id, text, metadata}. Embed only `text` in a later
stage. Metadata preserves source URL, full provenance and bibliography, plus a
text hash and preparation version. Text is never executed, summarized or
truncated. Embedding token limits must be checked when a model is selected.
Uses only the Python standard library; performs no network requests.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path


def text_field(record, key, required=False):
    value = record.get(key)
    if value is None and not required:
        return None
    if not isinstance(value, str) or (required and not value.strip()):
        raise ValueError(f'{key} must be a {"nonempty " if required else ""}string')
    return value if value.strip() else None


def text_list(record, key):
    value = record.get(key)
    if not isinstance(value, list) or any(not isinstance(x, str) or not x.strip() for x in value):
        raise ValueError(f'{key} must be a list of nonempty strings')
    return value


def render_items(record, key, heading, list_fields, text_fields):
    items = record.get(key)
    if not isinstance(items, list):
        raise ValueError(f'{key} must be a list')
    rendered = []
    for index, item in enumerate(items, 1):
        if not isinstance(item, dict):
            raise ValueError(f'{key} entries must be objects')
        lines = []
        for field, label in list_fields:
            values = text_list(item, field)
            if values:
                lines.append(label + ': ' + '; '.join(values))
        for field, label in text_fields:
            value = text_field(item, field)
            if value:
                lines.append((label + ': ' if label else '') + value)
        if not lines:
            raise ValueError(f'{key} contains an empty entry')
        rendered.append(f'{index}. ' + '\n'.join(lines))
    return heading + '\n' + '\n\n'.join(rendered) if rendered else None


def prepare_documents(records):
    """Preserve input order and source wording; reject duplicate document IDs."""
    if not isinstance(records, list) or not records:
        raise ValueError('Input must be a nonempty array of extracted CWE records')
    documents = []
    seen = set()
    for record in records:
        if not isinstance(record, dict):
            raise ValueError('Each CWE record must be an object')
        cwe_id = text_field(record, 'cwe_id', required=True)
        if not re.fullmatch(r'CWE-[1-9]\d*', cwe_id):
            raise ValueError('Invalid CWE ID: ' + cwe_id)
        if cwe_id in seen:
            raise ValueError('Duplicate CWE ID: ' + cwe_id)
        seen.add(cwe_id)
        name = text_field(record, 'name', required=True)
        source_url = text_field(record, 'source_url', required=True)
        provenance = record.get('provenance')
        if not isinstance(provenance, dict):
            raise ValueError('provenance must be an object')
        for key in ('catalog_version', 'catalog_date', 'source_sha256'):
            text_field(provenance, key, required=True)
        references = record.get('references')
        if not isinstance(references, list) or any(not isinstance(r, dict) for r in references):
            raise ValueError('references must be a list of objects')

        sections = [cwe_id + ': ' + name]
        for field, heading in [('description', 'Description'),
                               ('extended_description', 'Extended description'),
                               ('technical_nuance', 'Technical nuance')]:
            value = text_field(record, field, required=field == 'description')
            if value:
                sections.append(heading + '\n' + value)
        consequences = render_items(record, 'common_consequences', 'Common consequences',
                                    [('scopes', 'Scopes'), ('impacts', 'Impacts')],
                                    [('note', '')])
        mitigations = render_items(record, 'potential_mitigations', 'Potential mitigations',
                                  [('phases', 'Phases')],
                                  [('strategy', 'Strategy'), ('description', ''),
                                   ('effectiveness', 'Effectiveness'),
                                   ('effectiveness_notes', 'Effectiveness notes')])
        sections.extend(section for section in (consequences, mitigations) if section)
        text = '\n\n'.join(sections)
        documents.append({
            'document_id': cwe_id,
            'text': text,
            'metadata': {
                'cwe_id': cwe_id,
                'name': name,
                'source_url': source_url,
                'provenance': provenance,
                'references': references,
                'chunking_strategy': 'one_document_per_cwe',
                'text_format_version': 'cwe-document-v1',
                'text_sha256': hashlib.sha256(text.encode('utf-8')).hexdigest(),
            },
        })
    return documents


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path, help='JSON produced by the MITRE XML extractor')
    parser.add_argument('output', type=Path, help='Destination JSON document array')
    args = parser.parse_args()
    if args.input.resolve() == args.output.resolve():
        parser.error('Input and output must be different files')
    try:
        records = json.loads(args.input.read_text(encoding='utf-8'))
        documents = prepare_documents(records)
        args.output.write_text(json.dumps(documents, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    except (ValueError, OSError) as error:
        parser.exit(1, f'Document preparation failed: {error}\n')
    print(f'Wrote {len(documents)} CWE documents to {args.output}')


if __name__ == '__main__':
    main()
