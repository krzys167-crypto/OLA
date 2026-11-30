#!/usr/bin/env python3
from __future__ import annotations
import argparse, hashlib, json, sys
from pathlib import Path
from jsonschema import Draft202012Validator, FormatChecker

def sha256_file(path):
    value=hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda:stream.read(1024*1024),b''): value.update(chunk)
    return value.hexdigest()
def invalid(message): print(f'INVALID: {message}',file=sys.stderr); raise SystemExit(2)
def main():
    parser=argparse.ArgumentParser(); parser.add_argument('manifest',type=Path); parser.add_argument('--schema',type=Path,required=True); parser.add_argument('--expected-sha',required=True); parser.add_argument('--evidence-root',type=Path,default=Path('backup')); args=parser.parse_args()
    manifest=json.loads(args.manifest.read_text()); schema=json.loads(args.schema.read_text())
    errors=sorted(Draft202012Validator(schema,format_checker=FormatChecker()).iter_errors(manifest),key=lambda e:list(e.absolute_path))
    if errors:
        for error in errors: print(f"SCHEMA {'/'.join(map(str,error.absolute_path)) or '<root>'}: {error.message}",file=sys.stderr)
        raise SystemExit(2)
    source=manifest['source']
    if args.expected_sha!=source['expected_commit'] or source['expected_commit']!=source['checkout_commit'] or not source['provenance_verified']: invalid('source provenance mismatch')
    backup=args.evidence_root/manifest['backup']['filename']
    if not backup.is_file() or backup.stat().st_size!=manifest['backup']['size_bytes'] or sha256_file(backup)!=manifest['backup']['sha256']: invalid('backup artifact mismatch')
    checks=[manifest['migration']['matches'],manifest['backup']['archive_readable'],manifest['state_snapshot']['matches'],manifest['restore']['target_was_clean'],manifest['restore']['completed'],manifest['evidence_v4']['verified'],manifest['evidence_v4']['tenant_binding_valid'],manifest['evidence_v4']['sequence_valid'],manifest['evidence_v4']['previous_hash_valid'],manifest['evidence_v4']['record_hash_valid'],manifest['evidence_v4']['tip_matches'],manifest['time_gate']['passed']]
    if not all(v is True for v in checks): invalid('one or more mandatory gates are false')
    if manifest['restore']['exit_code']!=0: invalid('restore failed')
    migration=manifest['migration']
    if not (migration['revision_before']==migration['revision_after_restore']==migration['expected_head']): invalid('migration revision mismatch')
    state=manifest['state_snapshot']
    if state['before_sha256']!=state['after_sha256']: invalid('state A/B mismatch')
    if manifest['time_gate']['absolute_delta_ms']>manifest['time_gate']['maximum_delta_ms']: invalid('clock delta exceeded')
    old=manifest['nonce_recovery']['consumed_nonce']; new=manifest['nonce_recovery']['new_nonce']
    if not (old['commits']==0 and old['rejects']==old['attempts'] and old['passed']): invalid('consumed nonce gate failed')
    if not (new['commits']==1 and new['rejects']==new['attempts']-1 and new['passed']): invalid('new nonce gate failed')
    for name,relative in manifest['artifacts'].items():
        path=args.evidence_root/relative
        if not path.is_file() or path.stat().st_size==0: invalid(f'missing artifact {name}')
    if manifest['result']!='PASS': invalid('manifest is not PASS')
    print('backup manifest: VALID')
if __name__=='__main__': main()
