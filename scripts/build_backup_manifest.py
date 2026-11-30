#!/usr/bin/env python3
import argparse, hashlib, json
from datetime import datetime, timezone
from pathlib import Path

def load(path): return json.loads(Path(path).read_text())
def sha(path): return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def main():
    p=argparse.ArgumentParser(); p.add_argument('--evidence-root',type=Path,required=True); p.add_argument('--expected-sha',required=True); p.add_argument('--checkout-sha',required=True); p.add_argument('--repository',required=True); p.add_argument('--output',type=Path,required=True); a=p.parse_args(); root=a.evidence_root
    dump=Path((root/'dump-path.txt').read_text().strip()); before=load(root/'state-before.json'); after=load(root/'state-after.json'); comparison=load(root/'state-comparison.json'); restore=load(root/'restore-report.json'); evidence=load(root/'evidence-v4-report.json'); old=load(root/'nonce-replay-report.json'); new=load(root/'nonce-new-report.json'); clock=load(root/'time-gate-report.json')
    heads=(root/'alembic-heads.txt').read_text().strip().split()[0]; before_revision=before['migration_revisions'][0]; after_revision=after['migration_revisions'][0]; server=(root/'postgres-version.txt').read_text().strip()
    result='PASS' if all([a.expected_sha==a.checkout_sha,comparison['matches'],restore['completed'],restore['exit_code']==0,evidence['verified'],old['passed'],new['passed'],clock['passed'],before_revision==after_revision==heads]) else 'FAIL'
    manifest={'schema':'ola-backup-evidence/v1','backup_id':'backup_'+a.checkout_sha[:12],'source':{'repository':a.repository,'expected_commit':a.expected_sha,'checkout_commit':a.checkout_sha,'provenance_verified':a.expected_sha==a.checkout_sha},'created_at':datetime.now(timezone.utc).isoformat(),'database':{'engine':'postgresql','major_version':17,'server_version':server,'database_name':'ola_test'},'migration':{'revision_before':before_revision,'revision_after_restore':after_revision,'expected_head':heads,'matches':before_revision==after_revision==heads},'backup':{'format':'pg_dump-custom','filename':dump.name,'sha256':sha(dump),'size_bytes':dump.stat().st_size,'archive_readable':(root/'archive-list.txt').stat().st_size>0},'state_snapshot':{'before_file':'state-before.json','after_file':'state-after.json','before_sha256':before['canonical_sha256'],'after_sha256':after['canonical_sha256'],'matches':comparison['matches']},'restore':restore,'evidence_v4':evidence,'nonce_recovery':{'consumed_nonce':{'attempts':old['attempts'],'commits':old['commits'],'rejects':old['rejects'],'passed':old['passed']},'new_nonce':{'attempts':new['attempts'],'commits':new['commits'],'rejects':new['rejects'],'passed':new['passed']}},'time_gate':clock,'artifacts':{'restore_report':'restore-report.json','evidence_report':'evidence-v4-report.json','nonce_replay_report':'nonce-replay-report.json','nonce_new_report':'nonce-new-report.json','time_report':'time-gate-report.json'},'result':result}
    a.output.write_text(json.dumps(manifest,indent=2,sort_keys=True)+'\n')
    if result!='PASS': raise SystemExit(2)
if __name__=='__main__': main()
