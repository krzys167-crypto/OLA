#!/usr/bin/env python3
from __future__ import annotations
import argparse, hashlib, json
from datetime import datetime, timezone
from pathlib import Path
from sqlalchemy import create_engine, text

def write(path, value): Path(path).write_text(json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False)+'\n', encoding='utf-8')
def digest(value): return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',',':'), ensure_ascii=False).encode()).hexdigest()
def capture(url):
    engine=create_engine(url,pool_pre_ping=True)
    with engine.connect() as c:
        rows=c.execute(text('SELECT namespace,item_key,value_json FROM ola_firewall_state ORDER BY namespace,item_key')).mappings().all()
        nonces=c.execute(text('SELECT nonce FROM ola_firewall_consumed_nonce ORDER BY nonce')).scalars().all()
        revisions=c.execute(text('SELECT version_num FROM alembic_version ORDER BY version_num')).scalars().all()
    engine.dispose()
    state={'schema':'ola-firewall-state/v1','migration_revisions':list(revisions),'state':[{'namespace':r['namespace'],'item_key':r['item_key'],'value':json.loads(r['value_json'])} for r in rows],'consumed_nonces':list(nonces)}
    state['canonical_sha256']=digest(state); return state

def export_evidence(state):
    records=[r['value'] for r in state['state'] if r['namespace']=='evidence']
    records.sort(key=lambda r:(r.get('tenant_id',''),r.get('request_id',''),r.get('sequence',-1),r.get('evidence_id','')))
    return {'schema':'ola-evidence-export/v1','records':records,'canonical_sha256':digest(records)}
def evidence_report(before,after):
    same=before['canonical_sha256']==after['canonical_sha256']; valid=True; errors=[]; groups={}
    for r in after['records']: groups.setdefault((r.get('tenant_id'),r.get('request_id')),[]).append(r)
    for key,records in groups.items():
        records.sort(key=lambda r:r.get('sequence',-1)); prev='0'*64
        for index,r in enumerate(records):
            if r.get('sequence')!=index: valid=False; errors.append(f'{key}: sequence mismatch at {index}')
            if r.get('prev_hash')!=prev: valid=False; errors.append(f'{key}: prev_hash mismatch at {index}')
            value=r.get('record_hash')
            if not isinstance(value,str) or len(value)!=64: valid=False; errors.append(f'{key}: invalid record_hash at {index}')
            prev=value or prev
    return {'verified':same and valid,'tenant_binding_valid':all(r.get('tenant_id') for r in after['records']),'sequence_valid':valid,'previous_hash_valid':valid,'record_hash_valid':valid,'tip_matches':same,'errors':errors}
def clock_report(url,maximum):
    engine=create_engine(url,pool_pre_ping=True); start=datetime.now(timezone.utc)
    with engine.connect() as c: database=c.execute(text('SELECT CURRENT_TIMESTAMP')).scalar_one()
    end=datetime.now(timezone.utc); engine.dispose(); runtime=start+(end-start)/2
    if database.tzinfo is None: database=database.replace(tzinfo=timezone.utc)
    delta=abs((database-runtime).total_seconds()*1000)
    return {'database_utc':database.astimezone(timezone.utc).isoformat(),'runtime_utc':runtime.isoformat(),'absolute_delta_ms':round(delta,3),'maximum_delta_ms':maximum,'passed':delta<=maximum}
def main():
    parser=argparse.ArgumentParser(); subs=parser.add_subparsers(dest='command',required=True)
    p=subs.add_parser('capture'); p.add_argument('--database-url',required=True); p.add_argument('--output',required=True)
    p=subs.add_parser('evidence'); p.add_argument('--state',required=True); p.add_argument('--output',required=True)
    p=subs.add_parser('compare'); p.add_argument('before'); p.add_argument('after'); p.add_argument('--report',required=True)
    p=subs.add_parser('verify-evidence'); p.add_argument('--before',required=True); p.add_argument('--after',required=True); p.add_argument('--report',required=True)
    p=subs.add_parser('time'); p.add_argument('--database-url',required=True); p.add_argument('--max-delta-ms',type=float,default=500); p.add_argument('--report',required=True)
    args=parser.parse_args()
    if args.command=='capture': write(args.output,capture(args.database_url))
    elif args.command=='evidence': write(args.output,export_evidence(json.loads(Path(args.state).read_text())))
    elif args.command=='compare':
        before=json.loads(Path(args.before).read_text()); after=json.loads(Path(args.after).read_text()); report={'matches':before['canonical_sha256']==after['canonical_sha256'],'before_sha256':before['canonical_sha256'],'after_sha256':after['canonical_sha256']}; write(args.report,report); assert report['matches'],report
    elif args.command=='verify-evidence':
        report=evidence_report(json.loads(Path(args.before).read_text()),json.loads(Path(args.after).read_text())); write(args.report,report); assert report['verified'],report
    elif args.command=='time':
        report=clock_report(args.database_url,args.max_delta_ms); write(args.report,report); assert report['passed'],report
if __name__=='__main__': main()
