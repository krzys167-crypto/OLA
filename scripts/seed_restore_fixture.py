#!/usr/bin/env python3
import argparse, hashlib, json
from pathlib import Path
from sqlalchemy import create_engine, text

OLD_NONCE='77777777-7777-4777-8777-777777777777'

def canonical(value): return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False)
def main():
    p=argparse.ArgumentParser(); p.add_argument('--database-url',required=True); p.add_argument('--output',required=True); a=p.parse_args()
    request={'request_id':'req-restore-fixture','agent_id':'agent-restore','tenant_id':'tenant-restore','action':{'type':'deploy','target':'restore-fixture','parameters':{}},'context':{'environment':'test'}}
    decision={'request_id':'req-restore-fixture','agent_id':'agent-restore','tenant_id':'tenant-restore','decision':'REVIEW','risk_score':84,'policy_id':'RESTORE-001','policy_version':'1.0','approval_required':True,'approval_status':'PENDING','execution_authorized':False,'request_hash':'sha256:'+hashlib.sha256(canonical(request).encode()).hexdigest(),'evidence_id':'ev-restore-0','evidence_tip_hash':'1'*64}
    evidence={'schema':'ola-evidence/v0.2','evidence_id':'ev-restore-0','event_type':'DECISION','request_id':'req-restore-fixture','tenant_id':'tenant-restore','sequence':0,'prev_hash':'0'*64,'record_hash':'1'*64}
    rows=[('requests',request['request_id'],request),('decisions',decision['request_id'],decision),('evidence',evidence['evidence_id'],evidence),('executions','exe-restore-fixture',{'request_id':'req-restore-fixture','status':'SUCCESS','execution_id':'exe-restore-fixture'})]
    engine=create_engine(a.database_url,pool_pre_ping=True)
    with engine.begin() as c:
        for namespace,key,value in rows:
            c.execute(text('INSERT INTO ola_firewall_state(namespace,item_key,value_json) VALUES (:n,:k,:v) ON CONFLICT(namespace,item_key) DO UPDATE SET value_json=EXCLUDED.value_json'),{'n':namespace,'k':key,'v':canonical(value)})
        c.execute(text('INSERT INTO ola_firewall_consumed_nonce(nonce) VALUES (:n) ON CONFLICT DO NOTHING'),{'n':OLD_NONCE})
    engine.dispose(); Path(a.output).write_text(json.dumps({'request_id':request['request_id'],'tenant_id':request['tenant_id'],'consumed_nonce':OLD_NONCE,'result':'PASS'},indent=2)+'\n')
if __name__=='__main__': main()
