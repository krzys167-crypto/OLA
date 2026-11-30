import json, os, statistics, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
import pytest
from app.agent_firewall import AuthorizeRequest
from app.agent_firewall_signed import SignedDecisionRecord
from app.firewall_state_sqlalchemy import SqlAlchemyFirewallStore
URL=os.getenv('OLA_AGENT_FIREWALL_POSTGRES_TEST_URL'); WORKERS=int(os.getenv('OLA_NONCE_LOAD_WORKERS','32')); REPORT=Path(os.getenv('OLA_NONCE_METRICS_PATH','nonce-new-report.json'))
pytestmark=pytest.mark.skipif(not URL,reason='PostgreSQL URL not configured')
def percentile(values,p):
    ordered=sorted(values); return ordered[min(len(ordered)-1,round((len(ordered)-1)*p))]
def test_postgres_new_nonce_exactly_one_commit():
    store=SqlAlchemyFirewallStore(URL,request_factory=AuthorizeRequest.model_validate,decision_factory=SignedDecisionRecord.model_validate)
    pending=SignedDecisionRecord(request_id='req-pg-load',agent_id='agent-pg',tenant_id='tenant-pg',decision='REVIEW',risk_score=84,policy_id='PG-001',policy_version='1.0',approval_required=True,approval_status='PENDING',execution_authorized=False,request_hash='sha256:'+'a'*64,evidence_id='ev-before',evidence_tip_hash='b'*64)
    store.decisions[pending.request_id]=pending; nonce='88888888-8888-4888-8888-888888888888'; barrier=Barrier(WORKERS)
    def attempt(index):
        approved=pending.model_copy(update={'approval_status':'APPROVED','execution_authorized':True,'evidence_id':f'ev-pg-{index}','evidence_tip_hash':f'{index+1:064x}'})
        barrier.wait(); started=time.perf_counter()
        try: store.commit_approval_atomic(request_id=pending.request_id,decision=approved,evidence_id=f'ev-pg-{index}',evidence={'evidence_id':f'ev-pg-{index}','request_id':pending.request_id,'tenant_id':'tenant-pg','record_hash':f'{index+1:064x}'},nonce=nonce); status='committed'
        except ValueError: status='rejected'
        except Exception as exc: status='unexpected:'+type(exc).__name__
        return status,(time.perf_counter()-started)*1000
    start=time.perf_counter()
    with ThreadPoolExecutor(max_workers=WORKERS) as pool: results=list(pool.map(attempt,range(WORKERS)))
    duration=(time.perf_counter()-start)*1000; statuses=[r[0] for r in results]; lat=[r[1] for r in results]
    report={'database':'postgresql','attempts':WORKERS,'commits':statuses.count('committed'),'rejects':statuses.count('rejected'),'unexpected_errors':sum(s.startswith('unexpected:') for s in statuses),'duration_ms':round(duration,3),'latency_ms':{'mean':round(statistics.fmean(lat),3),'p50':round(percentile(lat,.5),3),'p95':round(percentile(lat,.95),3),'p99':round(percentile(lat,.99),3)},'passed':statuses.count('committed')==1 and statuses.count('rejected')==WORKERS-1 and not any(s.startswith('unexpected:') for s in statuses)}
    REPORT.parent.mkdir(parents=True,exist_ok=True); REPORT.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n'); assert report['passed'],report; store.engine.dispose()
