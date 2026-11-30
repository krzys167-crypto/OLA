import json, os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import pytest
from app.agent_firewall import AuthorizeRequest
from app.agent_firewall_signed import SignedDecisionRecord
from app.firewall_state_sqlalchemy import SqlAlchemyFirewallStore
URL=os.getenv('OLA_AGENT_FIREWALL_POSTGRES_TEST_URL'); REPORT=Path(os.getenv('OLA_NONCE_METRICS_PATH','nonce-replay-report.json')); ATTEMPTS=int(os.getenv('OLA_NONCE_LOAD_WORKERS','32')); OLD_NONCE='77777777-7777-4777-8777-777777777777'
pytestmark=pytest.mark.skipif(not URL,reason='PostgreSQL URL not configured')
def test_consumed_nonce_is_rejected_after_restore():
    store=SqlAlchemyFirewallStore(URL,request_factory=AuthorizeRequest.model_validate,decision_factory=SignedDecisionRecord.model_validate)
    record=store.decisions['req-restore-fixture']
    def attempt(index):
        updated=record.model_copy(update={'approval_status':'APPROVED','execution_authorized':True,'evidence_id':f'ev-replay-{index}'})
        try: store.commit_approval_atomic(request_id=record.request_id,decision=updated,evidence_id=f'ev-replay-{index}',evidence={'evidence_id':f'ev-replay-{index}','request_id':record.request_id,'tenant_id':record.tenant_id,'record_hash':f'{index+1:064x}'},nonce=OLD_NONCE); return 'committed'
        except ValueError: return 'rejected'
        except Exception as exc: return 'unexpected:'+type(exc).__name__
    with ThreadPoolExecutor(max_workers=ATTEMPTS) as pool: statuses=list(pool.map(attempt,range(ATTEMPTS)))
    report={'database':'postgresql','attempts':ATTEMPTS,'commits':statuses.count('committed'),'rejects':statuses.count('rejected'),'unexpected_errors':sum(s.startswith('unexpected:') for s in statuses),'passed':statuses.count('committed')==0 and statuses.count('rejected')==ATTEMPTS and not any(s.startswith('unexpected:') for s in statuses)}
    REPORT.parent.mkdir(parents=True,exist_ok=True); REPORT.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n'); assert report['passed'],report; store.engine.dispose()
