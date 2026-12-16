import hashlib
import json
import multiprocessing as mp
import os
import tempfile
import time
import unittest
from pathlib import Path

from experiments.hr_narration_execution_v1.dispatch_control import AtomicDispatchControl, AdmissionError
from experiments.hr_narration_execution_v1.expansion_v1_runner import validate_inputs, validate_fresh_metadata, validate_approval


def _manifest(n, reserve=0.001, model='test/model'):
    rows=[]
    for i in range(n):
        req={'model':model,'messages':[{'role':'user','content':f'cell-{i}'}],'max_tokens':8}
        digest=hashlib.sha256(json.dumps(req,sort_keys=True,ensure_ascii=False).encode()).hexdigest()
        rows.append({'request_hash':digest,'model':model,'request':req,'reserve_usd':reserve,'metadata':{'cell':i}})
    total=round(n*reserve,9)
    return rows,total


def _worker_submit(db, row, cap, q, delay=0.02):
    control=AtomicDispatchControl(db, cap)
    def send(_request):
        q.put('sent'); time.sleep(delay)
        return {'choices':[],'usage':{'cost':0},'_openrouter_metadata':{'status_code':200}}
    result=control.submit_once(row['request_hash'],row['model'],row['reserve_usd'],row['request'],send)
    q.put(('result',result[0],result[1]))


def _worker_crash(db, row, cap, after_submit, q):
    control=AtomicDispatchControl(db,cap)
    ok,state=control.claim(row['request_hash'],row['model'],row['reserve_usd'])
    if ok and after_submit: control.begin_submission(row['request_hash'])
    q.put((ok,state))


def _worker_queued_submit(db, row, cap, q, active, peak):
    control=AtomicDispatchControl(db,cap); deadline=time.monotonic()+8
    while time.monotonic()<deadline:
        def send(_request):
            with active.get_lock():
                active.value += 1
                peak.value=max(peak.value,active.value)
            q.put(('start',row['request_hash'],time.monotonic()))
            time.sleep(.12)
            with active.get_lock(): active.value -= 1
            return {'choices':[],'usage':{'cost':0},'_openrouter_metadata':{'status_code':200}}
        try:
            result=control.submit_once(row['request_hash'],row['model'],row['reserve_usd'],row['request'],send)
            if result[0]:
                q.put(('done',row['request_hash'],time.monotonic())); return
            if result[1] in {'completed'}: return
            if result[1] in {'uncertain','submitting'}: time.sleep(.03); continue
            raise AssertionError(result)
        except AdmissionError as exc:
            if str(exc) not in {'global in-flight slot occupied','global pacing interval not elapsed'}: raise
            time.sleep(.02)
    q.put(('timeout',row['request_hash'],time.monotonic()))


class ExpansionRunnerV2Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.db=Path(self.tmp.name)/'ledger.sqlite3'
        self.ctx=mp.get_context('fork')

    def tearDown(self): self.tmp.cleanup()

    def _bound(self,n=2,reserve=.001,actual_cap=None,min_spacing=0):
        rows,total=_manifest(n,reserve)
        model_caps={'test/model':total}
        ctl=AtomicDispatchControl(self.db,total,manifest_sha256='a'*64,manifest_requests=rows,
            max_requests=n,reservation_cap_usd=total,actual_spend_cap_usd=actual_cap or total,
            per_model_reservation_caps=model_caps,per_model_actual_spend_caps={'test/model':actual_cap or total},
            max_in_flight=1,minimum_seconds_between_requests=min_spacing)
        return ctl,rows,total

    def test_frozen_expansion_inputs_validate(self):
        result=validate_inputs()
        self.assertEqual((result['contexts'],result['labeled_rows'],result['unique_requests']),(28,1120,784))

    def test_exact_manifest_binding_and_count_configuration(self):
        ctl,rows,total=self._bound()
        snap=ctl.snapshot()
        self.assertEqual(snap['manifest_sha256'],'a'*64); self.assertEqual(snap['manifest_request_limit'],2)

    def test_unknown_hash_rejected_before_transport(self):
        ctl,rows,total=self._bound(); called=[]
        ok,state,_=ctl.submit_once('f'*64,'test/model',.001,{},lambda x:called.append(x))
        self.assertFalse(ok); self.assertEqual(state,'unknown_manifest_request'); self.assertEqual(called,[])

    def test_frozen_body_modification_rejected_before_transport(self):
        ctl,rows,total=self._bound(); called=[]; changed=dict(rows[0]['request']); changed['max_tokens']=999
        ok,state,_=ctl.submit_once(rows[0]['request_hash'],'test/model',.001,changed,lambda x:called.append(x))
        self.assertFalse(ok); self.assertEqual(state,'manifest_request_body_mismatch'); self.assertFalse(called)

    def test_two_simultaneous_runners_submit_shared_hash_once(self):
        ctl,rows,total=self._bound(1); q=self.ctx.Queue()
        ps=[self.ctx.Process(target=_worker_submit,args=(str(self.db),rows[0],total,q)) for _ in range(2)]
        for p in ps:p.start()
        for p in ps:p.join(10); self.assertEqual(p.exitcode,0)
        vals=[q.get(timeout=2) for _ in range(3)]
        self.assertEqual(sum(v=='sent' for v in vals),1)
        self.assertEqual(ctl.snapshot()['submission_count'],1)

    def test_two_processes_obey_global_single_flight_and_spacing(self):
        ctl,rows,total=self._bound(2,min_spacing=1); q=self.ctx.Queue(); active=self.ctx.Value('i',0); peak=self.ctx.Value('i',0)
        ps=[self.ctx.Process(target=_worker_queued_submit,args=(str(self.db),rows[i],total,q,active,peak)) for i in range(2)]
        for p in ps:p.start()
        for p in ps:p.join(10); self.assertEqual(p.exitcode,0)
        records=[q.get(timeout=2) for _ in range(4)]
        starts=sorted(x[2] for x in records if x[0]=='start')
        self.assertEqual(len(starts),2,records); self.assertEqual(peak.value,1)
        self.assertGreaterEqual(starts[1]-starts[0],.95)
        self.assertEqual(ctl.snapshot()['submission_count'],2)

    def test_attempt_785_is_rejected_and_sqlite_count_stays_784(self):
        ctl,rows,total=self._bound(784,reserve=.000001)
        for row in rows:
            ok,state,_=ctl.submit_once(row['request_hash'],row['model'],row['reserve_usd'],row['request'],
                lambda _r:{'choices':[],'usage':{'cost':0}})
            self.assertTrue(ok,state)
        extra={'request_hash':'e'*64,'model':'test/model','request':{'model':'test/model'},'reserve_usd':.000001}
        ok,state,_=ctl.submit_once(extra['request_hash'],extra['model'],extra['reserve_usd'],extra['request'],lambda _r:self.fail('sent 785th'))
        self.assertFalse(ok); self.assertEqual(state,'unknown_manifest_request')
        self.assertEqual(ctl.snapshot()['submission_count'],784)

    def test_direct_sql_request_insert_cannot_bypass_allowlist_or_count(self):
        ctl,rows,total=self._bound()
        c=ctl._connect()
        with self.assertRaises(Exception):
            c.execute("INSERT INTO requests(request_hash,model,reservation_nano_usd,status,owner_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
                      ('f'*64,'test/model',1000000,'CLAIMED','{}',time.time(),time.time()))
        c.close()

    def test_manifest_replacement_detected_by_digest(self):
        from experiments.hr_narration_execution_v1.expansion_v1_runner import PACKAGE, MANIFEST_SHA256
        with tempfile.TemporaryDirectory() as td:
            target=Path(td)/'FINAL_EXECUTION_MANIFEST.json'
            obj=json.loads((PACKAGE/'FINAL_EXECUTION_MANIFEST.json').read_text()); obj['maximum_http_submissions']=785
            target.write_text(json.dumps(obj))
            with self.assertRaisesRegex(ValueError,'manifest digest mismatch'):
                validate_inputs(package_dir=Path(td),expected_manifest_sha=MANIFEST_SHA256)

    def test_resume_skips_completed_hash_without_second_send(self):
        ctl,rows,total=self._bound(1); calls=[]
        transport=lambda _r:(calls.append(1) or {'choices':[],'usage':{'cost':0}})
        self.assertTrue(ctl.submit_once(rows[0]['request_hash'],'test/model',.001,rows[0]['request'],transport)[0])
        self.assertEqual(ctl.submit_once(rows[0]['request_hash'],'test/model',.001,rows[0]['request'],transport)[1],'completed')
        self.assertEqual(len(calls),1)

    def test_resume_after_uncertain_submission_never_resends(self):
        ctl,rows,total=self._bound(1); ctl.claim(rows[0]['request_hash'],'test/model',.001); ctl.begin_submission(rows[0]['request_hash']); ctl.uncertain(rows[0]['request_hash'],'mock')
        calls=[]; ok,state,_=ctl.submit_once(rows[0]['request_hash'],'test/model',.001,rows[0]['request'],lambda x:calls.append(x))
        self.assertFalse(ok); self.assertEqual(state,'uncertain'); self.assertFalse(calls)

    def test_crash_immediately_before_submission_recovers_claim(self):
        _,rows,total=self._bound(1); q=self.ctx.Queue(); p=self.ctx.Process(target=_worker_crash,args=(str(self.db),rows[0],total,False,q));p.start();p.join(10);self.assertEqual(p.exitcode,0);q.get()
        ctl=AtomicDispatchControl(self.db,total); calls=[]
        ok,state,_=ctl.submit_once(rows[0]['request_hash'],'test/model',.001,rows[0]['request'],lambda _r:(calls.append(1) or {'choices':[],'usage':{'cost':0}}))
        self.assertTrue(ok,state);self.assertEqual(len(calls),1)

    def test_crash_immediately_after_submission_is_uncertain(self):
        _,rows,total=self._bound(1); q=self.ctx.Queue(); p=self.ctx.Process(target=_worker_crash,args=(str(self.db),rows[0],total,True,q));p.start();p.join(10);self.assertEqual(p.exitcode,0);q.get()
        ctl=AtomicDispatchControl(self.db,total);self.assertEqual(ctl.claim(rows[0]['request_hash'],'test/model',.001),(False,'uncertain'))

    def test_reservation_ceiling_enforced_inside_sqlite_claim(self):
        rows,total=_manifest(2,.006); cap=.01
        ctl=AtomicDispatchControl(self.db,cap,manifest_sha256='b'*64,manifest_requests=rows,max_requests=2,reservation_cap_usd=cap,actual_spend_cap_usd=cap,per_model_reservation_caps={'test/model':cap},per_model_actual_spend_caps={'test/model':cap},max_in_flight=1,minimum_seconds_between_requests=0)
        self.assertTrue(ctl.claim(rows[0]['request_hash'],'test/model',.006)[0])
        self.assertEqual(ctl.claim(rows[1]['request_hash'],'test/model',.006),(False,'budget_exceeded'))

    def test_actual_spend_ceiling_admission_is_independent(self):
        rows,total=_manifest(2,.003); reservation_cap=.01; actual_cap=.005
        ctl=AtomicDispatchControl(self.db,reservation_cap,manifest_sha256='c'*64,manifest_requests=rows,max_requests=2,reservation_cap_usd=reservation_cap,actual_spend_cap_usd=actual_cap,per_model_reservation_caps={'test/model':reservation_cap},per_model_actual_spend_caps={'test/model':actual_cap},max_in_flight=1,minimum_seconds_between_requests=0)
        self.assertTrue(ctl.claim(rows[0]['request_hash'],'test/model',.003)[0])
        self.assertEqual(ctl.claim(rows[1]['request_hash'],'test/model',.003),(False,'actual_spend_reservation_exceeded'))

    def test_actual_spend_ceiling_rechecked_at_submission_boundary(self):
        rows,total=_manifest(2,.003); reservation_cap=.01; actual_cap=.01
        ctl=AtomicDispatchControl(self.db,reservation_cap,manifest_sha256='c'*64,manifest_requests=rows,max_requests=2,reservation_cap_usd=reservation_cap,actual_spend_cap_usd=actual_cap,per_model_reservation_caps={'test/model':reservation_cap},per_model_actual_spend_caps={'test/model':actual_cap},max_in_flight=1,minimum_seconds_between_requests=0)
        self.assertTrue(ctl.claim(rows[0]['request_hash'],'test/model',.003)[0])
        self.assertTrue(ctl.claim(rows[1]['request_hash'],'test/model',.003)[0])
        ctl.begin_submission(rows[0]['request_hash'])
        ctl.completed(rows[0]['request_hash'],http_status=200,actual_cost_usd=.008)
        with self.assertRaisesRegex(AdmissionError,'actual-spend ceiling'):
            ctl.begin_submission(rows[1]['request_hash'])

    def test_wrong_cap_or_manifest_cannot_reopen_bound_ledger(self):
        ctl,rows,total=self._bound()
        with self.assertRaises(Exception):
            AtomicDispatchControl(self.db,total+.1,manifest_sha256='a'*64,manifest_requests=rows,max_requests=2,reservation_cap_usd=total+.1,actual_spend_cap_usd=total+.1,per_model_reservation_caps={'test/model':total+.1},per_model_actual_spend_caps={'test/model':total+.1},max_in_flight=1,minimum_seconds_between_requests=0)
        with self.assertRaises(Exception):
            AtomicDispatchControl(self.db,total,manifest_sha256='d'*64,manifest_requests=rows,max_requests=2,reservation_cap_usd=total,actual_spend_cap_usd=total,per_model_reservation_caps={'test/model':total},per_model_actual_spend_caps={'test/model':total},max_in_flight=1,minimum_seconds_between_requests=0)

    def test_fresh_metadata_rejects_missing_or_stale_timestamp(self):
        import datetime as dt
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/'metadata.json'; path.write_text(json.dumps({'provider':'OpenRouter','ready':True,'inference_calls':0}))
            with self.assertRaisesRegex(ValueError,'no capture timestamp'):
                validate_fresh_metadata(path,{'metadata_max_age_seconds':900})

    def test_missing_or_unapproved_digest_bound_approval_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/'approval.json'; path.write_text(json.dumps({'approved':False})); metadata=Path(td)/'metadata.json'; metadata.write_text('{}')
            with self.assertRaisesRegex(ValueError,'approval mismatch: approved'):
                validate_approval(path,Path(__import__('experiments.hr_narration_execution_v1.expansion_v1_runner',fromlist=['__file__']).__file__),metadata)


if __name__=='__main__': unittest.main()
