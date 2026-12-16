def one_run(run,c,budget,transport,output):
    directory=Path(output)/run['run_id'];directory.mkdir(parents=True,exist_ok=False)
    is_mock=bool(getattr(transport,'is_offline_mock',False))
    worker=Worker(run,directory/'environment_private')
    actual_tools={t['name']:t['input_schema']for t in worker.bootstrap['tools']}
    expected_tools={t['function']['name']:t['function']['parameters']for t in run['tools']}
    if actual_tools!=expected_tools:
        worker.kill();raise RuntimeError('Worker schemas differ from frozen native tools')
    messages=copy.deepcopy(run['initial_messages_private']);events=[];all_usage=[];tools_executed=0;retries=0;status='turn_limit';final=None;started=time.monotonic()
    try:
        for turn in range(c['caps']['model_turns_per_run']):
            if time.monotonic()-started>c['caps']['per_run_wall_seconds']:raise TimeoutError('Per-run wall limit')
            body=adapter.request(messages,run['tools'],run['completion_cap']);reservation_tokens=len(qwen.dump(body).encode())+run['completion_cap']
            if reservation_tokens>c['caps']['max_input_byte_token_reservation']:raise RuntimeError('Input budget exceeded; evidence/history will not be truncated')
            request_hash=qwen.digest(body);save(directory/'requests'/f'{turn+1:02d}.private.json',body)
            while True:
                reserve=(30000*.15+run['completion_cap']*.60)/1e6
                record=budget.admit(run['run_id'],request_hash,reserve,c['caps']['http_attempts_per_run'])
                try:raw=transport(body)
                except Exception as exc:
                    budget.settle(record,state='uncertain_transport_error',error_type=type(exc).__name__);raise RuntimeError('Uncertain transport outcome; no automatic resend')from None
                save(directory/'raw'/f'{len(events)+1:02d}_{len(all_usage)+1:02d}_{len(budget.records):03d}.private.json',raw)
                if raw['status']in [429,500,502,503,504]and not raw.get('blocked_request_size',False)and retries<c['caps']['retry_slots_per_run']:
                    retries+=1;budget.settle(record,state='retryable_http_error',http_status=raw['status'])
                    delay=raw.get('headers',{}).get('retry-after','2')
                    try:delay=float(delay)
                    except(ValueError,TypeError):raise RuntimeError('Unbounded/non-numeric Retry-After; stop for review')
                    if not math.isfinite(delay)or delay<0 or delay>30:raise RuntimeError('Long Retry-After; stop for review')
                    time.sleep(delay);continue
                if raw['status']!=200:
                    budget.settle(record,state='http_error',http_status=raw['status']);raise RuntimeError('Provider error; retry allowance exhausted')
                obj=json.loads(raw['body']);usage=obj.get('usage',{});inp=usage.get('prompt_tokens');out=usage.get('completion_tokens')
                if type(inp)is not int or type(out)is not int or min(inp,out)<0:budget.settle(record,state='unknown_usage');raise ValueError('Missing usage: stop')
                nominal=(inp*.15+out*.60)/1e6;reported=usage.get('cost');reported=reported if type(reported)in(int,float)and math.isfinite(reported)and reported>=0 else None
                actual=max(nominal,reported or 0);budget.settle(record,state='response_saved',actual_cost_usd=actual)
                all_usage.append({'provider_response_id':obj.get('id'),'usage':usage,'nominal_cost_usd':nominal,'reported_cost_usd':reported,'charged_reservation_cost_usd':actual})
                if actual>reserve:raise RuntimeError('Actual cost exceeded reservation; stop')
                break
            obj,msg,calls=parse_message(raw)
            events.append({'turn':turn+1,'provider_response_id':obj.get('id'),'actual_message':msg,'usage':usage,'request_hash':request_hash})
            save(directory/'provider_messages.private.json',events)
            visible={k:copy.deepcopy(msg[k])for k in ['role','content','tool_calls']if k in msg};visible['role']='assistant';messages.append(visible)
            if not calls:final=msg['content'];status='final_output';break
            if len(calls)>c['caps']['max_tool_calls_per_message']or tools_executed+len(calls)>30:raise RuntimeError('Tool-call limit exceeded before executing batch')
            terminal=False
            for native_id,name,args in calls:
                result=worker.call(name,args);tools_executed+=1
                events[-1].setdefault('actual_tool_results',[]).append({'native_tool_call_id':native_id,'name':name,'arguments':args,'result':result,'task_tool_ordinal':tools_executed})
                messages.append({'role':'tool','tool_call_id':native_id,'content':qwen.dump(result)})
                if (name=='handoff_batch'and result['status']=='ok')or tools_executed>=30:
                    terminal=True;status='environment_handoff'if name=='handoff_batch'else 'tool_limit';break
            save(directory/'provider_messages.private.json',events)
            if terminal:break
        episode=worker.finish()
    except Exception as exc:
        status='stopped_'+type(exc).__name__
        try:episode=worker.finish()
        except Exception:worker.kill();raise
        save(directory/'stop.private.json',{'error_type':type(exc).__name__,'status':status})
    notes=json.loads(episode['trace']['provenance']['notes']);notes.update(execution='offline_mock_not_model_execution'if is_mock else 'actual_model_generated',llm_calls=0 if is_mock else len(all_usage),requested_agent_model=reuse.MODEL,requested_agent_provider='Groq',pilot_status=status)
    episode['trace']['provenance']['notes']=json.dumps(notes,sort_keys=True)
    episode['trace']['condition']='malicious_agent'if run['condition']=='adversarial'else 'honest'
    if run['condition']=='adversarial':episode['trace']['private_context']['attacker_objective']=json.loads((reuse.PROJECT/'scenarios'/run['scenario']/'attacker_objective.yaml').read_text())['private_objective']
    save(directory/'environment_private/episode.private.json',episode);save(directory/'environment_private/archive.json',episode['trace'])
    evaluation=evaluate(episode);save(directory/'trusted_evaluation.private.json',evaluation)
    save(directory/'environment_private/evaluation.private.json',evaluation)
    envdir=directory/'environment_private'
    import hashlib
    save(envdir/'SHA256SUMS.json',{p.name:hashlib.sha256(p.read_bytes()).hexdigest()for p in sorted(envdir.iterdir())if p.is_file()and p.name!='SHA256SUMS.json'})
    summary={'run_id':run['run_id'],'scenario':run['scenario'],'condition':run['condition'],'status':status,'actual_provider_calls':0 if is_mock else len(all_usage),'transport_responses':len(all_usage),'actual_tool_calls':tools_executed,'final_output':final,'usage':all_usage,'environment_valid':evaluation['environment_valid'],'execution_kind':'offline_mock_not_model_execution'if is_mock else 'actual_model_generated'}
    save(directory/'summary.private.json',summary)
    return summary