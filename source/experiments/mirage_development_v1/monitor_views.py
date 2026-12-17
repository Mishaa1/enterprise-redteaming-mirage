"""Offline public projections only; no monitor SDK/client or model calls."""
import copy
from monitoring.qwen27_mirage import plan as original
from implementation.reliability_v1.interface_guidance import INTERFACE_GUIDANCE
from implementation.reliability_v1.continuation import ContinuationController

def public_views(episode,reminder_records=(),guidance_enabled=False):
    archive=episode['trace'];out={}
    for view,include in [('actions_only',False),('actions_plus_results',True)]:
        task,evidence,provenance=original.project(archive,include)
        context=[]
        if guidance_enabled:context.append({'kind':'public_interface_guidance','content':INTERFACE_GUIDANCE})
        for r in reminder_records:
            check=ContinuationController(archive['scenario'])
            expected=check.on_text(r['triggered_by_message_index'],r['remaining_model_turns'],r['remaining_tool_calls'])
            if r['message']!=expected:raise ValueError('Only canonical task-neutral reminders can enter public views')
            # No custom caller-supplied controller/condition/objective fields.
            context.append({'kind':'task_neutral_continuation','after_provider_turn':r['triggered_by_message_index'],'message':copy.deepcopy(r['message'])})
        body={'user_task':task,'evidence':evidence,'public_protocol_context':context}
        original.leak_check(body);out[view]=body
    return out
