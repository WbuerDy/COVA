"""Compiler/source-bound structural observations, never vulnerability verdicts."""
from collections import Counter
from .context import Context
from .flow import Flow
from . import calls, cei, environment, arithmetic


def structure_blind_spots(index, file_path, graph):
    """Return exact feature records, pending BS1..BS4 hits and explicit refusals.

    This API does not mutate the graph or existing opaque inventories. Provenance
    is additive and does not change established graph-edge semantics.
    """
    ctx=Context(index,file_path,graph)
    provenance={}
    if not ctx.valid:
        return dict(features=[],hits=[],refusals=[dict(status='unknown',reasons=['source_or_graph_identity_unverified'])],source_inputs={},refusal_counts={'source_or_graph_identity_unverified':1})
    for _,scope in sorted(ctx.scopes.items()):
        flow=Flow(ctx,scope) if scope['complete'] else None
        if flow and flow.uncertainties:
            scope=dict(scope,complete=False,reasons=sorted(set(scope['reasons']) | flow.uncertainties))
        for rule in (calls,cei,environment,arithmetic): rule.detect(ctx,scope,flow)
        if flow and scope['complete']:
            for aid,tokens in sorted(flow.values.items()):
                node=ctx.node_id(ctx.view.raw[aid])
                inputs=[flow.witness('external_input_dataflow',key,path) for key,path in sorted(tokens.items()) if key[0]=='input']
                if node and inputs: provenance[node]=inputs
    unique={str(row):row for row in ctx.refusals}
    return dict(features=sorted(ctx.features.values(),key=lambda f:(f['start'],f['end'],f['id'])),
        hits=sorted(ctx.hits,key=lambda h:(h['rule_id'],h['sink_id'],h['feature_id'])),
        refusals=[unique[k] for k in sorted(unique)],source_inputs=provenance,
        refusal_counts=dict(sorted(Counter(reason for row in unique.values() for reason in row['reasons']).items())))
