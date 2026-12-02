"""Independent source-bound candidate audits and delayed annotation evaluation.

Neural geometry comes only from actual operation AST nodes. A function/context
selection earns no precise core coverage. No augmented full slice is claimed.
"""
from collections import Counter
import copy
import json
from pathlib import Path

from contract_evidence.runtime.neural_anchor_inference import file_sha256
from .alignment_validation import _structure,_trusted_files,_annotation,_contains_tokens
from contract_evidence.source.evidence_slices import EvidenceSliceValidator

COARSE={'SourceUnit','ContractDefinition','FunctionDefinition','ModifierDefinition','Block','UncheckedBlock','VariableDeclaration','ParameterList'}
EXPRESSIONS={'Assignment','BinaryOperation','UnaryOperation','FunctionCall','FunctionCallOptions','MemberAccess','IndexAccess','IndexRangeAccess','Conditional','TupleExpression','NewExpression','Identifier','Literal','ElementaryTypeNameExpression'}

def _operation(node):
    kind=node.get('kind')
    return (not node.get('context_only') and kind not in COARSE and
            (kind in EXPRESSIONS or kind in {'Return','Throw','InlineAssembly'} or str(kind).endswith('Statement')))

def pool_counts(pool):
    entries=pool.get('entries',[]);sites=set();hypotheses=set();sinks=set();new_sites=set();context=set()
    for entry in entries:
        anchors=entry.get('native_anchors',[])+entry.get('neural_anchors',[])
        for node in anchors:
            key=(node.get('file'),node.get('snapshot_id'),node.get('ast_node_id',node.get('ast_id')),node.get('start'),node.get('end'))
            if _operation(node):
                sites.add(key)
                if node in entry.get('neural_anchors',[]):new_sites.add(key)
                if node.get('sink_kind'):sinks.add(key)
            else:context.add(key)
        for hypothesis in entry.get('neural_hypotheses',[]):
            for node in entry.get('neural_anchors',[]):
                if node.get('signal_id')==hypothesis.get('signal_id'):
                    hypotheses.add((node.get('file'),node.get('snapshot_id'),node.get('ast_node_id',node.get('ast_id')),hypothesis.get('swc_id')))
    native_sites={(n.get('file'),n.get('snapshot_id'),n.get('ast_node_id',n.get('ast_id')),n.get('start'),n.get('end')) for e in entries for n in e.get('native_anchors',[]) if _operation(n)}
    statuses=Counter(s.get('status','unknown') for s in pool.get('signals',[]))
    return dict(entries=len(entries),native_entries=sum(e.get('native_group_id') is not None for e in entries),
        pending_entries=sum(e.get('native_group_id') is None for e in entries),unique_operation_sites=len(sites),
        unique_new_operation_sites=len(new_sites-native_sites),unique_sinks=len(sinks),unique_neural_swc_hypotheses=len(hypotheses),
        unique_context_sites=len(context),signals=len(pool.get('signals',[])),signal_statuses=dict(statuses),rejected=len(pool.get('rejected',[])))

def _native_structure_view(native, source_graphs):
    """Normalize persisted alias keys against independent source-owned aliases.

    Never repair producer values or mutate frozen native/pool snapshots. A key
    collision, noncanonical key or mismatched alias invalidates the whole map.
    """
    result=copy.deepcopy(native);invalid=[]
    for path,graph in result.get('semantic_alignment',{}).get('graphs',{}).items():
        aliases=graph.get('statement_aliases',{});expected=source_graphs.get(path,{}).get('statement_aliases',{})
        normalized={};bad=not isinstance(aliases,dict)
        if not bad:
            for key,value in aliases.items():
                if type(key) is int and key>=0:ident=key
                elif isinstance(key,str) and key.isascii() and key.isdecimal() and str(int(key))==key:ident=int(key)
                else:bad=True;break
                if ident in normalized or ident not in expected or value!=expected[ident]:
                    bad=True;break
                normalized[ident]=copy.deepcopy(value)
        if normalized!=expected:bad=True
        if bad:invalid.append(path)
        graph['statement_aliases']={} if bad else normalized
    return result,invalid


def validate_pool(record,native,pool,baseline):
    """Reconstruct source AST/graphs from original input, never producer flags."""
    validator=EvidenceSliceValidator(_trusted_files(record));issues=[]
    groups={g['id']:g for g in native.get('semantic_alignment',{}).get('groups',[])}
    baseline_entries={e['native_group_id']:e for e in baseline['entries'] if e.get('native_group_id') is not None}
    native_entries={e['native_group_id']:e for e in pool['entries'] if e.get('native_group_id') is not None}
    if len(native_entries)!=sum(e.get('native_group_id') is not None for e in pool['entries']) or set(native_entries)!=set(groups):
        issues.append('native_group_inventory_changed')
    for gid,entry in native_entries.items():
        if entry.get('native_snapshot')!=groups.get(gid):issues.append('native_snapshot_changed:'+gid)
        base=baseline_entries.get(gid,{})
        for field in ('original_classification','record_ids','categories','native_anchors','static_swc_votes'):
            if entry.get(field)!=base.get(field):issues.append('native_field_changed:'+gid+':'+field)
    original_ids={r['id'] for r in record.get('evidence',[])}
    retained={rid for e in pool['entries'] for rid in e.get('record_ids',[])}
    if original_ids-retained:issues.append('original_report_ids_missing')
    accepted={s.get('id'):s for s in pool.get('signals',[]) if s.get('proposal') is not None}
    # Native alignment uses this fixed source-bound discovery policy. Rebuild
    # it from original input ASTs; never select a policy from producer flags.
    all_graphs=validator.graphs_for({'graph_policy':'source_bound_discovery_v1'});all_nodes={nid:n for graph in all_graphs.values() for nid,n in graph.get('nodes',{}).items()};all_edges={e['id']:e for graph in all_graphs.values() for e in graph.get('edges',[])}
    ranges=[];scopes=[];native_scopes=[]
    for group in groups.values():
        for anchor in group.get('anchor_nodes',[]):
            file=validator.files.get(anchor.get('file'),{})
            function=next((d for d in file.get('index',{}).get('declarations',[]) if d.get('ast_id')==anchor.get('function_ast_id')),None)
            if function:native_scopes.append(dict(file=anchor['file'],start=function['start'],end=function['end']))
    for entry in pool['entries']:
        if entry.get('native_group_id') is None and entry.get('static_swc_votes'):issues.append('neural_static_vote')
        for anchor in entry.get('neural_anchors',[]):
            if entry.get('native_group_id') is not None and not any(w.get('signal_id')==anchor.get('signal_id') for w in entry.get('witnessed_links',[])):
                issues.append('neural_attachment_witness_missing')
            signal=accepted.get(anchor.get('signal_id'));path=anchor.get('file');source_file=validator.files.get(path,{})
            ast=next((n for n in source_file.get('index',{}).get('ast_nodes',[]) if n.get('id')==anchor.get('ast_node_id')),None)
            if (signal is None or signal.get('static_vote') is not False or signal.get('neural_signal') is not True
                or ast is None or source_file.get('snapshot_id')!=anchor.get('snapshot_id')
                or (ast.get('start'),ast.get('end'),ast.get('kind'))!=(anchor.get('start'),anchor.get('end'),anchor.get('kind'))):
                issues.append('neural_anchor_source_binding_invalid');continue
            binding=signal.get('binding',{})
            if any(binding.get(k)!=anchor.get(k) for k in ('file','snapshot_id','start','end','kind','function_ast_id','graph_node_id')):
                issues.append('neural_anchor_signal_binding_invalid');continue
            graph_node=all_nodes.get(anchor.get('graph_node_id'))
            if anchor.get('graph_node_id') is not None and (graph_node is None or any(graph_node.get(k)!=anchor.get(k) for k in ('file','snapshot_id','start','end','kind','function_ast_id')) or graph_node.get('ast_id')!=anchor.get('ast_node_id')):
                issues.append('neural_anchor_graph_binding_invalid');continue
            if anchor.get('sink_kind')!=(graph_node or {}).get('sink_kind'):
                issues.append('neural_anchor_sink_kind_invalid');continue
            function=next((d for d in source_file['index'].get('declarations',[]) if d.get('ast_id')==anchor.get('function_ast_id')),None)
            if function is not None:
                scopes.append(dict(file=path,start=function['start'],end=function['end']))
            if _operation(anchor):
                ranges.append(dict(file=path,start=anchor['start'],end=anchor['end']))
        for witness in entry.get('witnessed_links',[]):
            ids=witness.get('node_ids',[]);edge_ids=witness.get('edge_ids',[]);hops=witness.get('hops');basis=witness.get('basis')
            valid=bool(ids) and all(i in all_nodes for i in ids) and type(hops) is int and len(edge_ids)==hops and len(ids)==hops+1
            if basis=='same_sink':
                valid &= hops==0 and len(ids)==1 and ids[0]==witness.get('sink_id') and bool(all_nodes.get(ids[0],{}).get('sink_kind'))
            elif basis=='dependency_path':
                valid &= type(hops) is int and 0<hops<=3 and all(all_edges.get(e,{}).get('source')==ids[i] and all_edges.get(e,{}).get('target')==ids[i+1] and all_edges.get(e,{}).get('kind') in {'data','control','effect'} for i,e in enumerate(edge_ids))
            else:valid=False
            signal=accepted.get(witness.get('signal_id'));binding=(signal or {}).get('binding',{})
            if valid:
                valid = len({(all_nodes[n].get('file'),all_nodes[n].get('snapshot_id'),all_nodes[n].get('function_ast_id')) for n in ids})==1
            if basis=='dependency_path':
                from contract_evidence.collection.semantic_alignment import compatible
                valid = valid and any(compatible((signal or {}).get('proposal',{}).get('swc_id'),category) for category in entry.get('categories',[]))
            native_nodes={n.get('id') for n in groups.get(witness.get('native_group_id'),{}).get('anchor_nodes',[])}
            target_id=witness.get('target_id',witness.get('sink_id'))
            if not (valid and witness.get('native_group_id')==entry.get('native_group_id') and signal and
                    binding.get('graph_node_id') in {ids[0],ids[-1]} and native_nodes & {ids[0],ids[-1]}
                    and witness.get('source_id')==ids[0] and target_id==ids[-1]):
                issues.append('neural_attachment_witness_invalid')
    structure_native,invalid_alias_files=_native_structure_view(native,all_graphs)
    if invalid_alias_files:issues.append('native_statement_alias_binding_invalid')
    audit,native_ranges,_=_structure(structure_native,record,3,validator if record.get('compiler_ast') is not None else None)
    return dict(issues=sorted(set(issues)),native_structure_audit=audit,native_core_ranges=native_ranges,
                neural_core_ranges=ranges,neural_function_scope_ranges=scopes,native_function_scope_ranges=native_scopes,
                native_group_count=len(groups),raw_report_count=len(original_ids),source_binding='independent_original_input_ast')

def heldout_pointer_accuracy(rows,artifact):
    """External heldout score; never supplies targets to inference/training."""
    from contract_evidence.learning.neural_anchor_schema import parse_anchor_prediction
    predictions={p['query_id']:p for p in artifact.get('predictions',[])}
    result=Counter(examples=len(rows),pointer_correct=0,category_correct=0,pair_correct=0,abstained=0,invalid_or_missing=0)
    for row in rows:
        prediction=predictions.get(row['query']['id'])
        if prediction is None:result['invalid_or_missing']+=1;continue
        parsed=parse_anchor_prediction(prediction['raw_response'],row['query'])
        if not parsed['valid']:result['invalid_or_missing']+=1;continue
        actual=parsed['proposal'];target=row['target']
        if actual is None:result['abstained']+=1;actual=dict(swc_id=None,ast_node_id=None)
        result['pointer_correct']+=actual['ast_node_id']==target['ast_node_id']
        result['category_correct']+=actual['swc_id']==target['swc_id']
        result['pair_correct']+=actual==target
    return dict(result)|{name+'_accuracy':result[name]/len(rows) if rows else None for name in ('pointer_correct','category_correct','pair_correct')}

def evaluate_sealed(root,annotations):
    """Caller verifies all transitive seals before this annotation-only boundary."""
    root=Path(root);read=lambda p:json.loads(Path(p).read_text())
    config=read(root/'config.json')
    # First annotation access in this pipeline. This data never reaches builders.
    manifest=read(annotations);lookup={r['id']:r for r in manifest.get('records',[])}
    counts={a:Counter(records=len(config['ids']),annotated_sites=0,mapped_sites=0,unmapped_sites=0,core_covered=0,function_scope_covered=0) for a in config['arms']};details=[]
    for identifier in config['ids']:
        record=read(root/'inputs'/f'{identifier}.json');annotation=_annotation(record,lookup.get(identifier));site_rows=[]
        arm_artifacts={arm:read(root/f'pools/{arm}/{identifier}.json') for arm in config['arms']}
        for site in annotation['sites']:
            perarm={}
            for arm in config['arms']:
                artifact=arm_artifacts[arm];audit=artifact['validation']
                ranges=audit['native_core_ranges']+audit['neural_core_ranges']
                core=_contains_tokens(ranges,site['ranges'],record.get('filename','contract.sol'))
                scope=_contains_tokens(ranges+audit['neural_function_scope_ranges']+audit['native_function_scope_ranges'],site['ranges'],record.get('filename','contract.sol'))
                counts[arm]['annotated_sites']+=1;counts[arm]['mapped_sites']+=bool(site['ranges']);counts[arm]['unmapped_sites']+=not bool(site['ranges']);counts[arm]['core_covered']+=core;counts[arm]['function_scope_covered']+=scope
                perarm[arm]=dict(core=core,function_scope=scope)
            site_rows.append(dict(raw_line=site['raw_line'],mapped=bool(site['ranges']),coverage=perarm))
        details.append(dict(id=identifier,status=annotation['status'],sites=site_rows))
    return dict(schema='candidate-coverage-v1',annotation_manifest_sha256=file_sha256(annotations),outputs_seal_sha256=file_sha256(root/'outputs-seal.json'),
        per_arm={a:dict(c) for a,c in counts.items()},records=details,metrics=dict(core='union of independently source/AST validated operation nodes only',
        function_scope='separate broad function scope indicator, not precise site coverage',full_slice='not computed for augmented pools; no new slice coverage claim'),
        interpretation='candidate hypotheses, not confirmed vulnerabilities; counts can increase without coverage increasing')
