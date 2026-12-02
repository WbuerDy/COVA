"""CLI wiring for static collection and the joint verification workflow."""
from pathlib import Path

from contract_evidence.collection.refined_stage1 import MODES as REFINED_STATIC_MODES
from contract_evidence.runtime.budget import LocalTokenizer
from contract_evidence.common.schema import dumps


GENERAL_STATIC_MODE = 'static-stage1-general-v8'
STATIC_MODES = ('static-stage1-v6', 'static-stage1-modern-v7', GENERAL_STATIC_MODE, *REFINED_STATIC_MODES)


def add_commands(sub):
    collect = sub.add_parser('collect', help='Run explicitly configured static analyzer commands')
    collect.add_argument('--records', required=True)
    collect.add_argument('--tools', required=True, help='JSON list of explicit commands, formats and capabilities')
    collect.add_argument('--output', required=True)
    inspect = sub.add_parser('inspect', help='Build candidates and shared source context; no model calls')
    inspect.add_argument('--records', required=True)
    inspect.add_argument('--output', required=True)
    inspect.add_argument('--candidate-pool-dir', type=Path,
                         help='Reuse validated neural candidates from an experiment pools/<arm> directory')
    inspect.add_argument('--full-category-candidates', action='store_true',
                         help='Return the full family inventory, including deferred hypotheses')
    inspect.add_argument('--candidate-profile', choices=('v1', 'evidence-review-v2', 'evidence-review-v3',
                         'evidence-operations-v4', 'evidence-review-v4'), default='v1',
                         help='Shortlist policy. v4 retrieves operation-level evidence; evidence-review-v4 applies historical preference weights.')
    inspect.add_argument('--candidate-mode', choices=('source-snap-v5', *STATIC_MODES),
                         help='Use a bounded source-first or pure static candidate profile')
    inspect.add_argument('--source-first-receipts', type=Path,
                         help='Case-indexed JSON or JSONL receipts produced by the source-first proposer')
    inspect.add_argument('--reserve-tool-coordinates', action='store_true',
                         help='Reserve a source- and compiler-bound native tool coordinate in the three-operation shortlist')
    inspect.add_argument('--judgment-cards', action='store_true',
                         help='Include source-bound per-family review materials for an LLM')
    inspect.add_argument('--cluster-ledger', action='store_true',
                         help='Export judgment materials and per-family Stage 1 cluster anchors for closed-loop review')
    inspect.add_argument('--judgment-definitions', type=Path,
                         help='Optional category identifier to description JSON for judgment cards')
    inspect.add_argument('--alignment-k-hop', type=int, default=3)
    inspect.add_argument('--max-ambiguity-sinks', type=int, default=3)
    run = sub.add_parser('analyze', help='Joint verification, budgeted supplementation and final classification')
    run.add_argument('--records', required=True)
    run.add_argument('--tokenizer', required=True)
    run.add_argument('--model', required=True)
    run.add_argument('--api-base', help='Explicit chat-completions base URL; required except in dry-run')
    run.add_argument('--native-api-base', help='Optional same-model endpoint with native position encoding for short requests')
    run.add_argument('--native-context-window', type=int, default=32768,
                     help='Native endpoint capacity, including input plus reserved output')
    run.add_argument('--source-first', action='store_true', help='Use complete source and source citations instead of report-heavy model views')
    run.add_argument('--taxonomy-review', action='store_true', help='Always add source questions for uncovered target categories')
    run.add_argument('--total-budget', required=True, type=int, help='Total input+output cap PER SAMPLE, including upstream calls')
    run.add_argument('--context-window', required=True, type=int, help='Per-request input+output context limit')
    run.add_argument('--max-output-tokens', type=int, default=1024)
    run.add_argument('--max-rounds', type=int, default=2, help='Maximum additional verification requests per candidate group')
    run.add_argument('--max-repairs', type=int, default=1, help='Maximum protocol repairs and contradiction reviews combined per sample')
    run.add_argument('--full-source-fallback', action='store_true',
                     help='Review all target categories against complete source when no usable target alerts exist or target locations are ungrounded')
    run.add_argument('--timeout', type=float, default=120)
    run.add_argument('--labels')
    run.add_argument('--dry-run', action='store_true')
    run.add_argument('--output', required=True, help='New directory for manifest and per-sample ledgers')


def run_command(args, read, write):
    from contract_evidence.collection.analyzers import collect
    from contract_evidence.collection.candidates import align_candidates
    from contract_evidence.source.context import build_shared_context
    from contract_evidence.runtime.workflow import analyze

    records = read(args.records)
    if not isinstance(records, list):
        records = [records]
    if not records or any(not isinstance(r, dict) for r in records):
        raise ValueError('Expected nonempty records')
    if args.command == 'collect':
        configurations = read(args.tools)
        write(args.output, [collect(r, configurations) for r in records])
        return 0
    if args.command == 'inspect':
        from contract_evidence.collection.category_candidates import build_category_candidates, load_archived_pool
        from contract_evidence.evidence.model.family_judgment import build_judgment_material
        include_material = args.judgment_cards or args.cluster_ledger
        if args.judgment_definitions and not include_material:
            raise ValueError('--judgment-definitions requires --judgment-cards or --cluster-ledger')
        definitions = read(args.judgment_definitions) if args.judgment_definitions else None
        if (args.candidate_mode == 'source-snap-v5') != (args.source_first_receipts is not None):
            raise ValueError('Source-first receipts and --candidate-mode must be supplied together')
        if args.candidate_mode and args.full_category_candidates:
            raise ValueError('The selected candidate mode requires the bounded shortlist')
        static_mode = args.candidate_mode in STATIC_MODES
        if static_mode and (args.candidate_pool_dir is not None or args.candidate_profile != 'v1'):
            raise ValueError('Static Stage 1 supplies its own source-only profile')
        if static_mode:
            from contract_evidence.collection.static_stage1_candidates import static_report_boundary, validate_static_input

        def inputs():
            for record in records:
                if static_mode:
                    validate_static_input(record)
                aligned=align_candidates(record,alignment_k_hop=args.alignment_k_hop,
                                         max_ambiguity_sinks=args.max_ambiguity_sinks)
                if static_mode:
                    aligned=static_report_boundary(aligned)
                pool=(load_archived_pool(args.candidate_pool_dir,record.get('id'),aligned)
                      if args.candidate_pool_dir is not None else None)
                yield record,aligned,pool

        entries=inputs()
        if args.candidate_mode == 'source-snap-v5':
            import json
            from contract_evidence.collection.source_snap_candidates import allocate_source_snap, prepare_source_snap, source_snap_rows
            raw=args.source_first_receipts.read_text(encoding='utf-8')
            try:
                receipts=json.loads(raw)
            except json.JSONDecodeError:
                receipts=[json.loads(line) for line in raw.splitlines() if line.strip()]
            if isinstance(receipts,dict):
                receipts=[receipts]
            ids=[r.get('id') for r in records]
            receipt_book={r['id']:r for r in receipts}
            if (any(not isinstance(uid,str) or not uid for uid in ids) or len(set(ids))!=len(ids)
                    or len(receipt_book)!=len(receipts) or set(ids)!=set(receipt_book)):
                raise ValueError('Source-first receipt IDs differ from the inspected record IDs')
            profile=args.candidate_profile if args.candidate_profile!='v1' else 'evidence-operations-v4'
            entries=list(entries)
            prepared={r['id']:prepare_source_snap(a,receipt_book[r['id']],pool=p,profile=profile) for r,a,p in entries}
            selected=allocate_source_snap(prepared)
        elif static_mode:
            ids=[r.get('id') for r in records]
            if any(not isinstance(x,str) or not x for x in ids) or len(ids)!=len(set(ids)):
                raise ValueError('Static candidate records require unique nonempty IDs')
            entries=list(entries)
            if args.candidate_mode in REFINED_STATIC_MODES:
                from contract_evidence.collection.refined_stage1 import allocate_refined, prepare_refined, refined_rows
                step = REFINED_STATIC_MODES[args.candidate_mode]
                prepared = {r['id']: prepare_refined(a, step) for r, a, _ in entries}
                selected = allocate_refined(prepared)
                stage_rows = refined_rows
            elif args.candidate_mode == GENERAL_STATIC_MODE:
                from contract_evidence.collection.general_stage1_candidates import (
                    allocate_general_stage1, general_stage1_rows, prepare_general_stage1,
                )
                prepared = {r['id']: prepare_general_stage1(a) for r, a, _ in entries}
                selected = allocate_general_stage1(prepared)
                stage_rows = general_stage1_rows
            else:
                from contract_evidence.collection.static_stage1_candidates import (
                    allocate_static_stage1, prepare_static_stage1, static_stage1_rows,
                )
                modern = args.candidate_mode == 'static-stage1-modern-v7'
                prepared={r['id']:prepare_static_stage1(a,modern=modern) for r,a,_ in entries}
                selected=allocate_static_stage1(prepared)
                stage_rows = static_stage1_rows
        results = []
        for record,aligned,pool in entries:
            if static_mode:
                uid=record['id']
                families=stage_rows(prepared[uid],selected[uid])
            elif args.candidate_mode == 'source-snap-v5':
                uid=record['id']
                families=source_snap_rows(prepared[uid],selected[uid])
            else:
                families=build_category_candidates(aligned,pool,shortlist=not args.full_category_candidates,
                                                    profile=args.candidate_profile,
                                                    reserve_tool_coordinates=args.reserve_tool_coordinates)
            result = dict(id=record.get('id'), candidates=aligned['candidates'], category_candidates=families,
                          risk_evidence=aligned['risk_evidence'], tool_runs=aligned['tool_runs'],
                          tool_matrix=aligned['tool_matrix'], diagnostics=aligned['diagnostics'],
                          semantic_alignment=aligned['semantic_alignment'], shared_context=build_shared_context(aligned))
            if args.candidate_mode:
                result['candidate_mode']=args.candidate_mode
                if static_mode:
                    result['stage1_model_calls']=0
                    result['static_context_points']=prepared[record['id']]['context']
                else:
                    result['snap_rejections']=prepared[record['id']]['rejected']
            if args.candidate_profile != 'v1':
                result['candidate_profile'] = args.candidate_profile
            if include_material:
                result['judgment_material'] = build_judgment_material(aligned, families, definitions)
            if args.cluster_ledger:
                from contract_evidence.evidence.model.cluster_binding import build_cluster_ledger
                result['cluster_ledger'] = build_cluster_ledger(aligned, families, pool=pool)
            results.append(result)
        write(args.output, results)
        print(dumps(dict(samples=len(results), calls=0)))
        return 0
    if not args.dry_run and not args.api_base:
        raise ValueError('--api-base is required for model calls')
    ids = [r.get('id') for r in records]
    if any(not isinstance(i, str) or not i for i in ids) or len(set(ids)) != len(ids):
        raise ValueError('Analysis records need unique nonempty IDs')
    if any(type(v) is not int or v <= 0 for v in (args.total_budget, args.context_window, args.max_output_tokens)):
        raise ValueError('Budget, window and output limit must be positive')
    if args.max_rounds < 0 or args.max_repairs < 0 or args.timeout <= 0:
        raise ValueError('Invalid rounds, repairs or timeout')
    if args.native_context_window <= 0 or (args.native_api_base is not None and not args.native_api_base.strip()):
        raise ValueError('Native endpoint and context capacity must be valid when supplied')
    tokenizer = LocalTokenizer(args.tokenizer)
    labels = read(args.labels) if args.labels else None
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=False)
    write(output/'manifest.json', dict(schema_version=2, mode='joint', samples=ids,
          total_budget_per_sample=args.total_budget, dry_run=args.dry_run, model=args.model,
          context_window=args.context_window, tokenizer_sha256=tokenizer.fingerprint,
          protocol_version=6 if args.native_api_base is not None or args.source_first or args.taxonomy_review else 5,
          full_source_fallback=args.full_source_fallback, source_first=args.source_first, taxonomy_review=args.taxonomy_review,
          native_api_base=args.native_api_base, native_context_window=args.native_context_window,
          decision_policy='principal_supported_with_explicit_unresolved',
          max_rounds=args.max_rounds, max_repairs=args.max_repairs,
          max_output_tokens=args.max_output_tokens))
    success = True
    for number, record in enumerate(records):
        path = output/f'{number:06d}.json'

        def persist(result):
            temporary = output/f'{number:06d}.pending'
            write(temporary, result)
            temporary.replace(path)

        result = analyze(record, tokenizer, args.model, args.api_base or '', args.total_budget,
                         args.context_window, args.max_output_tokens, args.max_rounds, args.timeout,
                         labels=labels, dry_run=args.dry_run, on_progress=persist, max_repairs=args.max_repairs,
                         full_source_fallback=args.full_source_fallback, native_api_base=args.native_api_base,
                         native_context_window=args.native_context_window, source_first=args.source_first,
                         taxonomy_review=args.taxonomy_review)
        success &= result['status'] in {'ok', 'prepared'}
        print(dumps(dict(id=result['id'], status=result['status'], calls=result['calls'],
                         reason=result.get('reason'))), flush=True)
    return 0 if success else 1
