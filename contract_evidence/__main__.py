"""One CLI for preparation, final prediction and paired evaluation."""
import argparse
import json
from pathlib import Path

from contract_evidence.runtime.budget import LocalTokenizer, MODES, prepare
from contract_evidence.evaluations.evaluation import compare, evaluate
from contract_evidence.runtime.prediction import predict, reservation, validate_package
from contract_evidence.common.schema import DEFAULT_LABELS, digest, dumps, strict_json, validate_labels
from contract_evidence.runtime.joint_cli import add_commands, run_command


def read(path):
    return strict_json(Path(path).read_text(encoding='utf-8'))


def write(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8') as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2, allow_nan=False)
        handle.write('\n')


def _list(value):
    return value if isinstance(value, list) else [value]


def main(argv=None):
    parser = argparse.ArgumentParser(description='ELSA: capability-aware candidates → shared context → budgeted joint verification')
    sub = parser.add_subparsers(dest='command', required=True)
    add_commands(sub)
    prep = sub.add_parser('prepare', help='Build auditable, tokenizer-checked inputs without any model call')
    prep.add_argument('--records', required=True)
    prep.add_argument('--tokenizer', required=True, help='Local model tokenizer directory; no downloads')
    prep.add_argument('--model', required=True)
    prep.add_argument('--budget', type=int, required=True, help='Whole model INPUT token limit')
    prep.add_argument('--max-output-tokens', type=int, default=256)
    prep.add_argument('--mode', choices=MODES, default='complete')
    prep.add_argument('--labels')
    prep.add_argument('--output', required=True)
    run = sub.add_parser('predict', help='Make exactly one final call per prepared sample')
    run.add_argument('--prepared', required=True)
    run.add_argument('--api-base', required=True, help='Explicit chat-completions base URL including /v1')
    run.add_argument('--token-budget', type=int, required=True, help='Final calls aggregate input+output reservation')
    run.add_argument('--timeout', type=float, default=120)
    run.add_argument('--output', required=True, help='New directory, never overwrites previous runs')
    run.add_argument('--dry-run', action='store_true')
    ev = sub.add_parser('evaluate')
    ev.add_argument('--records', required=True)
    ev.add_argument('--predictions', required=True, help='JSON list or prediction run directory')
    ev.add_argument('--labels')
    ev.add_argument('--output', required=True)
    comp = sub.add_parser('compare')
    comp.add_argument('--records', required=True)
    comp.add_argument('--runs', required=True, help='JSON mapping method name to prediction list')
    comp.add_argument('--labels')
    comp.add_argument('--output', required=True)
    args = parser.parse_args(argv)
    try:
        if args.command in {'collect', 'inspect', 'analyze'}:
            return run_command(args, read, write)
        if args.command == 'prepare':
            tokenizer = LocalTokenizer(args.tokenizer)
            labels = validate_labels(read(args.labels) if args.labels else DEFAULT_LABELS)
            packages = [prepare(r, tokenizer, args.budget, labels, args.mode, args.model, args.max_output_tokens)
                        for r in _list(read(args.records))]
            write(args.output, packages)
            print(dumps(dict(samples=len(packages), calls=0, input_tokens=sum(p['input_tokens'] for p in packages))))
        elif args.command == 'predict':
            packages = _list(read(args.prepared))
            for p in packages:
                validate_package(p)
            if len({p['id'] for p in packages}) != len(packages):
                raise ValueError('Duplicate prepared sample IDs')
            reserved_tokens = sum(reservation(p) for p in packages)
            if reserved_tokens > args.token_budget:
                raise ValueError(f'Final calls require a reservation of {reserved_tokens} tokens')
            if args.timeout <= 0:
                raise ValueError('timeout must be positive')
            if args.dry_run:
                print(dumps(dict(samples=len(packages), planned_calls=len(packages), reservation=reserved_tokens, actual_calls=0)))
                return 0
            output = Path(args.output)
            output.mkdir(parents=True, exist_ok=False)
            write(output / 'manifest.json', dict(requests=[p['request_sha256'] for p in packages], reservation=reserved_tokens))
            stop = False
            for number, package in enumerate(packages):
                # Write an unknown-use pending record before issuing the request.
                path = output / f'{number:06d}.json'
                pending = dict(id=package['id'], status='interrupted', calls=1, usage=None,
                               request_sha256=package['request_sha256'], material_sha256=package['material_sha256'],
                               model=package['model'], output_limit=package['max_output_tokens'],
                               mode=package['mode'], input_budget=package['input_budget'],
                               labels_sha256=digest(package['labels']), tokenizer_sha256=package.get('tokenizer_sha256'),
                               upstream_cost=package.get('upstream_cost'))
                if stop:
                    pending.update(status='not_called', calls=0, usage=dict(input_tokens=0, output_tokens=0))
                    write(path, pending)
                    continue
                write(path, pending)
                result = predict(package, args.api_base, args.timeout)
                temporary = output / f'{number:06d}.complete'
                write(temporary, result)
                temporary.replace(path)
                usage = result.get('usage')
                if usage and usage['input_tokens'] + usage['output_tokens'] > reservation(package):
                    stop = True
                print(dumps(dict(id=result['id'], status=result['status'])), flush=True)
        else:
            labels = validate_labels(read(args.labels) if args.labels else DEFAULT_LABELS)
            records = _list(read(args.records))
            if args.command == 'compare':
                report = compare(records, read(args.runs), labels)
            else:
                path = Path(args.predictions)
                predictions = [read(p) for p in sorted(path.glob('[0-9]*.json'))] if path.is_dir() else _list(read(path))
                report = evaluate(records, predictions, labels)
            write(args.output, report)
        return 0
    except (ValueError, OSError, KeyError, ImportError) as error:
        parser.exit(2, f'error: {error}\n')


if __name__ == '__main__':
    raise SystemExit(main())
