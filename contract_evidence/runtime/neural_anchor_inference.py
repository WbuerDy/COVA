"""Deterministic, local whitelist-constrained AST proposal inference.

The wire response is an uncertain neural proposal, never static evidence.
Heavy model libraries are imported only by load_local_model / generation.
"""
import hashlib
import json
from pathlib import Path
import re

BASE_REVISION = '488639f1ff808d1d3d0ba301aef8c11461451ec5'

def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':'), allow_nan=False)

def sha256(value):
    return hashlib.sha256((value if isinstance(value, str) else canonical(value)).encode()).hexdigest()

def file_sha256(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(8*1024*1024), b''): h.update(chunk)
    return h.hexdigest()

def directory_hashes(path):
    path=Path(path)
    return {str(p.relative_to(path)):file_sha256(p) for p in sorted(path.rglob('*')) if p.is_file()}

def validate_identity(identity):
    if (not isinstance(identity,dict) or set(identity)!={'base_revision','adapter_sha256','run_id'}
        or identity['base_revision']!=BASE_REVISION
        or not isinstance(identity['run_id'],str) or not identity['run_id'].strip()
        or identity['adapter_sha256'] is not None and not re.fullmatch('[0-9a-f]{64}',str(identity['adapter_sha256']))):
        raise ValueError('Invalid immutable model identity')
    return dict(identity)

class TokenTrie:
    def __init__(self, sequences):
        self.root={}
        sequences=list(sequences)
        endings={int(s[-1]) for s in sequences if s}
        if len(endings)!=1:raise ValueError('All responses require the same EOS token')
        self.eos_token=next(iter(endings))
        for sequence in sequences:
            node=self.root
            for token in sequence: node=node.setdefault(int(token),{})
        if not self.root: raise ValueError('Empty allowed response vocabulary')
    def allowed(self,prefix):
        node=self.root
        for offset,token in enumerate(prefix):
            if not node and all(int(t)==self.eos_token for t in prefix[offset:]):return [self.eos_token]
            node=node.get(int(token))
            if node is None:return []
        return sorted(node) if node else [self.eos_token]

def batch_prefix_constraint(tries, prompt_width, pad_token_id=None):
    """HF batch IDs refer to rows, including their common left padded width."""
    def allowed(batch_id,input_ids):
        if type(batch_id) is not int or not 0<=batch_id<len(tries):
            raise ValueError('Unknown constrained-generation batch prefix')
        tokens=input_ids.tolist() if hasattr(input_ids,'tolist') else list(input_ids)
        if len(tokens)<prompt_width:raise ValueError('Generation prefix shorter than padded prompt')
        prefix=tokens[prompt_width:]
        trie=tries[batch_id]
        if trie.eos_token in prefix:
            end=prefix.index(trie.eos_token)
            if trie.allowed(prefix[:end])==[trie.eos_token] and all(t in {trie.eos_token,pad_token_id} for t in prefix[end:]):return [trie.eos_token]
        result=trie.allowed(prefix)
        if not result:raise ValueError('Generation prefix outside response trie')
        return result
    return allowed

def prepare_query(query, tokenizer, max_length):
    from contract_evidence.learning.neural_anchor_schema import anchor_messages, response_options
    # Both identity fields must agree with canonical full private binding material.
    digest=sha256({k:v for k,v in query.items() if k not in {'id','query_sha256'}})
    if query.get('query_sha256')!=digest or query.get('id')!='Q'+digest[:24]:
        raise ValueError('query_hash_mismatch')
    ids=tokenizer.apply_chat_template(anchor_messages(query),tokenize=True,add_generation_prompt=True,return_dict=False)
    if hasattr(ids,'tolist'):ids=ids.tolist()
    options=response_options(query)
    sequences=[list(tokenizer.encode(option,add_special_tokens=False))+[tokenizer.eos_token_id] for option in options]
    if tokenizer.eos_token_id is None:raise ValueError('Tokenizer EOS required')
    reserve=max(map(len,sequences))
    if len(ids)+reserve>max_length:raise ValueError(f'overlength:{len(ids)}+{reserve}>{max_length}')
    return dict(query=query,input_ids=list(ids),trie=TokenTrie(sequences),max_new_tokens=reserve,
                prompt_sha256=sha256(ids),prompt_tokens=len(ids))

def infer_queries(queries, tokenizer, model, identity, *, batch_size=4,max_length=3072,generate_batch=None,on_event=None):
    """Return complete predictions/rejections; reject overflow before generate.

    CPU tests can supply generate_batch(prepared) -> list of raw strings.
    Actual generation always uses the exact response trie and bf16 local model.
    """
    identity=validate_identity(identity)
    if type(batch_size) is not int or batch_size<1:raise ValueError('Positive batch size required')
    ids=[q.get('id') for q in queries]
    if len(set(ids))!=len(ids):raise ValueError('Duplicate query IDs')
    result=dict(predictions=[],rejected=[],events=[],prompts=[])
    def event(value):
        result['events'].append(value)
        if on_event:on_event(value)
    prepared=[]
    for query in queries:
        try: row=prepare_query(query,tokenizer,max_length)
        except (ValueError,TypeError,KeyError) as exc:
            rejection=dict(query_id=query.get('id'),query_sha256=query.get('query_sha256'),reason=str(exc))
            result['rejected'].append(rejection);event(dict(kind='rejected_before_generation',**rejection));continue
        prepared.append(row)
        result['prompts'].append({k:row[k] for k in ('prompt_sha256','prompt_tokens')}|{'query_id':query['id']})
    def execute(batch):
        try:
            raw=(generate_batch(batch) if generate_batch else _generate_batch(batch,tokenizer,model))
            if len(raw)!=len(batch):raise ValueError('Incomplete generated batch')
        except Exception as exc:
            oom='out of memory' in str(exc).lower() or type(exc).__name__=='OutOfMemoryError'
            if oom and len(batch)>1:
                event(dict(kind='oom_retry',batch_size=len(batch),retry_size=max(1,len(batch)//2)))
                try:
                    import torch
                    torch.cuda.empty_cache()
                except ImportError:pass
                middle=len(batch)//2;execute(batch[:middle]);execute(batch[middle:]);return
            for row in batch:
                rejection=dict(query_id=row['query']['id'],query_sha256=row['query']['query_sha256'],reason=type(exc).__name__+': '+str(exc))
                result['rejected'].append(rejection);event(dict(kind='generation_error',**rejection))
            return
        from contract_evidence.learning.neural_anchor_schema import parse_anchor_prediction
        for row,text in zip(batch,raw):
            query=row['query']; parsed=parse_anchor_prediction(text,query)
            if not parsed['valid']:
                rejection=dict(query_id=query['id'],query_sha256=query['query_sha256'],reason='invalid_response:'+str(parsed.get('error')),raw_response=text)
                result['rejected'].append(rejection);event(dict(kind='invalid_response',**rejection));continue
            result['predictions'].append(dict(query_id=query['id'],query_sha256=query['query_sha256'],model_identity=identity,raw_response=text))
    for start in range(0,len(prepared),batch_size):execute(prepared[start:start+batch_size])
    covered=[p['query_id'] for p in result['predictions']+result['rejected']]
    if sorted(covered)!=sorted(ids):raise ValueError('Incomplete prediction inventory')
    return result

def _generate_batch(batch,tokenizer,model):
    import torch
    width=max(len(row['input_ids']) for row in batch)
    pad=tokenizer.pad_token_id if tokenizer.pad_token_id is not None else tokenizer.eos_token_id
    tensor=torch.tensor([[pad]*(width-len(row['input_ids']))+row['input_ids'] for row in batch],dtype=torch.long,device=model.device)
    mask=torch.tensor([[0]*(width-len(row['input_ids']))+[1]*len(row['input_ids']) for row in batch],dtype=torch.long,device=model.device)
    with torch.inference_mode():
        output=model.generate(input_ids=tensor,attention_mask=mask,do_sample=False,num_beams=1,
            max_new_tokens=max(row['max_new_tokens'] for row in batch),pad_token_id=pad,eos_token_id=tokenizer.eos_token_id,
            prefix_allowed_tokens_fn=batch_prefix_constraint([row['trie'] for row in batch],width,pad_token_id=pad),use_cache=True)
    return [tokenizer.decode(row[width:].tolist(),skip_special_tokens=True) for row in output]

def load_local_model(model_path, provenance_path, *, adapter_path=None,adapter_identity_path=None,run_id):
    """Verify every base/adapter file before opening model weights on GPU."""
    from scripts.training.train_small_candidate import model_identity
    base=model_identity(model_path,provenance_path)
    if base['revision']!=BASE_REVISION:raise ValueError('Unexpected base revision')
    binding=None; adapter_hash=None
    if adapter_path:
        if not adapter_identity_path:raise ValueError('Adapter identity required')
        binding=json.loads(Path(adapter_identity_path).read_text())
        files=directory_hashes(adapter_path)
        if files!=binding.get('files') or binding.get('base',{}).get('revision')!=BASE_REVISION or binding['base'].get('base_files')!=base['base_files']:
            raise ValueError('Fresh adapter/base identity mismatch')
        if (binding.get('protocol')!='neural-anchors-v1' or binding.get('fresh_from_untuned_base') is not True
                or not re.fullmatch('neural-anchors-[0-9a-f]{32}',str(binding.get('fresh_run_id','')))
                or not re.fullmatch('[0-9a-f]{64}',str(binding.get('manifest_sha256','')))):
            raise ValueError('Fresh AST adapter protocol identity required')
        adapter_hash=sha256(files)
    identity=validate_identity(dict(base_revision=BASE_REVISION,adapter_sha256=adapter_hash,run_id=run_id))
    import torch
    from transformers import AutoModelForCausalLM,AutoTokenizer,set_seed
    set_seed(42)
    tokenizer=AutoTokenizer.from_pretrained(model_path,local_files_only=True);tokenizer.padding_side='left'
    model=AutoModelForCausalLM.from_pretrained(model_path,local_files_only=True,dtype=torch.bfloat16).to('cuda').eval()
    if adapter_path:
        from peft import PeftModel
        model=PeftModel.from_pretrained(model,adapter_path,local_files_only=True).eval()
    return tokenizer,model,identity,dict(base=base,adapter=binding,tokenizer_files={k:v for k,v in base['base_files'].items() if 'token' in k or k in {'vocab.json','merges.txt'}})
