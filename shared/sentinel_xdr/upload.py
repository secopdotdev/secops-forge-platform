"""Local review and create-only submission of immutable bridge runs."""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Mapping

from shared.addons.context import AddonContext
from shared.addons.inputs import AddonInputError, parse_targets
from shared.addons.spec import InputSpec
from shared.errors import HTTPStatusError, TransportError
from shared.audit import current_actor
from shared.sentinel_xdr.manifest import load_manifest, checked_query_bytes, checked_manifest_bytes
from shared.sentinel_xdr.payload import PayloadError, build_detection_payload, compare_existing
from shared.sentinel_xdr.receipt import issue_review, verify_review

INPUT = InputSpec(kind='csv', label='Selected source rule IDs', id_columns=('source_rule_id',), optional_at_stage=True)


def review_options(*, enable=False, allow_approximate=False, frequency=None,
                   accept_unvalidated=False, accept_lookback=False) -> dict:
    return dict(enable=bool(enable), allow_approximate=bool(allow_approximate), frequency=frequency or None,
                accept_unvalidated=bool(accept_unvalidated), accept_lookback=bool(accept_lookback))


def select_rows(manifest: dict, rule_ids: set[str] | None) -> list[dict]:
    rows = [r for r in manifest['rules'] if rule_ids is None or r['source_rule_id'] in rule_ids]
    if not rows or (rule_ids is not None and rule_ids != {r['source_rule_id'] for r in rows}):
        raise AddonInputError('Selection must match existing source rule IDs')
    return rows


def run_folder(run_id: str) -> Path:
    if not re.fullmatch(r'[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}', run_id):
        raise AddonInputError('Invalid bridge run ID')
    root = Path('outputs/sentinel-xdr').resolve()
    folder = root / run_id
    if folder.is_symlink() or folder.resolve().parent != root:
        raise AddonInputError('Unsafe bridge run directory')
    return folder


def _tenant(env: Mapping[str, str]) -> str:
    return env.get('DEFENDER_TENANT_ID') or env.get('AZURE_TENANT_ID') or ''


def frozen_csv(ids: list[str]) -> str:
    return 'source_rule_id\n' + ''.join(f'{item}\n' for item in ids)


def resolve_upload_targets(params: Mapping[str, Any], input_text: str | None) -> list[str]:
    folder = run_folder(str(params.get('run_id', '')))
    ids = [t.target_id for t in parse_targets(INPUT, input_text)]
    subset = {v.strip() for v in str(params.get('rule_ids', '')).split(',') if v.strip()}
    options = review_options(**{k: params[k] for k in ('enable', 'allow_approximate', 'frequency', 'accept_unvalidated', 'accept_lookback') if k in params})
    try:
        validate_effective_selection(folder, subset or None, ids, options, tenant_id=_tenant(os.environ))
        verify_review(str(params.get('stage_token', '')), folder, ids, options,
                      actor=current_actor() or '', tenant_id=_tenant(os.environ))
    except ValueError as exc:
        raise AddonInputError(str(exc)) from exc
    return ids


def preview_selection(folder: Path, rule_ids: set[str] | None, options: dict, *, tenant_id: str) -> tuple[list[dict], list[str], list[str]]:
    """Resolve a requested selector to eligible IDs without issuing a receipt."""
    manifest = load_manifest(folder)
    rows, ids, warnings = [], [], []
    for row in select_rows(manifest, rule_ids):
        guid = row['source_rule_id']
        warnings.extend(row.get('translation_warnings', []))
        if row.get('source', {}).get('queryPeriod'):
            warnings.append(f'{guid}: lookback_not_mapped')
        try:
            query = checked_query_bytes(folder, row['query_file'], row['query_sha256']).decode('utf-8') if row.get('query_file') else ''
            build_detection_payload(row, query, tenant_id=tenant_id, **options)
            outcome, detail, status = 'eligible', 'eligible', 'ok'
            ids.append(guid)
        except PayloadError as exc:
            outcome, detail = exc.outcome, exc.detail
            status = 'ok' if outcome == 'skipped_no_query' else 'error'
        rows.append(dict(target_id=guid, source_rule_id=guid, status=status, outcome=outcome, detail=detail))
    return rows, ids, warnings


def validate_effective_selection(folder: Path, rule_ids: set[str] | None, ids: list[str],
                                 options: dict, *, tenant_id: str) -> None:
    if not ids:
        raise AddonInputError('No eligible rules selected')
    _, effective_ids, _ = preview_selection(folder, rule_ids, options, tenant_id=tenant_id)
    if effective_ids != ids:
        raise AddonInputError('Subset differs from frozen selection')


def stage_upload(ctx: AddonContext, folder: Path, *, rule_ids: set[str] | None,
                 enable: bool, allow_approximate: bool, frequency: str | None,
                 accept_unvalidated: bool, accept_lookback: bool) -> dict:
    options = review_options(enable=enable, allow_approximate=allow_approximate, frequency=frequency,
                             accept_unvalidated=accept_unvalidated, accept_lookback=accept_lookback)
    rows, ids, warnings = preview_selection(folder, rule_ids, options, tenant_id=_tenant(ctx.env))
    token = issue_review(folder, ids, options, actor=current_actor() or '', tenant_id=_tenant(ctx.env)) if ids else None
    from shared.addons.serialize import to_action_payload
    return dict(**{k: v for k, v in to_action_payload(rows).items() if k != 'row_count'}, row_count=len(ids), stage_token=token, frozen_input_text=frozen_csv(ids),
                selected_ids=ids, total_count=len(rows), eligible_count=len(ids), rejected_count=len(rows)-len(ids),
                exclusions=[row for row in rows if row['outcome'] != 'eligible'], digest=hashlib.sha256(checked_manifest_bytes(folder)).hexdigest(), warnings=warnings)


def write_results(path: Path, results: list[dict], *, folder: Path) -> None:
    if path.resolve().is_relative_to(folder.resolve()):
        raise AddonInputError('Results must be outside the immutable bridge run')
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=path.parent, prefix='.upload-')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(results, stream, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


async def submit_upload(ctx: AddonContext, folder: Path, *, stage_token: str, input_text: str,
                        enable: bool, allow_approximate: bool, frequency: str | None,
                        accept_unvalidated: bool, accept_lookback: bool, rule_ids: set[str] | None = None) -> list[dict]:
    ids = [t.target_id for t in parse_targets(INPUT, input_text)]
    options = review_options(enable=enable, allow_approximate=allow_approximate, frequency=frequency,
                             accept_unvalidated=accept_unvalidated, accept_lookback=accept_lookback)
    validate_effective_selection(folder, rule_ids if rule_ids is not None else set(ids), ids, options, tenant_id=_tenant(ctx.env))
    snapshot = verify_review(stage_token, folder, ids, options, actor=current_actor() or '', tenant_id=_tenant(ctx.env))
    by_id = {r['source_rule_id']: r for r in snapshot['manifest']['rules']}
    ready = [(guid, build_detection_payload(by_id[guid], snapshot['queries'][guid].decode('utf-8'),
                                            tenant_id=_tenant(ctx.env), **options)) for guid in ids]
    ctx.creds('DEFENDER', write=True)
    graph = ctx.graph
    if graph is None:
        raise AddonInputError('Graph client is unavailable')
    existing = {str(r['id']).casefold() for r in await graph.list_detection_rules()}
    results = []

    async def reconcile(guid: str, payload: dict) -> str:
        try:
            actual = await graph.get_detection_rule(guid)
            return 'already_exists_matching' if actual and compare_existing(payload, actual) else 'conflict_different' if actual else 'create_error'
        except (HTTPStatusError, TransportError, ValueError):
            return 'create_error'

    for guid, payload in ready:
        if guid.casefold() in existing:
            outcome = await reconcile(guid, payload)
        else:
            try:
                created = await graph.create_detection_rule(payload)
                outcome = 'created' if isinstance(created, dict) and str(created.get('id', '')).casefold() == guid.casefold() else 'create_error'
            except (HTTPStatusError, TransportError) as exc:
                outcome = await reconcile(guid, payload) if not isinstance(exc, HTTPStatusError) or exc.response.status_code == 409 else 'create_error'
            except ValueError:
                outcome = 'create_error'
        status = 'ok' if outcome in ('created', 'already_exists_matching') else 'error'
        result = dict(target_id=guid, source_rule_id=guid, status=status, outcome=outcome, detail=outcome)
        results.append(result)
        ctx.progress(guid, status, outcome)
        # Persist each terminal result, including partial results before cancellation.
        job_id = re.sub(r'[^A-Za-z0-9_-]', '_', ctx.job_id or stage_token)
        write_results(Path('outputs/sentinel-xdr-results') / folder.name / f'{job_id}.json', results, folder=folder)
    return results
