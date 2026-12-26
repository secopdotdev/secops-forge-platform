import hashlib
import json
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, Mock

import httpx
import pytest

from shared.addons.context import AddonContext, MissingCredentialsError
from shared.addons.inputs import AddonInputError
from shared.sentinel_xdr import receipt
from shared.sentinel_xdr.upload import stage_upload, submit_upload, select_rows

OPTIONS: dict[str, Any] = dict(enable=False, allow_approximate=False, frequency=None, accept_unvalidated=True, accept_lookback=True)

@pytest.fixture
def setup_run(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(receipt, '_default_store', receipt.ReceiptStore(tmp_path / 'receipts'))
    folder = tmp_path / 'run'
    folder.mkdir()
    query = b'// VERDICT: EXACT\nDeviceEvents | take 1'
    rows = []
    for n in (1, 2):
        (folder / f'{n}.kql').write_bytes(query)
        rows.append(dict(source_rule_id=f'00000000-0000-0000-0000-{n:012}', display_name=f'Rule {n}', kind='Scheduled', query_file=f'{n}.kql', query_sha256=hashlib.sha256(query).hexdigest(), translation_verdict='EXACT', status='translated', source=dict(queryFrequency='PT1H', queryPeriod='PT1H', severity='Medium')))
    (folder / 'manifest.json').write_text(json.dumps(dict(schema_version=1, rules=rows)))
    graph = SimpleNamespace(list_detection_rules=AsyncMock(return_value=[]), create_detection_rule=AsyncMock(side_effect=lambda body: body), get_detection_rule=AsyncMock(return_value=None))
    ctx = AddonContext(env={'DEFENDER_TENANT_ID':'tenant', 'DEFENDER_RW_CLIENT_ID':'rw', 'DEFENDER_RW_CLIENT_SECRET':'secret'}, graph=graph, progress=Mock())
    return folder, rows, ctx


def test_selection(setup_run):
    _, rows, _ = setup_run
    assert select_rows({'rules':rows}, None) == rows
    assert select_rows({'rules':rows}, {rows[1]['source_rule_id']}) == rows[1:]
    with pytest.raises(AddonInputError):
        select_rows({'rules':rows}, {'missing'})

@pytest.mark.asyncio
async def test_stage_submit(setup_run):
    folder, rows, ctx = setup_run
    staged = stage_upload(ctx, folder, rule_ids=None, **OPTIONS)
    assert staged['frozen_input_text'].splitlines() == ['source_rule_id'] + [r['source_rule_id'] for r in rows]
    ctx.graph.list_detection_rules.assert_not_called()
    result = await submit_upload(ctx, folder, stage_token=staged['stage_token'], input_text=staged['frozen_input_text'], **OPTIONS)
    assert [r['outcome'] for r in result] == ['created', 'created']
    assert ctx.progress.call_count == 2
    assert all(c.args[0]['status'] == 'disabled' for c in ctx.graph.create_detection_rule.call_args_list)

@pytest.mark.asyncio
async def test_mutated_receipt_and_missing_rw_never_reach_graph(setup_run):
    folder, _, ctx = setup_run
    staged = stage_upload(ctx, folder, rule_ids=None, **OPTIONS)
    ctx.env = {'DEFENDER_TENANT_ID':'tenant'}
    with pytest.raises(MissingCredentialsError):
        await submit_upload(ctx, folder, stage_token=staged['stage_token'], input_text=staged['frozen_input_text'], **OPTIONS)
    (folder / '1.kql').write_text('mutated')
    with pytest.raises(ValueError):
        await submit_upload(ctx, folder, stage_token=staged['stage_token'], input_text=staged['frozen_input_text'], **OPTIONS)
    ctx.graph.list_detection_rules.assert_not_called()

@pytest.mark.asyncio
@pytest.mark.parametrize('mode,expected', [('matching','already_exists_matching'), ('different','conflict_different'), ('409missing','create_error'), ('409matching','already_exists_matching'), ('timeout','already_exists_matching')])
async def test_reconciliation(setup_run, mode, expected):
    folder, rows, ctx = setup_run
    staged = stage_upload(ctx, folder, rule_ids={rows[0]['source_rule_id']}, **OPTIONS)
    from shared.sentinel_xdr.payload import build_detection_payload
    payload = build_detection_payload(rows[0], (folder/'1.kql').read_text(), tenant_id='tenant', **OPTIONS)
    if mode in ('matching','different'):
        ctx.graph.list_detection_rules.return_value = [payload]
    else:
        req = httpx.Request('POST','https://graph.microsoft.com')
        ctx.graph.create_detection_rule.side_effect = httpx.ReadTimeout('timeout') if mode == 'timeout' else httpx.HTTPStatusError('conflict', request=req, response=httpx.Response(409, request=req))
    ctx.graph.get_detection_rule.return_value = None if mode == '409missing' else {**payload, 'displayName':'different'} if mode == 'different' else payload
    result = await submit_upload(ctx, folder, stage_token=staged['stage_token'], input_text=staged['frozen_input_text'], **OPTIONS)
    assert result[0]['outcome'] == expected
    assert ctx.progress.call_count == 1


def test_zero_eligible(setup_run):
    folder, _, ctx = setup_run
    preview = stage_upload(ctx, folder, rule_ids=None, **{**OPTIONS, 'accept_unvalidated':False})
    assert preview['eligible_count'] == 0 and preview['rejected_count'] == 2
    assert not preview['stage_token']
    assert all(row['outcome'] == 'unvalidated_query' for row in preview['rows'])
    assert not (folder.parent / 'receipts').exists()

@pytest.mark.asyncio
async def test_mixed_failure_and_cancellation(setup_run):
    import asyncio
    folder, _, ctx = setup_run
    staged = stage_upload(ctx, folder, rule_ids=None, **OPTIONS)
    ctx.graph.create_detection_rule.side_effect = [ValueError('bad response'), {'id':'00000000-0000-0000-0000-000000000002'}]
    result = await submit_upload(ctx, folder, stage_token=staged['stage_token'], input_text=staged['frozen_input_text'], **OPTIONS)
    assert [r['status'] for r in result] == ['error','ok']
    ctx.progress.reset_mock()
    ctx.graph.create_detection_rule.side_effect = [dict(id='00000000-0000-0000-0000-000000000001'), asyncio.CancelledError()]
    with pytest.raises(asyncio.CancelledError):
        await submit_upload(ctx, folder, stage_token=staged['stage_token'], input_text=staged['frozen_input_text'], **OPTIONS)
    assert ctx.progress.call_count == 1

@pytest.mark.asyncio
async def test_submit_consumes_verified_bytes_without_reopening(setup_run, monkeypatch):
    folder, _, ctx = setup_run
    staged = stage_upload(ctx, folder, rule_ids=None, **OPTIONS)
    from shared.sentinel_xdr import upload
    original = upload.verify_review
    def verified_then_mutated(*args, **kwargs):
        snapshot = original(*args, **kwargs)
        (folder/'1.kql').write_text('changed after verification')
        return snapshot
    monkeypatch.setattr(upload, 'verify_review', verified_then_mutated)
    result = await submit_upload(ctx, folder, stage_token=staged['stage_token'], input_text=staged['frozen_input_text'], **OPTIONS)
    assert all(r['outcome'] == 'created' for r in result)
    assert ctx.graph.create_detection_rule.call_args_list[0].args[0]['queryCondition']['queryText'] == 'DeviceEvents | take 1'

@pytest.mark.asyncio
async def test_malformed_graph_body_is_isolated(setup_run):
    folder, rows, ctx = setup_run
    staged = stage_upload(ctx, folder, rule_ids=None, **OPTIONS)
    ctx.graph.create_detection_rule.side_effect = [[], {'id': rows[1]['source_rule_id']}]
    result = await submit_upload(ctx, folder, stage_token=staged['stage_token'], input_text=staged['frozen_input_text'], **OPTIONS)
    assert [r['outcome'] for r in result] == ['create_error', 'created']
    assert [c.args[0] for c in ctx.progress.call_args_list] == [r['source_rule_id'] for r in rows]

@pytest.mark.asyncio
async def test_stale_token_rejected_before_credentials_or_graph(setup_run):
    folder, _, ctx = setup_run
    ctx.creds = Mock(side_effect=AssertionError('credentials before receipt'))
    with pytest.raises(ValueError):
        await submit_upload(ctx, folder, stage_token='x' * 43, input_text='source_rule_id\n00000000-0000-0000-0000-000000000001\n', **OPTIONS)
    ctx.creds.assert_not_called()
    ctx.graph.list_detection_rules.assert_not_called()
    ctx.graph.create_detection_rule.assert_not_called()
    ctx.graph.get_detection_rule.assert_not_called()

@pytest.mark.parametrize('changed', [dict(enable=True), dict(accept_lookback=False),
                                     dict(accept_unvalidated=False), dict(frequency='PT3H')])
@pytest.mark.asyncio
async def test_staged_effective_options_are_bound(setup_run, changed):
    folder, _, ctx = setup_run
    staged = stage_upload(ctx, folder, rule_ids=None, **OPTIONS)
    with pytest.raises(ValueError):
        await submit_upload(ctx, folder, stage_token=staged['stage_token'],
                            input_text=staged['frozen_input_text'], **{**OPTIONS, **changed})
    ctx.graph.list_detection_rules.assert_not_called()
    ctx.graph.create_detection_rule.assert_not_called()


@pytest.mark.parametrize('selection', ['expanded', 'removed', 'unknown', 'reordered'])
def test_effective_selector_changes_are_rejected(setup_run, monkeypatch, selection):
    from shared.sentinel_xdr import upload
    folder, rows, ctx = setup_run
    ids = [r['source_rule_id'] for r in rows]
    preview = stage_upload(ctx, folder, rule_ids={ids[0]}, **OPTIONS)
    monkeypatch.setattr(upload, 'run_folder', lambda _: folder)
    monkeypatch.setenv('DEFENDER_TENANT_ID', 'tenant')
    selector = {'expanded': ','.join(ids), 'removed': ids[1], 'unknown': 'missing',
                'reordered': ','.join(ids)}[selection]
    csv = preview['frozen_input_text']
    if selection == 'reordered':
        preview = stage_upload(ctx, folder, rule_ids=None, **OPTIONS)
        csv = upload.frozen_csv(ids[::-1])
    with pytest.raises(AddonInputError):
        upload.resolve_upload_targets(dict(run_id='run', rule_ids=selector,
            stage_token=preview['stage_token'], **OPTIONS), csv)
    ctx.graph.list_detection_rules.assert_not_called()
