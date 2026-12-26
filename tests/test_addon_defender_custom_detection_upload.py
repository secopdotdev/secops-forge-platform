import pytest
from shared.addons.inputs import AddonInputError
from utilities.defender_custom_detection_upload_addon import ADDON, run
from shared.sentinel_xdr.upload import resolve_upload_targets

def test_contract():
    assert ADDON.tier == 'rw' and ADDON.stage_run and ADDON.emits_per_target_progress
    assert ADDON.target_resolver is resolve_upload_targets
    assert ADDON.input.optional_at_stage

@pytest.mark.parametrize('run_id', ['../bad', '/tmp/test', '20260925T000000Z-ABCDEFGH'])
def test_unsafe_run(run_id):
    with pytest.raises(AddonInputError):
        resolve_upload_targets({'run_id':run_id}, 'source_rule_id\nx\n')

def test_upload_help_before_secrets():
    import subprocess
    result = subprocess.run(['python3','utilities/defender-custom-detection-upload.py','--help'], capture_output=True, text=True)
    assert result.returncode == 0
    assert '--stage-token' in result.stdout and '--results-path' in result.stdout


def test_symlink_run_refused(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    root = tmp_path / 'outputs' / 'sentinel-xdr'
    root.mkdir(parents=True)
    outside = tmp_path / 'outside'
    outside.mkdir()
    run_id = '20260925T000000Z-12345678'
    (root / run_id).symlink_to(outside, target_is_directory=True)
    with pytest.raises(AddonInputError, match='Unsafe'):
        resolve_upload_targets({'run_id': run_id}, 'source_rule_id\nx\n')

@pytest.fixture
def upload_cli(monkeypatch):
    import importlib.util
    from pathlib import Path
    spec = importlib.util.spec_from_file_location('upload_cli_test', Path('utilities/defender-custom-detection-upload.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr('sys.argv', ['upload', '--input-dir', 'run'])
    monkeypatch.delenv('DEFENDER_TENANT_ID', raising=False)
    monkeypatch.delenv('AZURE_TENANT_ID', raising=False)
    return module

@pytest.mark.asyncio
async def test_cli_stage_resolves_public_tenant_without_unlock(upload_cli, monkeypatch, capsys):
    from unittest.mock import AsyncMock, Mock
    import shared.config as config
    import shared.sentinel_xdr.upload as upload
    monkeypatch.setattr(config, 'load_bootstrap_identity', lambda: monkeypatch.setenv('DEFENDER_TENANT_ID', 'tenant'))
    unlock = AsyncMock(side_effect=AssertionError('Stage unlocked secrets'))
    monkeypatch.setattr(config, 'ensure_secrets_loaded', unlock)
    monkeypatch.setattr('shared.secrets.unlock_rw', unlock)
    stage = Mock(return_value=dict(selected_ids=['guid'], digest='digest', warnings=[], stage_token='token', total_count=2, eligible_count=1, rejected_count=1, exclusions=[dict(source_rule_id='excluded', outcome='unsupported_schedule', detail='Frequency unsupported')]))
    monkeypatch.setattr(upload, 'stage_upload', stage)
    assert await upload_cli.main() == 0
    assert stage.call_args.args[0].env['DEFENDER_TENANT_ID'] == 'tenant'
    unlock.assert_not_called()
    output = capsys.readouterr().out
    assert 'Total: 2; eligible: 1; rejected: 1' in output
    assert 'excluded: unsupported_schedule — Frequency unsupported' in output

@pytest.mark.asyncio
async def test_cli_stage_missing_tenant_refuses_before_receipt(upload_cli, monkeypatch):
    from unittest.mock import Mock
    monkeypatch.setattr('shared.config.load_bootstrap_identity', lambda: 0)
    stage = Mock(side_effect=AssertionError('blank tenant staged'))
    monkeypatch.setattr('shared.sentinel_xdr.upload.stage_upload', stage)
    with pytest.raises(ValueError, match='DEFENDER_TENANT_ID'):
        await upload_cli.main()
    stage.assert_not_called()

@pytest.mark.asyncio
async def test_cli_submit_preflight_uses_bootstrap_tenant_before_secret_load(upload_cli, monkeypatch):
    from unittest.mock import AsyncMock, Mock
    from shared.addons.context import AddonContext
    monkeypatch.setattr('sys.argv', ['upload', '--input-dir', 'run', '--submit', '--stage-token', 'token'])
    monkeypatch.setattr('shared.config.load_bootstrap_identity', lambda: monkeypatch.setenv('DEFENDER_TENANT_ID', 'tenant'))
    monkeypatch.setattr('shared.config.ensure_secrets_loaded', AsyncMock())
    monkeypatch.setattr('shared.config.load', Mock())
    monkeypatch.setattr('shared.secrets.unlock_rw', AsyncMock())
    monkeypatch.setattr('shared.sentinel_xdr.receipt.read_selected_ids', Mock(return_value=['guid']))
    monkeypatch.setattr('shared.sentinel_xdr.upload.validate_effective_selection', Mock())
    verify = Mock()
    monkeypatch.setattr('shared.sentinel_xdr.receipt.verify_review', verify)
    ctx = AddonContext(env={'DEFENDER_TENANT_ID': 'tenant'})
    monkeypatch.setattr(AddonContext, 'from_env', AsyncMock(return_value=ctx))
    submit = AsyncMock(return_value=[])
    monkeypatch.setattr('shared.sentinel_xdr.upload.submit_upload', submit)
    monkeypatch.setattr('shared.sentinel_xdr.upload.write_results', Mock())
    assert await upload_cli.main() == 0
    assert verify.call_args.kwargs['tenant_id'] == 'tenant'
    assert submit.call_args.args[0].env['DEFENDER_TENANT_ID'] == 'tenant'


def test_upload_cli_uses_installed_shared_package():
    from pathlib import Path
    assert 'sys.path.insert' not in Path('utilities/defender-custom-detection-upload.py').read_text()


@pytest.mark.asyncio
@pytest.mark.parametrize("eligible", [True, False])
async def test_upload_stage_http_preserves_receipt_and_frozen_selection(tmp_path, monkeypatch, eligible):
    import hashlib
    import json
    from unittest.mock import AsyncMock
    import api.actions as actions
    from shared.addons.context import AddonContext
    from shared.sentinel_xdr import receipt
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(receipt, '_default_store', receipt.ReceiptStore(tmp_path / 'receipts'))
    run_id = '20260925T000000Z-12345678'
    folder = tmp_path / 'outputs' / 'sentinel-xdr' / run_id
    folder.mkdir(parents=True)
    guid = '00000000-0000-0000-0000-000000000001'
    query = b'// VERDICT: EXACT\nDeviceEvents | take 1'
    (folder / 'rule.kql').write_bytes(query)
    row = dict(source_rule_id=guid, display_name='Rule', kind='Scheduled' if eligible else 'NRT',
               query_file='rule.kql', query_sha256=hashlib.sha256(query).hexdigest(),
               translation_verdict='EXACT', source=dict(queryFrequency='PT1H', severity='Medium'))
    (folder / 'manifest.json').write_text(json.dumps(dict(schema_version=1, rules=[row])))
    ctx = AddonContext(env={'DEFENDER_TENANT_ID': 'tenant'})
    monkeypatch.setenv('DEFENDER_TENANT_ID', 'tenant')
    monkeypatch.setattr(AddonContext, 'from_env', AsyncMock(return_value=ctx))
    payload = await actions.stage_action(ADDON.id, actions.RunBody(
        params={'run_id': run_id, 'accept_unvalidated': True}))
    assert payload['staged'] is True
    assert bool(payload['stage_token']) is eligible
    assert payload['frozen_input_text'] == 'source_rule_id\n' + (guid + '\n' if eligible else '')
    assert payload['rows'][0]['outcome'] == ('eligible' if eligible else 'unsupported_schedule')
    selected = resolve_upload_targets({'run_id': run_id, 'stage_token': payload['stage_token'],
                                      'accept_unvalidated': True}, payload['frozen_input_text']) if eligible else []
    assert selected == ([guid] if eligible else [])


@pytest.fixture
def real_cli_run(upload_cli, tmp_path, monkeypatch):
    import hashlib
    import json
    from types import SimpleNamespace
    from unittest.mock import AsyncMock
    from shared.addons.context import AddonContext
    from shared.sentinel_xdr import receipt
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('DEFENDER_TENANT_ID', 'tenant')
    monkeypatch.setattr('shared.config.load_bootstrap_identity', lambda: None)
    monkeypatch.setattr(receipt, '_default_store', receipt.ReceiptStore(tmp_path / 'receipts'))
    folder = tmp_path / 'run'
    folder.mkdir()
    query = b'DeviceEvents | take 1'
    (folder / 'rule.kql').write_bytes(query)
    ids = [f'00000000-0000-0000-0000-{n:012}' for n in (1, 2)]
    rows = [dict(source_rule_id=ids[0], display_name='Rule', kind='Scheduled',
                 query_file='rule.kql', query_sha256=hashlib.sha256(query).hexdigest(),
                 translation_verdict='EXACT', source=dict(queryFrequency='PT1H', severity='Medium')),
            dict(source_rule_id=ids[1], query_file=None, query_sha256=None, status='skipped_no_query')]
    (folder / 'manifest.json').write_text(json.dumps(dict(schema_version=1, rules=rows)))
    graph = SimpleNamespace(list_detection_rules=AsyncMock(return_value=[]),
                            create_detection_rule=AsyncMock(side_effect=lambda body: body))
    ctx = AddonContext(env={'DEFENDER_TENANT_ID': 'tenant', 'DEFENDER_RW_CLIENT_ID': 'synthetic',
                           'DEFENDER_RW_CLIENT_SECRET': 'synthetic'}, graph=graph)
    unlock = AsyncMock()
    monkeypatch.setattr('shared.config.ensure_secrets_loaded', unlock)
    monkeypatch.setattr('shared.secrets.unlock_rw', unlock)
    monkeypatch.setattr('shared.config.load', lambda: None)
    monkeypatch.setattr(AddonContext, 'from_env', AsyncMock(return_value=ctx))
    return folder, rows, graph, unlock


@pytest.mark.asyncio
async def test_real_cli_mixed_explicit_subset_submits_unchanged(upload_cli, real_cli_run, monkeypatch, capsys):
    import json
    folder, rows, graph, unlock = real_cli_run
    argv = ['upload', '--input-dir', str(folder), '--accept-unvalidated', '--json']
    for row in rows:
        argv += ['--rule-id', row['source_rule_id']]
    monkeypatch.setattr('sys.argv', argv)
    assert await upload_cli.main() == 0
    preview = json.loads(capsys.readouterr().out)
    assert (preview['eligible_count'], preview['rejected_count']) == (1, 1)
    unlock.assert_not_called()
    graph.list_detection_rules.assert_not_called()
    monkeypatch.setattr('sys.argv', argv + ['--submit', '--stage-token', preview['stage_token']])
    assert await upload_cli.main() == 0
    result = json.loads(capsys.readouterr().out)
    assert [r['target_id'] for r in result['results']] == [rows[0]['source_rule_id']]
    graph.create_detection_rule.assert_awaited_once()


@pytest.mark.asyncio
async def test_real_cli_dash_leading_first_token_still_submits(upload_cli, real_cli_run, monkeypatch, capsys):
    import json
    import secrets
    real = secrets.token_urlsafe
    calls = []

    def fake(nbytes=None):
        calls.append(nbytes)
        return "-" + "A" * 42 if len(calls) == 1 else real(nbytes)

    monkeypatch.setattr(secrets, "token_urlsafe", fake)
    folder, rows, graph, unlock = real_cli_run
    argv = ['upload', '--input-dir', str(folder), '--accept-unvalidated', '--json']
    for row in rows:
        argv += ['--rule-id', row['source_rule_id']]
    monkeypatch.setattr('sys.argv', argv)
    assert await upload_cli.main() == 0
    preview = json.loads(capsys.readouterr().out)
    assert not preview['stage_token'].startswith('-')
    monkeypatch.setattr('sys.argv', argv + ['--submit', '--stage-token', preview['stage_token']])
    assert await upload_cli.main() == 0
    graph.create_detection_rule.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize('kind,outcome', [('queryless', 'skipped_no_query'),
    ('unvalidated', 'unvalidated_query'), ('schedule', 'unsupported_schedule')])
@pytest.mark.parametrize('json_output', [False, True])
async def test_real_cli_zero_eligible_diagnostics(upload_cli, real_cli_run, monkeypatch, capsys, kind, outcome, json_output):
    import json
    folder, rows, graph, unlock = real_cli_run
    row = rows[1] if kind == 'queryless' else rows[0]
    if kind == 'schedule':
        row['source']['queryFrequency'] = 'PT5M'
    (folder / 'manifest.json').write_text(json.dumps(dict(schema_version=1, rules=[row])))
    argv = ['upload', '--input-dir', str(folder)]
    if kind == 'schedule':
        argv += ['--accept-unvalidated']
    monkeypatch.setattr('sys.argv', argv + (['--json'] if json_output else []))
    assert await upload_cli.main() == 0
    output = capsys.readouterr().out
    if json_output:
        preview = json.loads(output)
        assert (preview['total_count'], preview['eligible_count'], preview['rejected_count']) == (1, 0, 1)
        assert not preview['stage_token'] and preview['rows'][0]['outcome'] == outcome
    else:
        assert 'Total: 1; eligible: 0; rejected: 1' in output
        assert outcome in output and 'Submit unavailable' in output
    assert not (folder.parent / 'receipts').exists()
    monkeypatch.setattr('sys.argv', argv + ['--submit', '--stage-token', 'x' * 43])
    with pytest.raises(ValueError):
        await upload_cli.main()
    unlock.assert_not_called()
    graph.list_detection_rules.assert_not_called()
    graph.create_detection_rule.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize('kind,outcome', [('queryless', 'skipped_no_query'),
    ('unvalidated', 'unvalidated_query'), ('schedule', 'unsupported_schedule')])
async def test_zero_eligible_http_diagnostics_no_job(real_cli_run, tmp_jobs_dir, monkeypatch, kind, outcome):
    import json
    import httpx
    from fastapi import FastAPI
    import api.actions as actions
    folder, rows, graph, unlock = real_cli_run
    run_id = '20260925T000000Z-12345678'
    root = folder.parent / 'outputs' / 'sentinel-xdr'
    root.mkdir(parents=True)
    published = root / run_id
    folder.rename(published)
    row = rows[1] if kind == 'queryless' else rows[0]
    if kind == 'schedule':
        row['source']['queryFrequency'] = 'PT5M'
    (published / 'manifest.json').write_text(json.dumps(dict(schema_version=1, rules=[row])))
    params = dict(run_id=run_id, accept_unvalidated=kind == 'schedule')
    jobs = tmp_jobs_dir
    monkeypatch.setattr('api.secrets.rw_is_unlocked', lambda: True)
    monkeypatch.setattr('api.secrets.touch_rw_activity', lambda: None)
    app = FastAPI()
    app.include_router(actions.router, prefix='/api/actions')
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        response = await client.post(f'/api/actions/{ADDON.id}/stage', json={'params': params})
        assert response.status_code == 200
        preview = response.json()
        assert (preview['total_count'], preview['eligible_count'], preview['rejected_count']) == (1, 0, 1)
        assert preview['rows'][0]['outcome'] == outcome
        assert not preview['stage_token'] and preview['selected_ids'] == []
        assert not (folder.parent / 'receipts').exists()
        response = await client.post(f'/api/actions/{ADDON.id}/submit', json=dict(confirm=True,
            params={**params, 'stage_token': ''}, input_text=preview['frozen_input_text']))
        assert response.status_code == 422
    assert not jobs.exists() or not list(jobs.iterdir())
    graph.list_detection_rules.assert_not_called()
    graph.create_detection_rule.assert_not_called()


@pytest.mark.asyncio
async def test_mixed_selector_over_http_creates_only_frozen_eligible_job(real_cli_run, tmp_jobs_dir, monkeypatch):
    import httpx
    from fastapi import FastAPI
    import api.actions as actions
    folder, rows, graph, unlock = real_cli_run
    run_id = '20260925T000000Z-12345678'
    root = folder.parent / 'outputs' / 'sentinel-xdr'
    root.mkdir(parents=True)
    folder.rename(root / run_id)
    monkeypatch.setattr('api.secrets.rw_is_unlocked', lambda: True)
    monkeypatch.setattr('api.secrets.touch_rw_activity', lambda: None)
    events = []
    monkeypatch.setattr('shared.audit.append_audit_event', events.append)
    params = dict(run_id=run_id, accept_unvalidated=True,
                  rule_ids=','.join(row['source_rule_id'] for row in rows))
    app = FastAPI()
    app.include_router(actions.router, prefix='/api/actions')
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        response = await client.post(f'/api/actions/{ADDON.id}/stage', json={'params': params})
        assert response.status_code == 200
        preview = response.json()
        assert (preview['eligible_count'], preview['rejected_count']) == (1, 1)
        graph.list_detection_rules.assert_not_called()
        response = await client.post(f'/api/actions/{ADDON.id}/submit', json=dict(confirm=True,
            params={**params, 'stage_token': preview['stage_token']}, input_text=preview['frozen_input_text']))
        assert response.status_code == 202, response.text
        submitted = response.json()
        assert submitted['target_count'] == 1
        await actions._JOBS[submitted['job_id']]
        response = await client.get(f'/api/actions/{ADDON.id}/jobs/{submitted["job_id"]}')
        assert response.status_code == 200
        job = response.json()
        assert job['state'] == 'done'
        assert [row['target_id'] for row in job['targets']] == [rows[0]['source_rule_id']]
        assert events[-1].target_count == 1
        graph.create_detection_rule.assert_awaited_once()
