import asyncio

import pytest
from fastapi import HTTPException

from api.actions import _REGISTRY, resolve_action, RunBody, _check_write_gates, list_actions
from shared.addons.spec import AddonSpec


def test_legacy_registry_entries_still_resolve():
    # every existing ActionSpec id must still resolve — this task must not remove any
    for spec in _REGISTRY:
        resolved = resolve_action(spec.id)
        assert resolved is not None


def test_native_addon_resolves_by_id():
    resolved = resolve_action("risky-user-check")
    assert resolved is not None


def test_unknown_action_id_resolves_to_none():
    assert resolve_action("does-not-exist") is None


def _rw_addon_spec():
    return AddonSpec(id="x", title="X", category="response", tier="rw",
                      run=lambda ctx, **p: None, summary="s")


@pytest.mark.asyncio
async def test_submit_without_confirm_raises_422():
    with pytest.raises(HTTPException) as exc:
        await _check_write_gates(_rw_addon_spec(), RunBody(confirm=False))
    assert exc.value.status_code == 422


@pytest.mark.asyncio
async def test_submit_rw_tier_locked_raises_409(monkeypatch):
    import api.secrets as secrets_mod
    monkeypatch.setattr(secrets_mod, "rw_is_unlocked", lambda: False)
    with pytest.raises(HTTPException) as exc:
        await _check_write_gates(_rw_addon_spec(), RunBody(confirm=True))
    assert exc.value.status_code == 409


def test_stage_raises_500_when_addon_missing_dry_run_param(monkeypatch):
    """An rw addon whose run() absorbs dry_run via **params (not a named kwarg) must
    raise 500 at STAGE — silently dropping dry_run=True would execute a live write."""
    async def bad_run(ctx, **params):
        return []  # never reached — 500 fires before dispatch
    import api.actions as act
    fake_spec = act.AddonSpec(id="fake-bad-drrun", title="Bad", category="response",
                               tier="rw", run=bad_run, summary="s")
    monkeypatch.setitem(act._ADDONS_BY_ID, "fake-bad-drrun", fake_spec)
    monkeypatch.setitem(act._ALL_SPECS_BY_ID, "fake-bad-drrun", fake_spec)
    with pytest.raises(act.HTTPException) as exc:
        asyncio.run(act.stage_action("fake-bad-drrun", RunBody(params={})))
    assert exc.value.status_code == 500
    assert "dry_run" in exc.value.detail


def test_stage_calls_run_with_dry_run_true(monkeypatch):
    calls = []
    async def fake_run(ctx, *, dry_run=False, **params):
        calls.append(dry_run)
        return [{"device_id": "x"}]
    import api.actions as act
    fake_spec = act.AddonSpec(id="fake-rw", title="Fake", category="response", tier="rw", run=fake_run, summary="s")
    monkeypatch.setitem(act._ADDONS_BY_ID, "fake-rw", fake_spec)
    monkeypatch.setitem(act._ALL_SPECS_BY_ID, "fake-rw", fake_spec)
    result = asyncio.run(act.stage_action("fake-rw", RunBody(params={})))
    assert calls == [True]
    assert result["staged"] is True
    assert result["output"] == "csv"


@pytest.mark.asyncio
async def test_submit_calls_run_with_dry_run_false_and_requires_confirm(monkeypatch, tmp_jobs_dir):
    import json as _json
    import api.actions as act
    import api.secrets as sec
    calls = []

    async def fake_run(ctx, *, dry_run=False, **params):
        calls.append(dry_run)
        return [{"device_id": "x"}]

    fake_spec = act.AddonSpec(id="fake-rw2", title="Fake", category="response", tier="rw",
                               run=fake_run, summary="s")
    monkeypatch.setitem(act._ADDONS_BY_ID, "fake-rw2", fake_spec)
    monkeypatch.setitem(act._ALL_SPECS_BY_ID, "fake-rw2", fake_spec)
    monkeypatch.setattr(sec, "rw_is_unlocked", lambda: True)
    monkeypatch.setattr(sec, "touch_rw_activity", lambda: None)
    monkeypatch.setattr("shared.audit.append_audit_event", lambda ev: None)

    # 422 without confirm
    with pytest.raises(HTTPException) as exc:
        await act.submit_action("fake-rw2", RunBody(confirm=False))
    assert exc.value.status_code == 422

    # 202 with confirm, dry_run=False
    resp = await act.submit_action("fake-rw2", RunBody(confirm=True))
    assert resp.status_code == 202
    data = _json.loads(resp.body)
    await act._JOBS[data["job_id"]]
    assert calls == [False]


@pytest.mark.asyncio
async def test_list_actions_includes_seven_real_hunt_addons():
    ids = {a["id"] for a in (await list_actions())["actions"]}
    assert {i for i in ids if i.startswith("hunt-")} == {
        "hunt-identity", "hunt-host", "hunt-url", "hunt-ip", "hunt-hash",
        "hunt-alerts-rollup", "hunt-lateral-movement",
    }


def test_list_actions_addon_carries_chain_metadata():
    result = asyncio.run(list_actions())
    by_id = {a["id"]: a for a in result["actions"]}
    # risky-user-check's chain target (disable-entra-user) is in _REGISTRY_BY_ID, so this
    # verifies the merged lookup works but does not exercise an addon-only chain target.
    # No addon-only chain targets exist in _CHAINS yet — add a new assertion here when one is
    # introduced (e.g., after a later change retires the shadowed entries and new chains are wired).
    assert "chains" in by_id["risky-user-check"]
    assert by_id["risky-user-check"]["chains"][0]["target"] == "disable-entra-user"
    # Verify the chain title lookup didn't KeyError on the merged dict (structural: passes means
    # all_specs = {**_REGISTRY_BY_ID, **_ADDONS_BY_ID} resolved the target title without error)
    assert by_id["risky-user-check"]["chains"][0]["target_title"]  # non-empty string


def test_no_id_appears_in_both_registries():
    # Regression guard for PR #242 findings #7/#8 — the duplication that made
    # _validate_chains vacuous and the resolve_action comment false.
    from api.actions import _REGISTRY_BY_ID, _ADDONS_BY_ID
    collisions = set(_REGISTRY_BY_ID) & set(_ADDONS_BY_ID)
    assert collisions == set(), f"id(s) registered in both registries: {collisions}"


def test_validate_chains_checks_the_merged_registry():
    from api.actions import _CHAINS, _ALL_SPECS_BY_ID
    for src_id, specs in _CHAINS.items():
        assert src_id in _ALL_SPECS_BY_ID
        for c in specs:
            assert c.target in _ALL_SPECS_BY_ID


def test_stage_action_with_stage_run_false_returns_preview_not_run(monkeypatch):
    """stage_run=False on an rw addon must make STAGE return the param-echo preview
    WITHOUT calling run(). This guards the semantic inversion: if 'not spec.stage_run'
    were accidentally written as 'spec.stage_run', STAGE would call live containment."""
    ran = {"called": False}
    async def fake_run(ctx, *, dry_run=False, **params):
        ran["called"] = True
        return [{"device_id": "x"}]

    import api.actions as act
    from shared.addons.spec import ParamSpec as AddonParamSpec
    fake_spec = act.AddonSpec(
        id="preview-only", title="Preview Only", category="response", tier="rw",
        run=fake_run, summary="s",
        stage_run=False,
        confirm_phrase="This would do something irreversible.",
        params=(AddonParamSpec("device_ids", "str", "Device IDs", required=True),),
    )
    monkeypatch.setitem(act._ADDONS_BY_ID, "preview-only", fake_spec)
    monkeypatch.setitem(act._ALL_SPECS_BY_ID, "preview-only", fake_spec)
    result = asyncio.run(act.stage_action("preview-only", act.RunBody(params={"device_ids": "abc"})))
    assert ran["called"] is False
    assert result["staged"] is True
    assert "abc" in result["text"]


def test_submit_addon_with_requires_admin_ack_but_no_admin_ack_raises_422(monkeypatch):
    """requires_admin_ack=True on a real AddonSpec (not a Mock) must trigger the gate.
    Guards regression where getattr() shadowed the field lookup."""
    import api.actions as act

    async def fake_run(ctx, *, dry_run: bool = False, **p):
        return [{"id": "x"}]

    fake_spec = act.AddonSpec(
        id="rce-addon", title="RCE Addon", category="response", tier="rw",
        run=fake_run, summary="s", requires_admin_ack=True,
    )
    monkeypatch.setitem(act._ADDONS_BY_ID, "rce-addon", fake_spec)
    monkeypatch.setitem(act._ALL_SPECS_BY_ID, "rce-addon", fake_spec)
    monkeypatch.setattr("api.secrets.rw_is_unlocked", lambda: True)

    with pytest.raises(act.HTTPException) as exc:
        asyncio.run(act.submit_action("rce-addon", act.RunBody(confirm=True, admin_ack=False)))
    assert exc.value.status_code == 422


def test_action_public_addon_surfaces_all_three_new_fields():
    """_action_public must include requires_admin_ack, emits_per_target_progress,
    and job_id_kwarg for an AddonSpec — not just for ActionSpec."""
    from api.actions import _action_public
    from shared.addons.spec import AddonSpec

    async def fake_run(ctx, *, dry_run: bool = False, **p):
        return []

    spec = AddonSpec(
        id="full-spec", title="Full Spec", category="response", tier="rw",
        run=fake_run, summary="s",
        requires_admin_ack=True,
        emits_per_target_progress=True,
        job_id_kwarg="job_id",
    )
    public = _action_public(spec)
    assert public.get("requires_admin_ack") is True
    assert public.get("emits_per_target_progress") is True
    assert public.get("job_id_kwarg") == "job_id"


_MANIFEST_IDS = ["00000000-0000-0000-0000-000000000001", "00000000-0000-0000-0000-000000000002"]


def _manifest_spec(resolver, run=None):
    from unittest.mock import AsyncMock
    from shared.addons.spec import InputSpec, ParamSpec
    return AddonSpec(
        id="upload-test", title="Upload", category="utility", summary="test", tier="rw",
        run=run or AsyncMock(return_value=[]),
        input=InputSpec("csv", "Rules", id_columns=("source_rule_id",), optional_at_stage=True),
        params=(ParamSpec("review_token", "str", "Token", required=True, hidden=True),
                ParamSpec("limit", "int", "Limit")), target_resolver=resolver,
    )


@pytest.mark.asyncio
async def test_manifest_target_resolver_preseeds_guid_rows(monkeypatch, tmp_jobs_dir):
    import json
    import api.actions as act
    from unittest.mock import AsyncMock
    events = []
    seen = []
    def resolver(params, text):
        seen.append((params, text))
        return _MANIFEST_IDS
    run = AsyncMock(return_value=[{"target_id": tid, "status": "ok"} for tid in _MANIFEST_IDS])
    spec = _manifest_spec(resolver, run)
    monkeypatch.setitem(act._ALL_SPECS_BY_ID, spec.id, spec)
    monkeypatch.setattr("api.secrets.rw_is_unlocked", lambda: True)
    monkeypatch.setattr("api.secrets.touch_rw_activity", lambda: None)
    monkeypatch.setattr("shared.audit.append_audit_event", events.append)
    response = await act.submit_action(spec.id, RunBody(confirm=True, params={"review_token": "fresh", "limit": "2"}))
    assert response.status_code == 202
    body = json.loads(response.body)
    assert body["target_count"] == 2
    job = act._read_job_file(body["job_id"])
    assert [(row["target_id"], row["status"]) for row in job["targets"]] == [(tid, "pending") for tid in _MANIFEST_IDS]
    assert seen == [({"review_token": "fresh", "limit": 2}, None)]
    await act._JOBS[body["job_id"]]
    assert len(events) == 1
    assert events[0].target_count == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["stale", "input", "empty", "duplicate", "params"])
async def test_manifest_preflight_errors_have_no_side_effects(monkeypatch, tmp_jobs_dir, failure):
    import api.actions as act
    from shared.addons.inputs import AddonInputError
    from unittest.mock import AsyncMock
    events = []
    calls = []
    def resolver(params, text):
        calls.append(params)
        if failure == "stale":
            raise ValueError("stale review token")
        if failure == "input":
            raise AddonInputError("invalid manifest")
        return [] if failure == "empty" else [_MANIFEST_IDS[0]] * 2
    run = AsyncMock()
    spec = _manifest_spec(resolver, run)
    monkeypatch.setitem(act._ALL_SPECS_BY_ID, spec.id, spec)
    monkeypatch.setattr("api.secrets.rw_is_unlocked", lambda: True)
    monkeypatch.setattr("shared.audit.append_audit_event", events.append)
    with pytest.raises(HTTPException) as exc:
        await act.submit_action(spec.id, RunBody(confirm=True, params={} if failure == "params" else {"review_token": "token"}))
    assert exc.value.status_code == 422
    assert not tmp_jobs_dir.exists() or list(tmp_jobs_dir.iterdir()) == []
    assert events == []
    run.assert_not_called()
    if failure == "params":
        assert calls == []


def test_hidden_params_public_shape_is_opt_in():
    from api.actions import _action_public
    public = _action_public(_manifest_spec(lambda params, text: _MANIFEST_IDS))
    assert public["params"][0]["hidden"] is True
    assert "hidden" not in public["params"][1]


def test_addon_without_resolver_still_parses_csv():
    from api.actions import _extract_addon_targets
    from shared.addons.spec import InputSpec
    spec = AddonSpec(id="csv", title="CSV", category="utility", run=lambda: None, summary="s",
                     tier="rw", input=InputSpec("csv", "Rules", id_columns=("source_rule_id",)))
    assert _extract_addon_targets(spec, RunBody(input_text="source_rule_id\na\nb\n")) == ["a", "b"]


def test_manifest_resolver_preserves_resume_targets(monkeypatch):
    from dataclasses import replace
    from unittest.mock import Mock
    import api.actions as act
    resolver = Mock(side_effect=AssertionError("resume must not resolve again"))
    spec = replace(_manifest_spec(resolver), job_id_kwarg="job_id")
    monkeypatch.setattr(act, "_read_job_file", lambda job_id: {
        "action_id": spec.id, "targets": [
            {"target_id": _MANIFEST_IDS[0], "status": "ok"},
            {"target_id": _MANIFEST_IDS[1], "status": "pending"},
        ],
    })
    assert act._extract_addon_targets(spec, RunBody(params={"resume_job_id": _MANIFEST_IDS[0]})) == [_MANIFEST_IDS[1]]
    resolver.assert_not_called()

@pytest.mark.asyncio
@pytest.mark.parametrize('failure', ['mutated', 'expired', 'success'])
async def test_real_upload_mutated_receipt_refused_before_job(monkeypatch, tmp_jobs_dir, tmp_path, failure):
    import hashlib
    import json
    from unittest.mock import AsyncMock
    from shared.addons.context import AddonContext
    from shared.sentinel_xdr import receipt
    from shared.sentinel_xdr.upload import stage_upload
    from utilities.defender_custom_detection_upload_addon import ADDON
    import api.actions as act
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('DEFENDER_TENANT_ID', 'tenant')
    monkeypatch.setattr(receipt, '_default_store', receipt.ReceiptStore(tmp_path/'receipts'))
    run_id = '20260925T000000Z-12345678'
    folder = tmp_path/'outputs'/'sentinel-xdr'/run_id
    folder.mkdir(parents=True)
    query = b'// VERDICT: EXACT\nDeviceEvents | take 1'
    (folder/'r.kql').write_bytes(query)
    row = dict(source_rule_id=_MANIFEST_IDS[0], display_name='Rule', kind='Scheduled', query_file='r.kql', query_sha256=hashlib.sha256(query).hexdigest(), translation_verdict='EXACT', source=dict(queryFrequency='PT1H', severity='Medium'))
    (folder/'manifest.json').write_text(json.dumps(dict(schema_version=1, rules=[row])))
    ctx = AddonContext(env={'DEFENDER_TENANT_ID':'tenant'})
    preview = stage_upload(ctx, folder, rule_ids=None, enable=False, allow_approximate=False, frequency=None, accept_unvalidated=True, accept_lookback=False)
    monkeypatch.setitem(act._ALL_SPECS_BY_ID, ADDON.id, ADDON)
    monkeypatch.setattr('api.secrets.rw_is_unlocked', lambda: True)
    if failure == 'mutated':
        (folder/'r.kql').write_text('mutated')
    elif failure == 'expired':
        from datetime import datetime, timedelta, timezone
        receipt._default_store.now = lambda: datetime.now(timezone.utc) + timedelta(hours=1)
    if failure == 'success':
        from types import SimpleNamespace
        events = []
        ctx.env.update(DEFENDER_RW_CLIENT_ID='rw', DEFENDER_RW_CLIENT_SECRET='secret')
        ctx.graph = SimpleNamespace(list_detection_rules=AsyncMock(return_value=[]),
                                    create_detection_rule=AsyncMock(side_effect=lambda payload: payload))
        monkeypatch.setattr(AddonContext, 'from_env', AsyncMock(return_value=ctx))
        monkeypatch.setattr('api.secrets.touch_rw_activity', lambda: None)
        monkeypatch.setattr('shared.audit.append_audit_event', events.append)
        response = await act.submit_action(ADDON.id, RunBody(confirm=True, params={'run_id': run_id, 'stage_token': preview['stage_token'], 'accept_unvalidated': True}, input_text=preview['frozen_input_text']))
        body = json.loads(response.body)
        assert body['target_count'] == 1
        await act._JOBS[body['job_id']]
        job = act._read_job_file(body['job_id'])
        assert [(r['target_id'], r['status']) for r in job['targets']] == [(_MANIFEST_IDS[0], 'ok')]
        assert job['state'] == 'done'
        assert job['result']['status'] == 'ok'
        assert (job['result']['success_count'], job['result']['error_count']) == (1, 0)
        assert job['result']['rows'][0]['target_id'] == _MANIFEST_IDS[0]
        assert job['result']['rows'][0]['outcome'] == 'created'
        assert len(events) == 1 and events[0].target_count == 1
        ctx.graph.create_detection_rule.assert_awaited_once()
        return
    graph_calls = AsyncMock(side_effect=AssertionError('preflight reached Graph'))
    monkeypatch.setattr('shared.platform.graph.GraphClient.list_detection_rules', graph_calls)
    with pytest.raises(HTTPException) as exc:
        await act.submit_action(ADDON.id, RunBody(confirm=True, params={'run_id':run_id,'stage_token':preview['stage_token'], 'accept_unvalidated':True}, input_text=preview['frozen_input_text']))
    assert exc.value.status_code == 422
    assert not tmp_jobs_dir.exists() or not list(tmp_jobs_dir.iterdir())

    graph_calls.assert_not_called()

@pytest.mark.asyncio
async def test_offline_bridge_stage_submit_poll_contract(monkeypatch, tmp_path, tmp_jobs_dir):
    """Exercise real registry dispatch with synthetic ARM and Graph clients only."""
    from typing import Any, cast
    import json
    from types import SimpleNamespace
    from unittest.mock import AsyncMock
    from shared.addons.context import AddonContext
    from shared.sentinel_xdr import receipt
    import api.actions as act

    monkeypatch.chdir(tmp_path)
    for key, value in {'AZURE_SUBSCRIPTION_ID': 'sub', 'SENTINEL_RESOURCE_GROUP': 'rg',
                       'SENTINEL_WORKSPACE_NAME': 'workspace', 'DEFENDER_TENANT_ID': 'tenant'}.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(receipt, '_default_store', receipt.ReceiptStore(tmp_path / 'receipts'))
    ids = [f'00000000-0000-0000-0000-{n:012}' for n in (1, 2, 3)]
    async def paginate(*args, **kwargs):
        for n, guid in enumerate(ids):
            yield {'name': guid, 'kind': 'Scheduled', 'properties': {
                'displayName': f'Synthetic {n}', 'severity': 'Medium',
                'queryFrequency': 'PT1H', 'queryPeriod': 'PT1H',
                **({'query': 'DeviceEvents | take 1'} if n < 2 else {})}}
    graph = SimpleNamespace(list_detection_rules=AsyncMock(return_value=[]),
                            create_detection_rule=AsyncMock(side_effect=lambda body: body),
                            get_detection_rule=AsyncMock(return_value=None),
                            run_hunting_query_with_schema=AsyncMock(return_value={'schema': [
                                {'name': name} for name in ('Timestamp', 'ReportId', 'DeviceId', 'TenantId')]}))
    ctx = AddonContext(env={'DEFENDER_TENANT_ID': 'tenant', 'DEFENDER_RW_CLIENT_ID': 'fake-rw',
                           'DEFENDER_RW_CLIENT_SECRET': 'synthetic'},
                       sentinel_arm=cast(Any, SimpleNamespace(paginate=paginate)), graph=cast(Any, graph))
    monkeypatch.setattr(AddonContext, 'from_env', AsyncMock(return_value=ctx))
    monkeypatch.setattr('api.secrets.rw_is_unlocked', lambda: True)
    monkeypatch.setattr('api.secrets.touch_rw_activity', lambda: None)
    events = []
    monkeypatch.setattr('shared.audit.append_audit_event', events.append)
    bridged = await act.run_action('sentinel-analytics-bridge', RunBody(params={'validate_target': True}))
    run_id = bridged['rows'][0]['run_id']
    folder = tmp_path / 'outputs' / 'sentinel-xdr' / run_id
    manifest_bytes = (folder / 'manifest.json').read_bytes()
    params = {'run_id': run_id, 'accept_lookback': True}
    preview = await act.stage_action('defender-custom-detection-upload', RunBody(params=params))
    assert preview['frozen_input_text'].splitlines() == ['source_rule_id', *ids[:2]]
    assert any(row['outcome'] == 'skipped_no_query' for row in preview['rows'])
    assert graph.run_hunting_query_with_schema.await_count == 2
    graph.list_detection_rules.assert_not_called()
    graph.create_detection_rule.assert_not_called()
    query_file = folder / json.loads(manifest_bytes)['rules'][0]['query_file']
    query_bytes = query_file.read_bytes()
    query_file.write_bytes(b'mutated synthetic query')
    with pytest.raises(HTTPException) as exc:
        await act.submit_action('defender-custom-detection-upload', RunBody(confirm=True,
            params={**params, 'stage_token': preview['stage_token']}, input_text=preview['frozen_input_text']))
    assert exc.value.status_code == 422
    assert not tmp_jobs_dir.exists() or not list(tmp_jobs_dir.iterdir())
    graph.create_detection_rule.assert_not_called()
    query_file.write_bytes(query_bytes)
    # Selection is receipt-bound: restage the chosen subset before submitting.
    subset_params = {**params, 'rule_ids': ','.join([ids[0], ids[2]])}
    subset = await act.stage_action('defender-custom-detection-upload', RunBody(params=subset_params))
    response = await act.submit_action('defender-custom-detection-upload', RunBody(confirm=True,
        params={**subset_params, 'stage_token': subset['stage_token']}, input_text=subset['frozen_input_text']))
    submitted = json.loads(bytes(response.body))
    assert submitted['target_count'] == 1
    pending = await act.get_job('defender-custom-detection-upload', submitted['job_id'])
    assert [row['target_id'] for row in pending['targets']] == ids[:1]
    await act._JOBS[submitted['job_id']]
    polled = await act.get_job('defender-custom-detection-upload', submitted['job_id'])
    assert polled['state'] == 'done'
    assert [row['target_id'] for row in polled['targets']] == ids[:1]
    assert events[-1].target_count == 1
    graph.create_detection_rule.assert_awaited_once()
    assert graph.create_detection_rule.call_args.args[0]['status'] == 'disabled'
    assert (folder / 'manifest.json').read_bytes() == manifest_bytes
    assert query_file.read_bytes() == query_bytes
    graph.create_detection_rule.side_effect = [dict(id=ids[0]), ValueError('synthetic create failure')]
    all_preview = await act.stage_action('defender-custom-detection-upload', RunBody(params=params))
    response = await act.submit_action('defender-custom-detection-upload', RunBody(confirm=True,
        params={**params, 'stage_token': all_preview['stage_token']}, input_text=all_preview['frozen_input_text']))
    mixed = json.loads(bytes(response.body))
    await act._JOBS[mixed['job_id']]
    polled = await act.get_job('defender-custom-detection-upload', mixed['job_id'])
    assert polled['state'] == 'error'
    assert polled['result']['status'] == 'error'
    assert (polled['result']['success_count'], polled['result']['error_count']) == (1, 1)
    assert [row['status'] for row in polled['targets']] == ['ok', 'error']
    assert polled['result']['rows'][0]['outcome'] == 'created'
    assert events[-1].target_count == 2
