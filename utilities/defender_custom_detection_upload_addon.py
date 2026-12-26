"""Stage and submit reviewed Defender custom detections."""
from shared.addons.spec import AddonSpec, ParamSpec
from shared.sentinel_xdr.upload import INPUT, review_options, resolve_upload_targets, run_folder, stage_upload, submit_upload


async def run(ctx, *, dry_run: bool, input_text: str | None = None, run_id: str,
              stage_token: str = '', rule_ids: str = '', enable: bool = False,
              allow_approximate: bool = False, frequency: str = '',
              accept_unvalidated: bool = False, accept_lookback: bool = False):
    folder = run_folder(run_id)
    subset = {v.strip() for v in rule_ids.split(',') if v.strip()} or None
    options = review_options(enable=enable, allow_approximate=allow_approximate, frequency=frequency or None,
                   accept_unvalidated=accept_unvalidated, accept_lookback=accept_lookback)
    if dry_run:
        return stage_upload(ctx, folder, rule_ids=subset, **options)
    return await submit_upload(ctx, folder, stage_token=stage_token, input_text=input_text or '', rule_ids=subset, **options)


ADDON = AddonSpec(
    id='defender-custom-detection-upload', title='Upload Defender Detections', category='utility',
    run=run, summary='Stage or create detections', tier='rw', input=INPUT,
    target_resolver=resolve_upload_targets, emits_per_target_progress=True, stage_run=True,
    confirm_phrase='create the selected Defender custom detections',
    params=(ParamSpec('run_id', 'str', 'Bridge run ID', required=True),
            ParamSpec('stage_token', 'str', 'Stage review token', hidden=True),
            ParamSpec('rule_ids', 'str', 'Source GUID subset'),
            ParamSpec('enable', 'bool', 'Enable created rules'),
            ParamSpec('allow_approximate', 'bool', 'Allow approximate translation'),
            ParamSpec('frequency', 'enum', 'Frequency override', choices=('PT1H', 'PT3H', 'PT12H', 'P1D')),
            ParamSpec('accept_unvalidated', 'bool', 'Accept unvalidated disabled rules'),
            ParamSpec('accept_lookback', 'bool', 'Accept unmapped lookback')))
