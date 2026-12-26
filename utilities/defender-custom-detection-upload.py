#!/usr/bin/env python3
"""Review a local bridge run; explicitly submit reviewed Defender detections."""
from __future__ import annotations
import argparse
import asyncio
import json
import os
from pathlib import Path



def parse_args():
    parser = argparse.ArgumentParser(description=__doc__, epilog='Stage is local and creates no detections. Submit requires the same options and review token; rules default to disabled.')
    parser.add_argument('--input-dir', type=Path, required=True, help='Published bridge run folder')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--stage', action='store_true', help='Review locally (default)')
    mode.add_argument('--submit', action='store_true', help='Create reviewed detections after RW unlock')
    parser.add_argument('--stage-token', default='', help='Token returned by Stage')
    parser.add_argument('--rule-id', action='append', help='Source GUID to select; repeat for a subset')
    parser.add_argument('--enable', action='store_true', help='Enable creations; requires target validation')
    parser.add_argument('--allow-approximate', action='store_true', help='Acknowledge approximate translations when enabling')
    parser.add_argument('--frequency', choices=('PT1H','PT3H','PT12H','P1D'), help='Override source frequency')
    parser.add_argument('--accept-unvalidated', action='store_true', help='Allow disabled rules without target validation')
    parser.add_argument('--accept-lookback', action='store_true', help='Acknowledge unmapped source lookback')
    parser.add_argument('--results-path', type=Path, help='Results JSON outside the bridge run')
    parser.add_argument('--json', action='store_true', help='Emit one JSON result object')
    args = parser.parse_args()
    if args.submit and not args.stage_token:
        parser.error('--submit requires --stage-token')
    return args


async def main() -> int:
    args = parse_args()
    from shared.addons.context import AddonContext
    from shared.audit import current_actor
    from shared.config import ensure_secrets_loaded, load_bootstrap_identity, load as load_config
    from shared.secrets import unlock_rw
    from shared.sentinel_xdr.receipt import read_selected_ids, verify_review
    from shared.sentinel_xdr.upload import frozen_csv, review_options, stage_upload, submit_upload, write_results, validate_effective_selection
    options = review_options(enable=args.enable, allow_approximate=args.allow_approximate,
                             frequency=args.frequency, accept_unvalidated=args.accept_unvalidated,
                             accept_lookback=args.accept_lookback)
    # Public bootstrap identity is local metadata; Stage never unlocks secrets.
    load_bootstrap_identity()
    tenant_id = os.environ.get('DEFENDER_TENANT_ID') or os.environ.get('AZURE_TENANT_ID')
    if not tenant_id:
        raise ValueError('Set DEFENDER_TENANT_ID or AZURE_TENANT_ID in the environment or app-packager.env before Stage or Submit')
    ctx = AddonContext(env=dict(os.environ))
    if not args.submit:
        result = stage_upload(ctx, args.input_dir, rule_ids=set(args.rule_id) if args.rule_id else None, **options)
        print(json.dumps(result) if args.json else '\n'.join([
            f"Total: {result['total_count']}; eligible: {result['eligible_count']}; rejected: {result['rejected_count']}",
            *[f"{row['source_rule_id']}: {row['outcome']} — {row['detail']}" for row in result['exclusions']],
            f"Selected: {', '.join(result['selected_ids'])}", f"Digest: {result['digest']}",
            *result['warnings'], f"Stage token: {result['stage_token']}" if result['stage_token'] else 'No eligible rules; Submit unavailable.']))
        return 0
    ids = read_selected_ids(args.stage_token)
    validate_effective_selection(args.input_dir, set(args.rule_id) if args.rule_id else None,
                                 ids, options, tenant_id=tenant_id)
    result_path = args.results_path or Path('outputs/sentinel-xdr-results') / args.input_dir.name / f'{args.stage_token}.json'
    if result_path.resolve().is_relative_to(args.input_dir.resolve()):
        raise ValueError('--results-path must be outside the immutable bridge run')
    verify_review(args.stage_token, args.input_dir, ids, options, actor=current_actor() or '',
                  tenant_id=tenant_id)
    await ensure_secrets_loaded()
    await unlock_rw()
    ctx = await AddonContext.from_env(load_config(), tier='rw')
    try:
        results = await submit_upload(ctx, args.input_dir, stage_token=args.stage_token, input_text=frozen_csv(ids), rule_ids=set(args.rule_id) if args.rule_id else None, **options)
        write_results(result_path, results, folder=args.input_dir)
        print(json.dumps({'results':results, 'results_path':str(result_path)}))
        return int(any(row['status'] == 'error' for row in results))
    finally:
        await ctx.aclose()


if __name__ == '__main__':
    raise SystemExit(asyncio.run(main()))
