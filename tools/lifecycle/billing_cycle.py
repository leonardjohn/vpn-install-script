#!/usr/bin/env python3
"""CD4.7B2 candidate: pure, timezone-aware monthly VPN accounting.

No file mutation, network calls, firewall changes, service control or migration
of CD4.5 ledgers. A confirmed IANA time zone is mandatory for every policy.
"""
import argparse
import datetime as dt
import json
import re
import sys
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

MAX = 2**63-1
UTC = dt.timezone.utc
TZ_NAME = re.compile(r'(?:[A-Za-z0-9_+\-]+/)*[A-Za-z0-9_+\-]+\Z')
IFACE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}\Z')
GENERATION = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z')
POLICY_FIELDS = {'quota_bytes','reset_day','timezone'}
LEDGER_FIELDS = {'schema','source','policy','interface','generation','ifindex',
                 'rx','tx','upload','download','started','last_sample',
                 'period_start','period_end','discontinuities'}


def number(value, minimum=0, maximum=MAX):
    if type(value) is not int or not minimum<=value<=maximum:
        raise ValueError('invalid bounded integer')
    return value


def zone(name):
    if not isinstance(name,str) or len(name)>128 or not TZ_NAME.fullmatch(name):
        raise ValueError('explicit IANA timezone required')
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValueError('unknown timezone; verify zoneinfo data') from exc


def policy(quota_bytes, reset_day, timezone):
    number(quota_bytes,1)
    # Days 29–31 need a separate provider short-month policy. Do not guess.
    number(reset_day,1,28)
    zone(timezone)
    return {'quota_bytes':quota_bytes,'reset_day':reset_day,'timezone':timezone}


def validate_policy(value):
    if not isinstance(value,dict) or set(value)!=POLICY_FIELDS:
        raise ValueError('invalid explicit policy')
    return policy(value['quota_bytes'],value['reset_day'],value['timezone'])


def shifted_month(year,month,offset):
    index=year*12+month-1+offset
    y,m=divmod(index,12)
    if not 1<=y<=9999:
        raise ValueError('month outside supported calendar')
    return y,m+1


def midnight(year,month,day,tz):
    # Round-trip both folds. Ordinary local midnight has one unique instant;
    # ambiguous or skipped midnight requires a separately specified provider
    # policy, rather than silently resetting at an unintended instant.
    naive=dt.datetime(year,month,day)
    candidates=set()
    for fold in (0,1):
        aware=naive.replace(tzinfo=tz,fold=fold)
        as_utc=aware.astimezone(UTC)
        if as_utc.astimezone(tz).replace(tzinfo=None)==naive:
            candidates.add(int(as_utc.timestamp()))
    if len(candidates)!=1:
        raise ValueError('provider reset midnight is ambiguous or nonexistent')
    return candidates.pop()


def bounds(value,at):
    v=validate_policy(value)
    number(at)
    tz=zone(v['timezone'])
    try:
        local=dt.datetime.fromtimestamp(at,tz)
        y,m=local.year,local.month
        start=midnight(y,m,v['reset_day'],tz)
        if at<start:
            y,m=shifted_month(y,m,-1)
            start=midnight(y,m,v['reset_day'],tz)
        year,month=shifted_month(y,m,1)
        end=midnight(year,month,v['reset_day'],tz)
        if not start<=at<end:
            raise ValueError('invalid cycle boundary')
        return start,end
    except (OverflowError,OSError) as exc:
        raise ValueError('unsupported timestamp') from exc


def reading(value):
    if not isinstance(value,(tuple,list)) or len(value)!=4:
        raise ValueError('invalid counter reading')
    gen,index,rx,tx=value
    if not isinstance(gen,str) or not GENERATION.fullmatch(gen):
        raise ValueError('invalid counter generation')
    return gen,number(index,1),number(rx),number(tx)


def iface(value):
    if not isinstance(value,str) or value=='lo' or not IFACE.fullmatch(value):
        raise ValueError('invalid non-loopback interface')
    return value


def validate(ledger):
    if not isinstance(ledger,dict) or set(ledger)!=LEDGER_FIELDS or ledger['schema']!=3             or ledger['source']!='vpn-ports':
        raise ValueError('invalid billing-aware ledger; no implicit migration')
    v=validate_policy(ledger['policy'])
    iface(ledger['interface'])
    reading((ledger['generation'],ledger['ifindex'],ledger['rx'],ledger['tx']))
    for k in ('started','last_sample','upload','download','period_start','period_end','discontinuities'):
        number(ledger[k])
    number(ledger['upload']+ledger['download'])
    if not ledger['started']<=ledger['last_sample']:
        raise ValueError('invalid ledger chronology')
    if (ledger['period_start'],ledger['period_end'])!=bounds(v,ledger['last_sample']):
        raise ValueError('ledger period mismatch')
    return ledger


def new_ledger(interface,value,counters,now):
    v=validate_policy(value)
    begin,end=bounds(v,now)
    gen,index,rx,tx=reading(counters)
    return validate({'schema':3,'source':'vpn-ports','policy':v,'interface':iface(interface),
        'generation':gen,'ifindex':index,'rx':rx,'tx':tx,'upload':0,'download':0,
        'started':now,'last_sample':now,'period_start':begin,'period_end':end,'discontinuities':0})


def advance(old,counters,now,paused=False):
    """Same delta/zero-baseline philosophy as CD4.5, with explicit reset policy.

    A delta spanning a boundary is attributed to the current cycle because
    packet counters alone cannot recover the exact split. Missing observations
    therefore are not retroactively fabricated.
    """
    s=validate(old).copy()
    s['policy']=s['policy'].copy()
    number(now)
    if type(paused) is not bool or now<s['last_sample']:
        raise ValueError('invalid pause flag or backwards clock')
    gen,index,rx,tx=reading(counters)
    begin,end=bounds(s['policy'],now)
    if begin!=s['period_start']:
        s.update(upload=0,download=0,discontinuities=0)
    changed=(gen,index)!=(s['generation'],s['ifindex'])
    if changed or rx<s['rx'] or tx<s['tx']:
        s['discontinuities']=number(s['discontinuities']+1)
    dr=rx if changed or rx<s['rx'] else rx-s['rx']
    dt_bytes=tx if changed or tx<s['tx'] else tx-s['tx']
    if paused:
        dr=dt_bytes=0
    s.update(upload=number(s['upload']+dr),download=number(s['download']+dt_bytes),
             generation=gen,ifindex=index,rx=rx,tx=tx,last_sample=now,
             period_start=begin,period_end=end)
    return validate(s)


def header(ledger):
    s=validate(ledger)
    return f"upload={s['upload']}; download={s['download']}; total={s['policy']['quota_bytes']}"


def exhausted(ledger):
    s=validate(ledger)
    return s['upload']+s['download']>=s['policy']['quota_bytes']


def overview(value,now):
    v=validate_policy(value)
    start,end=bounds(v,now)
    tz=zone(v['timezone'])
    def fmt(t,z):
        return dt.datetime.fromtimestamp(t,z).isoformat()
    return {'schema':'cd4.7b2-billing-policy-v1','policy':v,
            'period_start_epoch':start,'period_end_epoch':end,
            'period_start_local':fmt(start,tz),'period_end_local':fmt(end,tz),
            'period_start_utc':fmt(start,UTC),'period_end_utc':fmt(end,UTC),
            'provider_usage_imported':False,'write_authorized':False,
            'quota_enforcement_authorized':False}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--quota-bytes',type=int,required=True)
    p.add_argument('--reset-day',type=int,required=True)
    p.add_argument('--timezone',required=True,help='confirmed provider IANA timezone, e.g. UTC')
    p.add_argument('--at',type=int,help='Unix timestamp; defaults to now')
    a=p.parse_args(argv)
    try:
        now=a.at if a.at is not None else int(dt.datetime.now(UTC).timestamp())
        result=overview(policy(a.quota_bytes,a.reset_day,a.timezone),now)
    except (ValueError,OverflowError,OSError):
        print('STOP: invalid or unconfirmed billing policy/timestamp. No changes.',file=sys.stderr)
        return 2
    print(json.dumps(result,indent=2,sort_keys=True))
    return 0


if __name__=='__main__':
    sys.exit(main())
