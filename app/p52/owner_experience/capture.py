"""Bounded scanner subprocess capture and source-span normalization."""
import hashlib
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import time

from p4.reproduce import LINUX_SYSTEM_PATH
from . import bundled_tools

CAP = 8388608


def sha(raw):return hashlib.sha256(raw).hexdigest()


def capture(argv,cwd,environment,seconds,prefix,cap=CAP):
    """Capture actual Popen inputs and pipes under the honest local capturer assumption."""
    started=time.monotonic(); process=None; termination=None; counts={'stdout':0,'stderr':0}
    output=Path(str(prefix)+'.stdout'); error=Path(str(prefix)+'.stderr')
    with output.open('xb') as out,error.open('xb') as err:
        try:
            process=subprocess.Popen(argv,cwd=cwd,env=environment,stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout,selectors.EVENT_READ,('stdout',out))
                selector.register(process.stderr,selectors.EVENT_READ,('stderr',err))
                while selector.get_map():
                    remaining=seconds-(time.monotonic()-started)
                    if remaining<=0:termination='TIMEOUT';break
                    for key,_ in selector.select(min(.05,remaining)):
                        name,stream=key.data;chunk=os.read(key.fileobj.fileno(),65536)
                        if not chunk:selector.unregister(key.fileobj);continue
                        room=cap-counts[name];stream.write(chunk[:room]);stream.flush();counts[name]+=min(room,len(chunk))
                        if len(chunk)>room:termination='OUTPUT_LIMIT';break
                    if termination:break
                if termination:
                    # Permit an owned nested controller's finally block to kill
                    # its separately-sessioned tool before enforcing outer kill.
                    try:os.killpg(process.pid,signal.SIGTERM)
                    except ProcessLookupError:pass
                    try:process.wait(timeout=.25)
                    except subprocess.TimeoutExpired:pass
                    try:os.killpg(process.pid,signal.SIGKILL)
                    except ProcessLookupError:pass
                process.wait(timeout=max(.01,seconds-(time.monotonic()-started)))
        except subprocess.TimeoutExpired:
            termination='TIMEOUT'
        except Exception as exc:termination=type(exc).__name__
        finally:
            if process:
                if process.poll() is None:
                    try:os.killpg(process.pid,signal.SIGKILL)
                    except ProcessLookupError:pass
                process.wait();process.stdout.close();process.stderr.close()
    return {'argv':argv,'cwd':str(cwd),'environment':environment,'exit_status':process.returncode if process else None,
        'observed_pid':process.pid if process else None,'owned_child_reaped':process is not None and process.returncode is not None,
        'termination':termination,'elapsed_seconds':time.monotonic()-started,'deadline_seconds':seconds,
        'stream_cap_bytes':cap,'retained_stream_bytes':counts,'stdout_sha256':sha(output.read_bytes()),
        'stderr_sha256':sha(error.read_bytes()),'process_group_kill_on_limit':True,'external_authentication':'NOT_ESTABLISHED'}


def semgrep_observations(doc,mapping,contents):
    observations=[]
    for result in doc['results']:
        source=mapping[result['path']];raw=contents[source['path']]
        start,end=result['start'],result['end']
        a,b=start['offset'],end['offset']
        if type(a)!=int or type(b)!=int or not 0<=a<b<=len(raw):raise ValueError('INVALID_SPAN')
        for point in [start,end]:
            prefix=raw[:point['offset']]
            line=prefix.count(b'\n')+1;col=len(prefix.rsplit(b'\n',1)[-1])+1
            if point['line']!=line or point['col']!=col:raise ValueError('SPAN_COORDINATE_MISMATCH')
        observations.append({'message':result['extra']['message'],'predicate':'direct_eval_call_syntax_candidate',
            'rule_id':result['check_id'],'severity':result['extra']['severity'],
            'source':{'path':source['path'],'sha256':source['sha256'],'bytes':source['size_bytes']},
            'span':{'start':start,'end':end}})
    return observations


def environment(run):
    for name in ['home','cache','config','data','tmp','sonar']:(run/name).mkdir()
    linux = sys.platform == 'linux'
    path = bundled_tools.tool_path(LINUX_SYSTEM_PATH if linux else '/opt/homebrew/bin:/usr/bin:/bin')
    return {'HOME':str(run/'home'),'LC_ALL':'C','PATH':path,'PYTHONDONTWRITEBYTECODE':'1','PYTHONNOUSERSITE':'1',
        'SEMGREP_ENABLE_VERSION_CHECK':'0','SEMGREP_LOG_FILE':str(run/'semgrep.log'),'SEMGREP_SEND_METRICS':'off',
        'SEMGREP_SETTINGS_FILE':str(run/'settings.yml'),'SONAR_USER_HOME':str(run/'sonar'),'TMPDIR':str(run/'tmp'),
        'XDG_CACHE_HOME':str(run/'cache'),'XDG_CONFIG_HOME':str(run/'config'),'XDG_DATA_HOME':str(run/'data'),
        'SSL_CERT_FILE':'/etc/ssl/certs/ca-certificates.crt' if linux else '/opt/homebrew/etc/ca-certificates/cert.pem',
        'OTEL_SDK_DISABLED':'true',
        'OTEL_TRACES_EXPORTER':'none','OTEL_METRICS_EXPORTER':'none','OTEL_LOGS_EXPORTER':'none'}
