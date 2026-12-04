"""Restricted offline evidence beta entry point; internal modules are not public APIs."""
import json, os, platform, sys
VERSION='0.2.0b1'
COMMAND='risu-probe-evidence'
HELP='''RISU Probe Evidence — limited offline beta
Usage:
  risu-probe-evidence review [--format json|text | --record] < request.json
  risu-probe-evidence artifact-review [--format json|text] [--explain] < request.json
  risu-probe-evidence evidence-review [--format json|text] [--explain] < request.json
  risu-probe-evidence doctor [--format json|text]
  risu-probe-evidence --version
Linux CPython 3.13 only; qualified on 3.13.5. Trusted local evidence only.
MATCH means limited supplied-record/byte/format agreement, never authentication,
actual generation, actual effect, live consistency or action authorization.
No network, live execution, static checks, YAML or argv evidence preparation.
Exit 0 limited match; 1 difference; 2 unknown/invalid; 3 internal failure.
'''
def emit(d):
    print(json.dumps(d,sort_keys=True,separators=(',',':')))
def reject(status,rc=2):
    emit({'schema':'risu.beta-boundary.v1','status':status,'verdict':'UNKNOWN','authentication':'UNKNOWN','actual_generation':'UNKNOWN','effect':'UNKNOWN','retry_authorized':False})
    return rc
def supported():
    if sys.platform!='linux' or platform.python_implementation()!='CPython' or sys.version_info[:2]!=(3,13):return False
    try:
        import sqlite3
        return hasattr(sqlite3.Connection,'deserialize')
    except (ImportError,AttributeError):return False
def doctor(args):
    if args in (['--help'],['-h']):
        print('Usage: risu-probe-evidence doctor [--format json|text]\nChecks the supported runtime profile; does not validate evidence or certify security.');return 0
    if args not in ([],['--format','json'],['--format','text']):return reject('INVALID_REQUEST')
    ok=supported()
    git_available=os.path.isfile('/usr/bin/git') and os.access('/usr/bin/git',os.X_OK)
    d={'schema':'risu.evidence-beta-doctor.v2','version':VERSION,'runtime_profile':'SUPPORTED' if ok else 'UNSUPPORTED','qualified_on':'Linux CPython 3.13.5','base_environment_ready':ok,'git_executable_available':git_available,'task_review_ready':ok and git_available,'evidence_verified':False,'retry_authorized':False}
    if args==['--format','text']:
        print('RISU Probe Evidence '+VERSION+'\nRuntime profile: '+d['runtime_profile']+'\nQualified on: '+d['qualified_on']+'\nGit executable available: '+str(git_available).lower()+'\nTask review ready: '+str(ok and git_available).lower()+'\nEvidence verified: false')
    else:emit(d)
    return 0 if ok else 2

def main(argv=None):
    args=list(sys.argv[1:] if argv is None else argv)
    try:
        if args in ([],['--help'],['-h']):print(HELP,end='');return 0
        if args in (['--version'],['-V']):print('RISU Probe Evidence '+VERSION);return 0
        cmd,*tail=args
        if cmd=='doctor':return doctor(tail)
        if cmd not in ('review','artifact-review','evidence-review'):return reject('UNSUPPORTED_COMMAND')
        if not supported():return reject('UNSUPPORTED_RUNTIME')
        if cmd=='review':
            from task240 import main as task
            return task(tail)
        if cmd=='artifact-review':
            from risu_evidence208.artifact227 import main as artifact, HELP as help_text
            if tail in (['--help'],['-h']):print(help_text.replace('risu-probe ',COMMAND+' '),end='');return 0
            return artifact(tail)
        from risu_evidence208.launcher import main as review, HELP as help_text
        if tail in (['--help'],['-h']):
            print(help_text.replace('risu-evidence review',COMMAND+' evidence-review').replace('risu-evidence --help',COMMAND+' --help'),end='');return 0
        return review(['review',*tail])
    except (Exception,KeyboardInterrupt):return reject('INTERNAL_ERROR',3)
if __name__=='__main__':sys.exit(main())
