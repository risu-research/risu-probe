"""Fixed-vocabulary diagnostic projection. No input-derived strings or auto-actions."""
STATIC_REASONS = {
 'TARGET_UNAVAILABLE':('Target unavailable or unsupported','Choose an existing supported local file or directory without symlinked ancestors.'),
 'SOURCE_UNAVAILABLE':('Source could not be safely read or decoded','Check local availability, UTF-8 encoding and regular-file status; do not bypass intake checks.'),
 'SOURCE_TYPE_UNSUPPORTED':('Source type outside scope','Use Python or supported OpenAPI JSON/YAML.'),
 'SOURCE_BUDGET':('Source read limit reached','Select a smaller project or supported subset; preserve the original.'),
 'DISCOVERY_BUDGET':('Discovery limit reached','Select a smaller project directory; do not infer full coverage.'),
 'SOURCE_CHANGED':('Source changed during observation','Choose a stable local copy before a new independently authorized review.'),
 'PYTHON_PARSE_FAILED':('Python syntax could not be parsed','Check source syntax and supported Python syntax version locally.'),
 'AST_BUDGET':('Python syntax tree limit reached','Select a smaller source subset; report remaining coverage as unknown.'),
 'OPENAPI_STRUCTURE_UNSUPPORTED':('OpenAPI structure outside supported subset','Check header, paths and GET metadata; resolve references in a reviewed copy.'),
 'OPENAPI_PARSE_FAILED':('OpenAPI parsing did not complete','Check document syntax and supported parser constraints locally.'),
 'YAML_UNAVAILABLE':('Pinned YAML parser unavailable or unusable','Check the optional YAML installation with risu-probe doctor --require-yaml.'),
 'FINDING_BUDGET':('Finding output limit reached','Review a smaller subset; the reported hypotheses are truncated.'),
 'SCAN_UNCLASSIFIED':('Scan did not complete; specific cause unclassified','Check installation and input availability; inspect privately before choosing another action.'),
 'NO_PARSED_SOURCES':('No eligible source was successfully parsed','Choose a supported source target; no static coverage is established.'),
 'INVALID_REQUEST':('Unsupported or invalid command options','Check risu-probe check --help.'),
 'SUPERVISION_FAILED':('Supervised analysis did not return a valid result','Check installation and local resource availability; do not infer a verdict.'),
}
RULES={
 'RPY101':('Possible narrowing of upstream error details','Inspect the return mapping and independently test required response fields.'),
 'RPY102':('Possible error represented as a normal value','Inspect independently captured MCP error status and response content.'),
 'RPY201':('Possible truncation of error text','Check the intended length policy and independently test required information.'),
 'RPY202':('Possible reduction to exception text','Inspect whether structured upstream error fields survive.'),
 'RPY203':('Explicit bounded error-body policy','Review intended size limits and test whether required fields survive.'),
}
ACQUISITION={
 'INVALID_INPUT':'Check the local evidence request and file selection.',
 'OFFLINE_REQUIRED':'Use the supported offline evidence review; no live verification is implied.',
 'SIDECAR_PRESENT':'Use an independently prepared consistent offline SQLite snapshot; retain sidecars and originals.',
 'UNSUPPORTED_FILE':'Choose a supported regular local evidence file.',
 'INPUT_LIMIT':'Choose evidence within documented limits; do not truncate original evidence.',
 'CHANGED_DURING_READ':'Choose a stable local copy and retain the original evidence.',
 'ACQUISITION_FAILED':'Check local evidence availability and permissions.',
 'NOT_REQUESTED':'Check that one unambiguous entry and file are supplied for this role.',
}
FORMATS={
 'UNSUPPORTED_ZIP':'Check whether the ZIP uses supported features; keep the original.',
 'ZIP_LIMIT':'Check the documented ZIP limits; no format assurance was established.',
 'INVALID_ZIP':'Check the archive integrity independently; preserve the original.',
 'INVALID_SQLITE':'Check database integrity independently; preserve the original.',
 'WAL_UNSUPPORTED':'Use an independently prepared consistent offline database snapshot.',
 'SQLITE_SCHEMA_UNSUPPORTED':'Check whether the database falls within the supported schema subset.',
 'SQLITE_LIMIT':'Check the documented SQLite limits; no format assurance was established.',
 'PARSER_FAILED':'Inspect parser readiness and evidence privately; the cause is not established.',
 'INVALID_INPUT':'Check evidence input and request fields.',
 'INPUT_LIMIT':'Check the documented input limits.',
 'OFFLINE_REQUIRED':'Use the supported offline evidence review.',
 'UNKNOWN':'Format subset was not established; resolve acquisition or request issues first.',
}
ISSUES={
 'INVALID_SCOPE':'Select a supported run, attempt or job scope.',
 'INVALID_TARGET':'Check required target fields and their types.',
 'INVALID_ENTRIES':'Check the evidence entries structure.',
 'UNEXPECTED_ENTRY':'Use only supported evidence roles and fields.',
 'MISSING_ROLE':'Supply the missing required evidence role from independently retained material.',
 'DUPLICATE_ROLE':'Select one unambiguous evidence entry per role.',
 'MISSING_OR_UNSUPPORTED_BYTES':'Check that supported evidence bytes were independently retained.',
 'MISSING_OR_INVALID_RECORD':'Locate the original declared evidence record; do not fabricate one.',
 'MISSING_OR_INVALID_DIGEST':'Locate the original valid digest declaration; do not replace it to force a match.',
 'DECLARATION_REQUIRED':'Locate the independent original declaration for the evidence.',
 'MISSING_OR_INVALID_SCOPE':'Check the original scope declaration.',
 'MISSING_OR_INVALID_SCOPE_FIELD':'Check required fields in the original scope declaration.',
}

def item(code, message, action, count=None, role=None):
 d={'code':code,'message':message,'next_step':action}
 if count is not None:d['count']=count
 if role is not None:d['role']=role
 return d

def envelope(items,scope):
 return {'schema':'risu.explanation.v1','scope':scope,'items':items,'automatic_action_authorized':False}

def explain_static(d,internal,rc):
 items=[]
 def reason(code,count=None):
  items.append(item(code,*STATIC_REASONS[code],count=count))
 if d['status']=='INVALID_REQUEST':reason('INVALID_REQUEST')
 elif d['status']=='INTERNAL_ERROR':reason('SUPERVISION_FAILED')
 elif internal is not None:
  if internal['failure']:reason(internal['failure'])
  for k,v in sorted(internal['reason_counts'].items()):reason(k,v)
  if d['counts'] is not None and not d['counts']['python_parsed']+d['counts']['openapi_parsed']:reason('NO_PARSED_SOURCES')
  for k,v in sorted(internal['rule_counts'].items()):items.append(item(k,*RULES[k],count=v))
 if rc==1:items.append(item('HYPOTHESIS_GATE','Opt-in hypothesis gate triggered','Review hypotheses; this is not evidence of measured loss.'))
 if not items:items.append(item('SCOPED_SCAN_COMPLETE','No static hypotheses in parsed sources','Use separate evidence for runtime or compatibility questions.'))
 return envelope(items,'AGGREGATE_STATIC_RECORDS_AND_HYPOTHESES_ONLY')

def explain_evidence(d):
 items=[]
 if d['status']=='INVALID_REQUEST':items.append(item('INVALID_REQUEST','Evidence request rejected','Check evidence-review --help and the documented request structure.'))
 elif d['status']=='INTERNAL_ERROR':items.append(item('SUPERVISION_FAILED','No validated evidence review returned','Check local installation and resource availability; do not infer a match.'))
 else:
  for k in sorted(set(d['issues'])):items.append(item(k,'Request relation issue: '+k,ISSUES[k]))
  for role in ('zip','sqlite'):
   r=d['roles'][role]
   for k in sorted(set(r['issues'])):items.append(item(k,'Evidence relation issue: '+k,ISSUES[k],role=role))
   a=r['acquisition'];f=r['format']
   if a in ACQUISITION:items.append(item(a,'Acquisition: '+a,ACQUISITION[a],role=role))
   if f in FORMATS:items.append(item(f,'Format: '+f,FORMATS[f],role=role))
   for key,code in [('digest','DIGEST_DIFFERS'),('declared_linkage','LINKAGE_DIFFERS')]:
    if r[key]=='DIFFER':items.append(item(code,'Declared relation differs','Compare the retained original bytes and declaration independently; do not edit evidence to force a match.',role=role))
  if not items:
   if d['verdict']=='MATCH':items.append(item('SCOPED_MATCH','Bytes, declarations and restricted format subset agree','Use independent evidence to establish actual generation, authentication, effect or live consistency.'))
   else:items.append(item('RELATION_UNRESOLVED','Evidence relation not established','Inspect the original evidence and declarations independently.'))
 return envelope(items,'OFFLINE_BYTES_DECLARATIONS_AND_FORMAT_SUBSET_ONLY')

def explain_doctor(d):
 items=[]
 if not d['base_environment_ready']:items.append(item('BASE_ENVIRONMENT_UNSUPPORTED','Base environment unsupported','Use a supported Linux/Python environment.'))
 dep=d['yaml_metadata_status'];smoke=d['yaml_smoke']
 if dep!='PIN_MATCH':items.append(item('YAML_METADATA_NOT_READY','Optional YAML dependency metadata not ready','If YAML is needed, install the pinned optional extra in an isolated environment and check doctor --require-yaml.'))
 elif smoke=='NOT_RUN':items.append(item('YAML_SMOKE_NOT_RUN','YAML metadata matches; parser readiness untested','Run doctor --require-yaml if YAML is needed.'))
 elif smoke=='FAIL':items.append(item('YAML_SMOKE_FAILED','Bounded YAML smoke test failed','Inspect or reinstall the pinned extra in an isolated environment.'))
 elif smoke=='PASS':items.append(item('YAML_SMOKE_PASSED','Bounded YAML smoke test passed','This is not full parser or software integrity qualification.'))
 if d['base_environment_ready']:items.append(item('BASE_ENVIRONMENT_READY','Base environment checks passed','Use supported scoped commands; this is not release approval.'))
 return envelope(items,'INSTALLATION_READINESS_ONLY')

def append_text(e):
 lines=['Explanation ('+e['scope']+'):', 'Automatic action authorized: false']
 for x in e['items']:
  suffix=(' ['+x['role']+']' if 'role' in x else '')+(' (count '+str(x['count'])+')' if 'count' in x else '')
  lines.extend([x['code']+suffix+': '+x['message'],'  Next: '+x['next_step']])
 return '\n'.join(lines)+'\n'
