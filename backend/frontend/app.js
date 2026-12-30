'use strict';
const $ = id => document.getElementById(id);
const root = '/api/v1';
const findingTitles={
  denials_access_transfer:'File transfer after failed sign-ins',
  scan_denial:'Scan followed by a denied login',
  alert_process:'Process started after a malware alert',
  privilege_remote:'Remote access after a permission change'
};
const stages = ['log','threat','endpoint','risk','correlation','response','report'];
const icons = [
  'M4 9V5h16v14H4v-4 M2 12h11m-4-4 4 4-4 4',
  'M4 6a8 3 0 1 0 16 0 8 3 0 1 0-16 0v12a8 3 0 0 0 16 0V6M4 12a8 3 0 0 0 16 0',
  'M3 4h18v13H3zM8 21h8m-4 0v-4m0-10v4m0 2v1',
  'M4 3h7v6H4zm9 12h7v6h-7zM7 9v9h6m4-7V6h-3'
];
let config, demos, current, stream, serial=0, page=0, historyVersion=0;
const main = $('workspace');
function el(tag, cls='', text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined) node.textContent = text;
  return node;
}
function box(cls, ...children) {
  const node = el('div',cls);
  node.append(...children.filter(Boolean));
  return node;
}
const p = text => el('p','',text);
const pretty = text => text.replaceAll('_',' ').replace(/^./, c=>c.toUpperCase());
const badge = value => el('span','pill '+value,pretty(value));
const source = value => value==='demo' ? 'Demo' : 'Imported';
const plural = (n, noun) => n+' '+noun+(n===1?'':'s');
const received = new Intl.DateTimeFormat('en-GB',{
  day:'numeric',month:'short',year:'numeric',hour:'2-digit',minute:'2-digit',timeZone:'UTC'
});
const date = s => s.replace('T',' ').replace(/(Z|[+]00:00)$/, '')+' UTC';
function btn(text, handler, cls='') {
  const b = el('button',cls,text);
  b.type='button';
  b.onclick = async () => {
    const generation = serial;
    if(b.hasAttribute('aria-busy')) return;
    b.setAttribute('aria-busy','true');
    try { await handler(b); }
    catch(e) { if(generation===serial) showError(e); }
    finally { b.removeAttribute('aria-busy'); }
  };
  return b;
}
function showError(err) {
  const dialog=document.querySelector('dialog');
  if(dialog.open) dialog.close();
  $('message').hidden=false;
  $('message').textContent=err.message || 'Request failed. Try again.';
  $('message').scrollIntoView({block:'nearest'});
}
async function api(path, method='GET', body, headers={}) {
  if(method!=='GET') headers['X-Veyltrace-Session']=config.session;
  const res=await fetch(root+path,{method,body,headers});
  if(res.status===204) return;
  if(!res.ok) {
    const data=await res.json().catch(()=>({}));
    const error = {session_required:'Reload the page to renew your local session.',
      conflict:'This record has changed or is still active. Reopen the case to refresh it.',
      file_too_large:'The file exceeds 5 MiB.', queue_full:'Queue full. Try again shortly.'};
    const at = (data.row ? ' · row '+data.row : '') + (data.field ? ' · '+data.field : '');
    throw new Error((error[data.error]||pretty(data.error||'request failed'))+at);
  }
  return res.json();
}
function stop() {
  clearTimeout(replayTimer);pausePlayback=null;
  stream?.close(); stream=null;
  $('message').hidden=true;
  toggleCases(false);
  return ++serial;
}
function focusMain() {
  main.focus({preventScroll:true});
  window.scrollTo(0,0);
}
function select(label, options, change) {
  const s=el('select');
  s.setAttribute('aria-label',label);
  for(const [value,text] of options) s.add(new Option(text,value));
  s.onchange=()=>change(s.value);
  return s;
}
async function historyList() {
  const v=++historyVersion;
  const qs=new URLSearchParams({limit:20,offset:page*20,q:$('search').value,status:$('status').value});
  const data=await api('/cases?'+qs);
  if(v!==historyVersion) return;
  $('history').replaceChildren();
  $('pages').replaceChildren();
  if(!data.cases.length) {
    const filtered=page || $('search').value || $('status').value;
    const blank=box('blank',el('strong','',filtered?'No matching cases':'No cases yet'),
      p(filtered?'Try another date, name or status.':'Investigations you start will appear here.'));
    blank.prepend(icon('M3 7V5h7l2 3h9v11H3zM3 10h18'));
    $('history').append(blank);
  }
  for(const item of data.cases) {
    const b=btn(item.title,()=>openCase(item.id));
    if(item.id===current?.id) b.setAttribute('aria-current','page');
    b.prepend(el('span','dot tone-'+(item.urgency||item.status)));
    const priority=item.urgency?' · '+pretty(item.urgency):'';
    b.append(el('small','',source(item.source)+' · '+pretty(item.status)+priority),
      el('small','',received.format(new Date(item.received))+' UTC'));
    b.title=item.title+' · '+date(item.received)+' · '+item.count+' events';
    $('history').append(b);
  }
  if(page) $('pages').append(btn('Previous',()=>{page--;return historyList();}));
  if(data.more) $('pages').append(btn('Next',()=>{page++;return historyList();}));
}
function icon(d) {
  const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');
  svg.setAttribute('viewBox','0 0 24 24');
  svg.setAttribute('aria-hidden','true');
  const path=document.createElementNS(svg.namespaceURI,'path');
  path.setAttribute('d',d);
  svg.append(path);
  return svg;
}

// Guided playback is separate from the live SSE subscriber. It only reads a saved run.
const stageInfo={
  log:['Timeline','Which events happened first?'],
  threat:['IP addresses','Do any addresses match the local list?'],
  endpoint:['Devices','Which machines and connections appear in the logs?'],
  risk:['Accounts','What did the account records show?'],
  correlation:['Connections','Which events belong together?'],
  response:['Assessment','Which checks should a reviewer make?'],
  report:['Report','What did this run produce?']
};
let replayTimer, pausePlayback;
let guided=true;
try { guided=localStorage.getItem('veyltrace.sampleView')!=='report'; } catch {}
function modeSelector() {
  const mode=select('Sample view',[['guide','Walkthrough'],['report','Report only']],value=>{
    guided=value==='guide';
    try { localStorage.setItem('veyltrace.sampleView',value); } catch {}
    for(const field of document.querySelectorAll('.mode')) field.value=value;
  });
  mode.className='mode';
  mode.value=guided?'guide':'report';
  return mode;
}
function duration(data) {
  if(!data.started || !data.finished) return '';
  const ms=Date.parse(data.finished)-Date.parse(data.started);
  if(!Number.isFinite(ms) || ms<0) return '';
  return ' · '+(ms===0?'<1 ms':ms<1000?ms+' ms':(ms/1000).toFixed(2)+' s');
}
function walkthrough(c,data,v,returnView=null) {
  const report=data.report;
  const results=report.results;
  const events=report.snapshot.events;
  let index=0, playing=!window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
  const steps=box('walkSteps');
  const content=box('walkContent');
  const position=el('span','meta');
  position.setAttribute('role','status');
  const previous=btn('Previous',()=>seek(index-1));
  const toggle=btn('Pause',()=>{playing=!playing;schedule();});
  const next=btn('Next',()=>seek(index+1));
  const finish=()=>{
    if(v!==serial) return;
    clearTimeout(replayTimer);
    pausePlayback=null;
    if(returnView) main.replaceChildren(...returnView);
    else draw(c,data,v);
    focusMain();
  };
  const open=btn('Open report',finish,'primary');
  open.append(icon('M4 12h16m-6-6 6 6-6 6'));
  const heading=box('row',box('',el('div','kicker','Sample · Recorded walkthrough'),
    el('h1','',c.title),p('Run '+pretty(data.state).toLowerCase()+duration(data)+'. The first four checks ran in parallel.')),open);
  results.forEach((result,i)=>{
    const b=btn('',()=>seek(i));
    b.append(el('span','mono',String(i+1).padStart(2,'0')),el('span','',stageInfo[result.agent][0]));
    steps.append(b);
  });
  const controls=box('row controls',position,box('actions',previous,toggle,next));
  main.replaceChildren(box('walk',heading,box('walkBody',steps,content),controls));
  pausePlayback=()=>{playing=false;schedule();};
  function schedule() {
    clearTimeout(replayTimer);
    toggle.textContent=playing?'Pause':'Play';
    if(playing) replayTimer=setTimeout(()=>{
      if(serial!==v || !playing) return;
      if(document.hidden || document.querySelector('dialog').open) return pausePlayback();
      if(index+1===results.length) finish();
      else {index++;paint();}
    },4200);
  }
  function seek(i) {
    if(i===results.length) return finish();
    if(i<0 || i>results.length || serial!==v) return;
    index=i;
    playing=false;
    paint();
  }
  function paint() {
    const result=results[index];
    const [label,question]=stageInfo[result.agent];
    Array.from(steps.children).forEach((b,i)=>{
      if(i===index) b.setAttribute('aria-current','step');
      else b.removeAttribute('aria-current');
    });
    previous.disabled=index===0;
    next.textContent=index===results.length-1?'Finish':'Next';
    position.textContent='Step '+(index+1)+' of '+results.length;
    content.replaceChildren(box('row',el('strong','',label),badge(result.outcome)),el('h2','',question));
    if(result.error_code) content.append(p(pretty(result.error_code)));
    if(result.agent==='log') {
      for(const event of events) {
        content.append(box('eventLine',el('code','id',event.ref.event_id),
          el('span','mono',date(event.timestamp).slice(11)),el('strong','',pretty(event.event_type))));
      }
    } else if(result.agent==='report') {
      content.append(p(plural(events.length,'event')+' · '+plural(report.findings.length,'finding')+
        ' · '+plural(report.assessment.gaps.length,'coverage gap')),
        p('Review the cited events and recommendations, then export a JSON or Markdown report.'));
    } else {
      for(const observation of result.observations) {
        const refs=box('tags');
        for(const ref of observation.evidence) refs.append(el('code','id',ref.event_id));
        content.append(box('observation',p(observation.description),refs));
      }
      if(!result.observations.length) content.append(p('No observations were recorded for this check.'));
      if(result.agent==='response') {
        content.append(badge(report.assessment.urgency));
        for(const r of report.recommendations) content.append(p(r.advice));
      }
    }
    schedule();
  }
  paint();
  focusMain();
}
document.addEventListener('visibilitychange',()=>{if(document.hidden) pausePlayback?.();});

const stories={
  scenario_1:'Trace a sign-in through file access and an outbound transfer.',
  scenario_2:'Compare a service scan with a failed administrator login.',
  scenario_3:'Check which process started after a file alert.',
  scenario_4:'Follow one account across two devices.'
};

function newCase() {
  const v=stop();
  current=null;
  document.title='New investigation · Veyltrace';
  $('source').textContent='New investigation';
  historyList().catch(showError);
  const launch=box('launch',el('h1','','New investigation'),
    p('Import a log file or explore a sample investigation.'));
  const grid=box('grid');
  grid.setAttribute('role','group');
  grid.setAttribute('aria-label','Sample cases');
  let saving=false;
  demos.forEach((item,i)=>{
    const b=btn('',()=>create('?demo='+encodeURIComponent(item.id)),'scenario');
    const glyph=el('span','glyph');
    glyph.append(icon(icons[i]));
    b.append(glyph,box('story',el('strong','',item.title),p(stories[item.id])),
      el('small','count',plural(item.count,'event')),box('runSample',el('span','','Run'),icon('M5 12h14m-6-6 6 6-6 6')));
    grid.append(b);
  });
  const file=el('input');
  file.type='file'; file.accept='.json,.csv'; file.hidden=true;
  file.setAttribute('aria-label','Choose a JSON or CSV file');
  const browse=btn('Choose file',()=>file.click(),'browse');
  browse.prepend(icon('M12 16V3m-5 5 5-5 5 5M4 15v5h16v-5'));
  const guide=el('details','guide');
  const requirements=el('summary','','File requirements');
  guide.append(requirements,
    p('Use a UTF-8 JSON array or CSV with a header. Each row needs timestamp with a UTC offset, event_type and at least one of user_id, machine_id, hostname, source_ip or destination_ip.'),
    p('Optional fields include case_id, event_id, severity and details. Use a case_id on every row to separate cases. The dashboard has no address reputation list for uploads.'));
  const sample=el('pre','sample','timestamp,event_type,user_id\n2026-08-06T09:15:00Z,login_success,user-1');
  guide.append(el('h3','','Example CSV'),sample);
  const drop=box('drop',$('art').content.cloneNode(true),box('dropcopy',
    el('h2','','Import event logs'),p('Drop a JSON or CSV file here to preview the records.'),
    box('actions',browse,el('span','','Up to 5 MiB · 10,000 rows')),file));
  const preview=box('validation');
  preview.setAttribute('role','status');
  let check=0;
  file.onchange=()=>validate(file.files);
  drop.ondragover=e=>{
    e.preventDefault();
    drop.classList.add('drag');
  };
  drop.ondragleave=e=>{if(!drop.contains(e.relatedTarget)) drop.classList.remove('drag');};
  drop.ondrop=e=>{
    e.preventDefault();drop.classList.remove('drag');
    return validate(e.dataTransfer.files);
  };
  async function validate(files) {
    if(saving) return;
    const id=++check, f=files[0], multiple=files.length>1;
    preview.replaceChildren();
    file.value='';
    if(!f) return;
    try {
      if(multiple) throw new Error('Choose one file at a time.');
      if(f.size>config.limit) throw new Error('Choose a file of at most 5 MiB.');
      if(!/\.(json|csv)$/i.test(f.name)) throw new Error('Use a .json or .csv file.');
      const headers={'Content-Type':/\.csv$/i.test(f.name)?'text/csv':'application/json'};
      preview.textContent='Validating records…';
      const result=await api('/imports?preview=1','POST',f,headers);
      if(id!==check || serial!==v) return;
      const count=plural(result.count,'valid record')+' · '+plural(result.cases,'case');
      preview.replaceChildren(box('preview row',box('',el('strong','',f.name),p(count)),
        btn('Import records',()=>create('',f,headers),'primary')));
    } catch(e) {if(id===check) preview.replaceChildren(el('p','alert',e.message));}
  }
  async function create(query,body,headers) {
    if(saving) return;
    $('message').hidden=true;
    saving=true;
    try {
      const result=await api('/imports'+query,'POST',body,headers);
      if(serial!==v) return;
      page=0; $('search').value=''; $('status').value='';
      if(result.cases.length>1) {
        chooseCase(result.cases);
        return;
      }
      await openCase(result.cases[0].id,null,Boolean(query));
    } finally { saving=false; }
  }
  const demoTitle=box('demoTitle',el('h2','','Sample cases'),p('Choose a case to run all seven checks on fictional logs.'));
  launch.append(drop,preview,guide,box('demos',demoTitle,modeSelector(),grid));
  main.replaceChildren(launch); focusMain();
}

function chooseCase(cases) {
  stop();
  document.title='Select a case · Veyltrace';
  $('source').textContent='Imported · '+cases.length+' cases';
  historyList().catch(showError);
  const list=box('caseList');
  const more=btn('Show more cases',append);
  let offset=0;
  function append() {
    for(const c of cases.slice(offset,offset+25)) {
      const b=btn(c.title,()=>openCase(c.id),'pick');
      b.append(el('small','',c.count+(c.count===1?' event':' events')),icon('m9 6 6 6-6 6'));
      list.append(b);
      offset++;
    }
    more.hidden=offset>=cases.length;
  }
  append();
  main.replaceChildren(el('h1','','Select a case'),p('All '+cases.length+' cases are saved. Open one to inspect its events and start an investigation.'),list,more);
  focusMain();
}
async function openCase(id, runId=null, startNow=false, guideRun=false) {
  const v=stop();
  current=null;
  $('source').textContent='Loading';
  main.replaceChildren(p('Loading case…'));
  try {
    const c=await api('/cases/'+id);
    if(v!==serial) return;
    current=c;
    document.title=c.title+' · Veyltrace';
    $('source').textContent=source(c.source)+' · '+plural(c.count,'event');
    historyList().catch(showError);
    const target=runId || c.runs[0]?.id;
    if(startNow) { await start(c,v,guided); return; }
    const data=target ? await api('/runs/'+target) : null;
    if(v!==serial) return;
    if(guideRun && c.source==='demo' && data?.report) return walkthrough(c,data,v);
    draw(c,data,v,guideRun); focusMain();
  } catch(e) {
    if(v!==serial) return;
    main.replaceChildren(p('Could not open this case.'),btn('Retry',()=>openCase(id,runId)));
    showError(e);
  }
}
async function start(c,v,guideRun=false) {
  const key=crypto.randomUUID();
  async function submit() {
    try {
      const data=await api('/cases/'+c.id+'/runs','POST',undefined,{'Idempotency-Key':key});
      if(v===serial) await openCase(c.id,data.run_id,false,guideRun);
    } catch(e) {
      if(v!==serial) return;
      main.replaceChildren(p('Could not confirm the investigation request.'),btn('Retry request',submit));
      showError(e);
    }
  }
  await submit();
}
// Downloads are built only on request, from the full saved data, independent of table filters.
function saveFile(blob,name) {
  const a=el('a');
  a.download=name;
  a.href=URL.createObjectURL(blob);
  document.body.append(a);
  try { a.click(); }
  finally {
    a.remove();
    setTimeout(()=>URL.revokeObjectURL(a.href),60000);
  }
}
function caseDownload(c) {
  const hint=p('All events for this case. Import this JSON to start a new investigation without past reviews.');
  hint.setAttribute('role','status');
  const download=btn('Download case JSON',()=>{
    const rows=c.snapshot.events.map(event=>{
      const row={event_id:event.ref.event_id,timestamp:event.timestamp,event_type:event.event_type};
      if(c.snapshot.external_case_key) row.case_id=c.snapshot.external_case_key;
      for(const key of ['user_id','machine_id','hostname','source_ip','destination_ip','details']) {
        if(event[key]!=null) row[key]=event[key];
      }
      if(event.source_severity!=null) row.severity=event.source_severity;
      return row;
    });
    const blob=new Blob([JSON.stringify(rows)],{type:'application/json'});
    if(blob.size>config.limit) {
      hint.textContent='This JSON exceeds the 5 MiB import limit. Keep the original file for re-import.';
    }
    saveFile(blob,'veyltrace-case-'+c.id+'.json');
  });
  return box('item',el('h3','','Case events'),hint,download);
}

// A standalone reading copy. Only fixed markup and styles, with all case text in text nodes.
function readingCopy(c,report,revision) {
  const {run,assessment,findings,snapshot,recommendations}=report;
  const reviews=new Map(report.reviews.slice(0,revision-1).map(r=>[r.recommendation_id,r]));
  const body=el('body');
  const add=(tag,text)=>body.append(el(tag,'',text));
  add('small','Veyltrace · '+source(c.source)+' · Revision '+revision);
  add('h1',c.title);
  add('p',pretty(run.state)+' · '+date(run.finished_at)+' · '+plural(snapshot.events.length,'event'));
  add('h2','Priority · '+pretty(assessment.urgency));
  add('p',assessment.explanation);
  if(assessment.gaps.length) add('h3','Coverage gaps');
  for(const gap of assessment.gaps) add('p',gap);
  add('h2','Findings · '+findings.length);
  for(const f of findings) {
    add('h3',f.finding_id+' · '+(findingTitles[f.rule_id]||pretty(f.rule_id)));
    add('p',f.observation+' '+f.interpretation);
    add('p','Limit — '+f.limitation);
    add('small','Evidence · '+f.evidence.map(e=>e.event_id).join(', '));
  }
  add('h2','Human review');
  add('p','Decisions are recorded only. No actions were executed.');
  for(const rec of recommendations) {
    const review=reviews.get(rec.recommendation_id);
    add('h3',pretty(review?.decision||(rec.requires_review?'pending':'not_required'))+' · '+rec.finding_ids.join(', '));
    add('p',rec.advice);
    if(review) add('p',date(review.reviewed_at)+' · '+(review.note||'No note recorded.'));
  }
  add('h2','Evidence timeline');
  for(const e of snapshot.events) {
    add('h3',e.ref.event_id+' · '+pretty(e.event_type));
    add('small',date(e.timestamp)+' · Source row '+e.row_number);
    add('p',['user_id','machine_id','hostname','source_ip','destination_ip','source_severity']
      .filter(k=>e[k]).map(k=>pretty(k)+' — '+e[k]).join(' · '));
    if(e.details) add('p',e.details);
  }
  add('h2','Investigation record');
  add('p',report.results.map(r=>pretty(r.agent)+' — '+pretty(r.outcome)).join(' · '));
  add('small','Run '+run.ref.run_id+' · Rules '+run.rule_version+' · Policy '+run.policy_version);
  const head=`<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Veyltrace investigation</title><style>
body{max-width:46rem;margin:auto;padding:2rem 6%;font:16px/1.55 system-ui,sans-serif;color:#1b2235;overflow-wrap:anywhere}
h1,h2,h3{line-height:1.25;margin:1em 0 .4em;break-after:avoid}h1{font-size:1.85em}
h2{font-size:1.3em;border-top:1px solid #d6dbe6;padding-top:1em;color:#3848be}
h3{font-size:1.05em}p{margin:.5em 0}small{color:#515e76}body>small:first-child{font-weight:700}
</style></head>`;
  saveFile(new Blob([head,body.outerHTML,'</html>'],{type:'text/html'}),
    'veyltrace-'+run.ref.run_id+'-v'+revision+'.html');
}

function draw(c,data,v,guideRun=false) {
  const active=data && ['queued','running'].includes(data.state);
  const report=data?.report;
  const actions=box('actions');
  if(c.runs.length) {
    const runs=select('Investigation run',c.runs.map((r,i)=>[r.id,'Run '+(c.runs.length-i)+' · '+pretty(r.state)]),
      id=>openCase(c.id,id));
    runs.value=data.id;
    actions.append(runs);
  }
  // Restore the same report, including unsaved notes, filters and revision selection.
  if(report && c.source==='demo') actions.append(btn('Replay stages',()=>walkthrough(c,data,v,[...main.childNodes])));
  actions.append(active ? btn('Cancel run',async()=>{
    await api('/runs/'+data.id+'/cancel','POST');
    if(v===serial) await openCase(c.id,data.id);
  },'danger') : btn(data?'Run again':'Start investigation',()=>start(c,v),'primary'));
  const heading=box('row',box('',el('div','kicker',source(c.source)+' / '+c.id.slice(0,8)),
    el('h1','',c.title),el('div','meta',received.format(new Date(c.received))+' UTC · '+plural(c.count,'event'))),actions);
  main.replaceChildren(heading);
  if(report) {
    const a=report.assessment;
    main.append(box('card summary'+(a.urgency==='urgent'?' high':''),
      box('row',box('label',badge(a.urgency),el('h2','','Incident assessment')),el('small','',plural(report.findings.length,'finding')+' · '+plural(a.gaps.length,'coverage gap'))),p(a.explanation)));
  }
  if(data) {
    const progress=box('steps');
    const connection=el('span','meta');
    connection.setAttribute('role','status');
    const status=el('details','card progress');
    const title=el('summary');
    title.append(el('span','','Investigation progress'+duration(data)),badge(data.state));
    status.open=active || data.state!=='completed';
    status.append(title,connection,progress);
    if(data.reason) status.append(p(pretty(data.reason)+'. Start another run to retry.'));
    main.append(status);
    const paint=()=>{
      const states=new Map(data.progress.map(e=>[e.stage,e.state]));
      progress.replaceChildren(...stages.map(name=>{
        const value=states.get(name)||(active?'waiting':'skipped');
        const mark=el('span','mark');
        if(value==='completed') mark.append(icon('m5 12 5 5 9-10'));
        else mark.textContent=String(stages.indexOf(name)+1);
        const step=box('step',mark,el('strong','',pretty(name)),el('small','',pretty(value)));
        step.dataset.state=value; return step;
      }));
    };
    paint();
    if(active) {
      const es=new EventSource(root+'/runs/'+data.id+'/events?after='+data.progress.length);
      stream=es;
      es.onopen=()=>{if(serial===v) connection.textContent='Connected';};
      es.onerror=()=>{
        if(v!==serial) return;
        connection.replaceChildren('Disconnected · ',btn('Reconnect',()=>openCase(c.id,data.id,false,guideRun)));
        if(es.readyState===2) {
          // A closed stream may mean the terminal event was already sent.
          // Refresh once. A persistent connection failure must not cause a loop.
          api('/runs/'+data.id).then(latest=>{
            if(v===serial && !['queued','running'].includes(latest.state)) openCase(c.id,data.id,false,guideRun);
          }).catch(()=>{}); // Keep the explicit reconnect action available offline.
        }
      };
      es.onmessage=event=>{
        if(v!==serial) return;
        const item=JSON.parse(event.data);
        if(item.run_id!==data.id || item.sequence<=data.progress.length) return;
        if(item.sequence!==data.progress.length+1) {
          es.close();openCase(c.id,data.id,false,guideRun);return;
        }
        data.progress.push(item);paint();
        if(!item.stage && !['running','queued'].includes(item.state)) {
          es.close();openCase(c.id,data.id,false,guideRun);
        }
      };
    }
  }
  const jumps=el('nav','jump');
  jumps.setAttribute('aria-label','Case sections');
  const left=box('column'),right=box('column');
  const timeline=box('card');timeline.id='evidence';
  const panel=box('card');panel.id='findings';
  for(const id of ['evidence','findings',...(report?['review','exports']:[])]) {
    const link=el('a','',id==='exports'?'Export report':pretty(id));
    link.href='#'+id;
    if(id==='exports') link.append(icon('M12 3v12m-5-5 5 5 5-5M4 16v4h16v-4'));
    jumps.append(link);
  }
  main.append(jumps,box('split',left,right));
  left.append(timeline); right.append(panel);
  const events=c.snapshot.events;
  const findings=report?.findings||data?.findings||[];
  let filter=null, shown=0;
  const fields=['user_id','machine_id','hostname','source_ip','destination_ip','source_severity'];
  const labels=['Account','Device','Host','Source IP','Destination IP','Source severity'];
  const searchInput=el('input','eventSearch');
  searchInput.type='search';
  searchInput.placeholder='Find an event, account, device or IP';
  searchInput.setAttribute('aria-label','Search evidence');
  const counter=el('span','meta');
  counter.setAttribute('role','status');
  const resultsArea=box('matches');
  timeline.append(box('row',el('h2','','Evidence timeline'),counter),searchInput,resultsArea);
  searchInput.oninput=renderRows;
  function matches(e,query) {
    return [e.ref.event_id, e.event_type, pretty(e.event_type), e.details, date(e.timestamp),
      ...fields.map(k=>e[k])].some(value=>value && value.toLowerCase().includes(query));
  }
  function renderRows() {
    const hits=new Set(filter?.evidence.map(r=>r.event_id));
    const query=searchInput.value.trim().toLowerCase();
    const list=events.filter(e=>(!filter||hits.has(e.ref.event_id)) && (!query||matches(e,query)));
    const rows=box('timeline');
    counter.textContent=list.length+' of '+events.length+' · UTC';
    shown=0;resultsArea.replaceChildren();
    if(filter||query) resultsArea.append(btn('Show all events ×',()=>highlight(null),'clear'));
    if(!list.length) rows.append(p('No matching events. Try a different search or show all events.'));
    resultsArea.append(rows);
    const more=btn('Show more events',append);
    resultsArea.append(more);
    function append() {
      const chunk=list.slice(shown,shown+50);
      for(const e of chunk) {
        const tags=box('tags');
        fields.forEach((k,i)=>{
          if(e[k]) tags.append(el('span','tag',labels[i]+' · '+e[k]));
        });
        const body=box('',box('row',el('code','id',e.ref.event_id),el('small','mono',date(e.timestamp))),
          el('h3','',pretty(e.event_type)),tags,e.details?p(e.details):null,el('small','','Source row '+e.row_number));
        rows.append(box(filter?'event hit':'event',body));
      }
      shown+=chunk.length;more.hidden=shown>=list.length;
    }
    append();
  }
  const buttons=new Map();
  function highlight(f) {
    filter=f;
    searchInput.value='';
    for(const [item,b] of buttons) b.setAttribute('aria-pressed',String(item===filter));
    renderRows();timeline.tabIndex=-1;timeline.focus({preventScroll:true});timeline.scrollIntoView({block:'start'});
  }
  renderRows();
  panel.append(el('h2','','Findings · '+findings.length));
  if(!findings.length) panel.append(p(!data?'Start a run to analyze these records.':active?'Waiting for evidence checks…':
      report?'No supported findings. See the assessment for coverage.':'This run ended before producing findings.'));
  let count=0;
  const next=btn('More findings',addFindings);
  panel.append(next);
  function addFindings() {
    for(const f of findings.slice(count,count+20)) {
      const b=btn('View evidence · '+f.evidence.length,()=>highlight(filter===f?null:f));
      buttons.set(f,b);b.setAttribute('aria-pressed','false');
      panel.insertBefore(box('item',box('row',el('code','id',f.finding_id),badge(f.contribution)),
        el('h3','',findingTitles[f.rule_id]||pretty(f.rule_id)),p(f.observation),p(f.interpretation),p('Limit — '+f.limitation),b),next);
      count++;
    }
    next.hidden=count>=findings.length;
  }
  addFindings();
  const gaps=report?.assessment.gaps||[];
  if(gaps.length) {
    const gapPanel=box('item',el('h3','','Coverage gaps'));
    if(c.source==='upload' && gaps.some(g=>g.startsWith('threat unavailable'))) {
      gapPanel.append(p('No address list is configured for imports. A missing check cannot rule out a threat.'));
    }
    for(const gap of gaps) gapPanel.append(p(pretty(gap)));
    panel.insertBefore(gapPanel,panel.children[1]);
  }
  const agents=box('card',el('h2','','Agent evidence'));
  const results=report?.results||data?.stages||[];
  for(const stage of results) {
    const d=el('details');d.append(el('summary','',pretty(stage.agent)+' · '+pretty(stage.outcome)));
    if(stage.error_code) d.append(p(pretty(stage.error_code)+' '+stage.missing_inputs.join(', ')));
    let pos=0;
    const more=btn('More observations',append);
    d.append(more);
    function append() {
      for(const o of stage.observations.slice(pos,pos+25)) {
        const label=o.evidence.length>6?o.evidence.length+' events':o.evidence.map(r=>r.event_id).join(', ');
        d.insertBefore(box('item',p(o.description),btn(label,()=>highlight(o))),more);
        pos++;
      }
      more.hidden=pos>=stage.observations.length;
    }
    d.ontoggle=()=>{if(d.open && !pos) append();};
    agents.append(d);
  }
  if(results.length) left.append(agents);
  if(!report) {timeline.append(caseDownload(c));return;}
  const review=box('card');
  review.id='review';right.append(review);
  function renderReview(number) {
    // A revision adds exactly one immutable decision to the previous report.
    const latest=number===report.revision;
    const decisions=report.reviews.slice(0,number-1);
    review.replaceChildren(el('h2','','Human review · revision '+number),
      p(latest?'Decisions are recorded only. No system changes are made.':
               'Read-only history. Select the latest revision to record a decision.'));
    if(!report.recommendations.length) review.append(p('No review required.'));
    for(const rec of report.recommendations) {
      const decision=decisions.find(r=>r.recommendation_id===rec.recommendation_id);
      const label=rec.finding_ids.length<=5?rec.finding_ids.join(', '):rec.finding_ids.length+' findings';
      const block=box('item',box('row',el('small','','Evidence · '+label),badge(decision?.decision||(rec.requires_review?'pending':'not_required'))),p(rec.advice));
      if(decision) block.append(el('small','',date(decision.reviewed_at)),p(decision.note||'No note recorded.'));
      else if(latest && rec.requires_review) {
        const input=el('textarea');input.rows=2;input.maxLength=4096;
        const note=el('label','note','Optional review note'); note.append(input);
        const controls=box('actions');
        async function decide(value) {
          for(const b of controls.children) b.disabled=true;
          try {
            if(/[\r\n]/.test(input.value.trim())) throw new Error('Enter your note on one line.');
            await api('/runs/'+data.id+'/recommendations/'+rec.recommendation_id+'/review','PUT',
              JSON.stringify({decision:value,note:input.value.trim()||null}),{'Content-Type':'application/json'});
            if(v===serial) {await openCase(c.id,data.id);$('review')?.scrollIntoView({block:'nearest'});}
          } finally {for(const b of controls.children) b.disabled=false;}
        }
        controls.append(btn('Approve',()=>decide('approved'),'primary'),btn('Reject',()=>decide('rejected'),'danger'));
        block.append(note,controls);
      }
      review.append(block);
    }
  }
  const links=box('actions');
  function version(n) {
    renderReview(Number(n));
    links.replaceChildren(btn('Offline HTML',()=>readingCopy(c,report,Number(n))));
    for(const fmt of ['json','markdown']) {
      const a=el('a','download',fmt==='json'?'JSON':'Markdown');
      a.append(icon('M12 3v12m-5-5 5 5 5-5M4 16v4h16v-4'));
      a.href=root+'/runs/'+data.id+'/reports/'+n+'?format='+fmt;
      a.download='';links.append(a);
    }
  }
  const chooser=select('Report revision',Array.from({length:report.revision},(_,i)=>{
    const n=report.revision-i;return [n,'Revision '+n+(i===0?' · latest':'')];
  }),version);
  version(report.revision);
  const exports=box('card',el('h2','','Export report'),chooser,links,
    p('Open the HTML report offline on a phone or computer. Downloads can contain sensitive information and remain after deletion.'),caseDownload(c));
  exports.id='exports';right.append(exports);
}
function settings() {
  pausePlayback?.();
  const dialog=document.querySelector('dialog');
  const c=current;
  const pref=el('label','row');
  pref.append(el('strong','','Sample view'),modeSelector());
  $('options').replaceChildren(pref,p('Walkthrough explains each recorded stage after a sample finishes. Report only opens the results immediately.'),
    el('h3','','Local storage'),p('Analysis runs on this computer. The app does not send your logs to an external service.'),
    el('code','mono',config.location),
    p(config.temporary?'Temporary workspace. Cases are removed when the server stops normally.':
      'Saved evidence and report revisions stay here until you remove the import.'),
    p('The local database is unencrypted. Downloaded files are separate copies.'),
    el('small','','Correlation rules · '+config.rules+'   /   Review policy · '+config.policy));
  if(c) {
    const remove=btn('Delete import',()=>{
      const confirm=btn('Confirm permanent deletion',async()=>{
        await api('/imports/'+c.import_id,'DELETE',JSON.stringify({confirm:c.import_id}),{'Content-Type':'application/json'});
        dialog.close(); page=0; newCase();
      },'danger');
      remove.replaceWith(p('This removes every case, run and revision in this import. Downloaded copies remain.'),confirm);
      confirm.focus();
    },'danger');
    $('options').append(el('h3','',source(c.source)+' · '+c.title),remove);
  }
  dialog.showModal();
}
function toggleCases(open) {
  $('rail').classList.toggle('open',open);
  $('shade').hidden=!open;
  $('menu').setAttribute('aria-expanded',String(open));
  document.querySelector('.shell').inert=open;
  if(open) { pausePlayback?.(); $('new').focus(); }
}
function closeCases() {
  toggleCases(false);
  $('menu').focus();
}
$('menu').onclick=()=>toggleCases(true);
$('dismiss').onclick=closeCases;
$('shade').onclick=closeCases;
document.addEventListener('keydown',e=>{
  if(e.key==='/' && !e.metaKey && !e.altKey && !e.ctrlKey && !document.querySelector('dialog').open &&
     !e.target.closest?.('input,textarea,select,[contenteditable]')) {
    e.preventDefault();
    if(window.innerWidth<=850) toggleCases(true);
    $('search').focus();
  }
  if(e.key==='Escape' && $('rail').classList.contains('open') && !document.querySelector('dialog').open) closeCases();
});
window.addEventListener('resize',()=>{
  if(window.innerWidth>850) toggleCases(false);
});
$('filters').onclick=()=>{
  const s=$('status');
  s.hidden=!s.hidden;
  $('filters').setAttribute('aria-expanded',String(!s.hidden));
  if(!s.hidden) s.focus();
  else if(s.value) {s.value='';search();}
};
$('new').onclick=newCase;
$('settings').onclick=settings;
$('local').onclick=settings;
let timer;
function search() {
  clearTimeout(timer); page=0;
  timer=setTimeout(()=>historyList().catch(showError),180);
}
$('search').oninput=search;
$('status').onchange=search;
async function init() {
  try {
    [config,demos]=await Promise.all([api('/settings'),api('/demos')]);
    $('temporary').hidden=!config.temporary;
    $('new').disabled=false;
    $('settings').disabled=false;
    $('local').disabled=false;
    newCase();
  } catch(e) { main.replaceChildren(p('Local workspace unavailable.'),btn('Retry',init));showError(e); }
}
$('new').disabled=true;
$('settings').disabled=true;
init();
