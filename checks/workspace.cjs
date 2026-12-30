// Run through python -m checks.workspace. Only the DOM and transport are simulated.
'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const readline=require('node:readline');
const {JSDOM}=require('jsdom');
const origin='http://127.0.0.1';
const pending=new Map();
const lines=readline.createInterface({input:process.stdin});
let sequence=0;
lines.on('line',line=>{
  const {id,status,headers,text}=JSON.parse(line);
  pending.get(id)(new Response(status===204?null:text,{status,headers}));
  pending.delete(id);
});
async function request(path,{method='GET',headers={},body=''}={}) {
  const url=new URL(path,origin);
  assert.equal(url.origin,origin);
  const bytes=typeof body==='string'?Buffer.from(body):Buffer.from(await body.arrayBuffer());
  const id=++sequence;
  const packet={id,method,path:url.pathname+url.search,headers:{...headers,Origin:origin},
    body:bytes.toString('base64')};
  return new Promise(resolve=>{
    pending.set(id,resolve);
    process.stdout.write(JSON.stringify(packet)+'\n');
  });
}
class Stream {
  constructor(url) {
    request(url).then(async response=>{
      if(this.closed) return;
      assert.equal(response.status,200);
      assert.match(response.headers.get('content-type'),/^text\/event-stream/);
      this.onopen();
      for(const line of (await response.text()).split('\n')) {
        if(this.closed) return;
        if(line.startsWith('data: ')) this.onmessage({data:line.slice(6)});
      }
    });
  }
  close(){this.closed=true;}
}

async function run() {
  const dom=new JSDOM(await (await request('/')).text(),{url:origin,runScripts:'outside-only'});
  const w=dom.window, doc=w.document;
  w.fetch=request;
  w.EventSource=Stream;
  w.scrollTo=()=>{};
  w.HTMLElement.prototype.scrollIntoView=()=>{};
  w.HTMLDialogElement.prototype.showModal=function(){this.open=true;};
  w.HTMLDialogElement.prototype.close=function(){this.open=false;};
  const one=s=>doc.querySelector(s);
  const all=s=>Array.from(doc.querySelectorAll(s));
  const find=name=>all('button').find(b=>b.textContent.trim()===name);
  const click=name=>{const b=find(name);assert(b,'Missing '+name);b.click();};
  const until=async(pred,label)=>{
    for(let i=0;i<500;i++) {
      if(pred()) return;
      if(!one('#message').hidden) throw Error(one('#message').textContent);
      await new Promise(r=>setTimeout(r,10));
    }
    throw Error('Timed out waiting for '+label);
  };
  const input=(node,value)=>{
    node.value=value;
    node.dispatchEvent(new w.Event('input'));
  };
  const change=(node,value)=>{
    node.value=value;
    node.dispatchEvent(new w.Event('change'));
  };
  const upload=async(name,text)=>{
    const f=new w.File([text],name);
    const picker=one('input[type=file]');
    Object.defineProperty(picker,'files',{value:[f],configurable:true});
    await picker.onchange();
  };
  // Capture the browser-only downloads without writing case data to disk.
  const blobs=new Map();
  w.URL.createObjectURL=blob=>{
    const url='blob:fixture-'+blobs.size;
    blobs.set(url,blob);
    return url;
  };
  w.URL.revokeObjectURL=url=>blobs.delete(url);
  const download=async(name,suffix)=>{
    let saved;
    doc.addEventListener('click',function intercept(e){
      if(!e.target.download) return;
      e.preventDefault();
      doc.removeEventListener('click',intercept);
      saved=e.target;
    });
    click(name);
    assert(saved?.download.endsWith(suffix),name+' '+one('#message').textContent);
    return blobs.get(saved.href).text();
  };
  const exportsFor=async(revision,decision)=>{
    const [json,md]=await Promise.all(all('#exports a').map(a=>request(a.href)));
    for(const res of [json,md]) {
      assert.equal(res.status,200);
      assert.match(res.headers.get('content-disposition'),/filename="veyltrace-/);
    }
    const report=await json.json(), markdown=await md.text();
    assert.equal(report.revision,revision);
    assert.equal(report.reviews[0]?.decision??'pending',decision);
    assert(markdown.includes('Veyltrace investigation · revision '+revision));
    assert(markdown.includes(decision));
    const ids=report.snapshot.events.map(e=>e.ref.event_id);
    assert.deepEqual(ids,all('.event code').map(n=>n.textContent));
    for(const id of ids) assert(markdown.includes(id));
    const html=await download('Offline HTML','-v'+revision+'.html');
    const page=new w.DOMParser().parseFromString(html,'text/html');
    assert(!page.querySelector('script,iframe,img,link,[src],[href],form'));
    assert(page.querySelector('meta[http-equiv]').content.includes("default-src 'none'"));
    assert(page.querySelector('meta[name=viewport]').content.includes('width=device-width'));
    assert(page.body.textContent.includes('Priority · '));
    assert(page.body.textContent.includes('Evidence timeline'));
    assert(page.body.textContent.includes('Human review'));
    assert.equal(page.querySelectorAll('h3').length,
      ids.length+report.findings.length+report.recommendations.length+Number(report.assessment.gaps.length>0));
    for(const finding of report.findings) assert(page.body.textContent.includes(finding.limitation));
    assert(page.body.textContent.includes('Revision '+revision));
    assert(page.body.textContent.includes(report.run.ref.run_id));
    assert.equal(page.body.textContent.includes('Reviewed sample'),revision===2);
    for(const id of ids) assert(page.body.textContent.includes(id+' · '));
    for(const review of report.reviews) assert(page.body.textContent.includes(review.note));
    return report;
  };
  try {
    assert.equal(one('.brand').firstElementChild.alt,'');
    assert.equal((await request(one('.brand img').src)).status,200);
    const css=doc.createElement('style');
    css.textContent=await (await request(one('link[rel=stylesheet]').href)).text();
    doc.head.append(css);
    assert(css.sheet.cssRules.length>0);
    w.eval(await (await request(one('script').src)).text());
    await until(()=>one('.scenario'),'initialization');
    assert.match(doc.title,/Veyltrace/);
    assert(!one('#temporary').hidden);
    doc.dispatchEvent(new w.KeyboardEvent('keydown',{key:'/'}));
    assert.equal(doc.activeElement,one('#search'));
    const expected=[6,2,2,2];
    for(const [index,count] of expected.entries()) {
      const sample=all('.scenario')[index];
      const title=sample.querySelector('strong').textContent;
      sample.click();
      await until(()=>one('.walkContent'),'guided sample');
      assert.equal(all('.eventLine').length,count);
      click('Pause');
      const stageButtons=all('.walkSteps button');
      assert.equal(stageButtons.length,7);
      for(const b of stageButtons) {
        b.click();
        assert.equal(b.getAttribute('aria-current'),'step');
        assert(one('.walkContent h2').textContent);
      }
      click('Finish');
      await until(()=>one('#review'),'demo report');
      assert.equal(one('h1').textContent,title);
      one('textarea').value='Draft note';
      click('Replay stages');
      click('Open report');
      assert.equal(one('textarea').value,'Draft note');
      assert.equal(all('[aria-label="Investigation run"] option').length,1);
      assert.equal(all('.event').length,count);
      assert.equal(one('.progress').open,false);
      one('.progress summary').click();
      assert(one('.progress').open);
      assert.equal(all('.step[data-state=completed]').length,7);
      const report=await exportsFor(1,'pending');
      assert.equal(report.assessment.urgency,index?'review':'urgent');
      const portable=await download('Download case JSON','.json');
      const rows=JSON.parse(portable);
      assert.deepEqual(rows.map(e=>e.event_id),report.snapshot.events.map(e=>e.ref.event_id));
      assert.equal(rows[0].severity,report.snapshot.events[0].source_severity??undefined);
      if(index===0) {
        input(one('.eventSearch'),'E05');
        assert.equal(all('.event').length,1);
        assert.equal(one('.event code').textContent,'E05');
        assert.equal(await download('Download case JSON','.json'),portable);
        input(one('.eventSearch'),'no such device');
        assert.equal(all('.event').length,0);
        one('#findings .item button').click();
        assert.equal(all('.event.hit').length,6);
        input(one('.eventSearch'),'203.0.113.28');
        assert.equal(all('.event.hit').length,1);
        click('Show all events ×');
        assert.equal(all('.event').length,6);
      }
      const decision=index%2?'rejected':'approved';
      one('textarea').value='Reviewed sample '+index+' <img> & text';
      click(index%2?'Reject':'Approve');
      await until(()=>one('#review .'+decision),'saved decision');
      assert.equal((await exportsFor(2,decision)).reviews[0].note,'Reviewed sample '+index+' <img> & text');
      change(one('#exports select'),'1');
      click('Replay stages');
      click('Open report');
      assert.equal(one('#exports select').value,'1');
      await exportsFor(1,'pending');
      assert(!find('Approve'));
      click('New investigation');
      await upload('case.json',portable);
      assert(one('.preview').textContent.includes(count+' valid records · 1 case'));
      if(index===0) {
        click('Import records');
        await until(()=>find('Start investigation'),'reopened case');
        assert.equal(all('.event').length,count);
        assert.equal(await download('Download case JSON','.json'),portable);
        click('Start investigation');
        await until(()=>one('#review'),'fresh analysis of the exported events');
        const fresh=await exportsFor(1,'pending');
        assert.equal(fresh.source,'upload');
        assert.notEqual(fresh.snapshot.ref.case_id,report.snapshot.ref.case_id);
        assert.equal(fresh.reviews.length,0);
        assert.equal(fresh.findings[0].rule_id,report.findings[0].rule_id);
        click('Settings & local data');
        click('Delete import');
        click('Confirm permanent deletion');
        await until(()=>one('.scenario'),'reopened case removed');
      }
    }
    one('#local').click();
    assert(one('dialog').open);
    change(one('dialog .mode'),'report');
    assert.equal(one('main .mode').value,'report');
    one('dialog').close();
    one('.scenario').click();
    await until(()=>one('#review'),'direct report');
    assert(!one('.walk'));
    click('Settings & local data');
    click('Delete import');
    click('Confirm permanent deletion');
    await until(()=>one('.scenario'),'temporary sample removed');
    assert.equal(one('.mode').value,'report');
    await upload('bad.json','[{}]');
    assert(one('.alert') && !find('Import records'));
    for(const ext of ['csv','json']) {
      const name='database.'+ext;
      await upload(name,fs.readFileSync(__dirname+'/../docs/examples/'+name));
      assert.match(one('.preview').textContent,/2 valid records · 1 case/);
      click('Import records');
      await until(()=>find('Start investigation'),'imported case');
      click('Start investigation');
      await until(()=>one('#review'),'import report');
      assert(one('.progress .partial'));
      assert.match(one('#findings').textContent,/No address list/);
      assert.equal((await exportsFor(1,'pending')).source,'upload');
      click('Settings & local data');
      click('Delete import');
      click('Confirm permanent deletion');
      await until(()=>one('.scenario'),'confirmed deletion');
    }
    input(one('#search'),'Database access');
    await until(()=>all('#history button').length===1 && one('#history button').textContent.includes('Database access'),'filtered history');
    one('#history button').click();
    await until(()=>one('#review .rejected'),'history restore');
    click('Run again');
    await until(()=>find('Approve'),'second investigation');
    assert.equal(all('[aria-label="Investigation run"] option').length,2);
    const history=await (await request('/api/v1/cases')).json();
    assert.equal(history.cases.length,4);
    console.error('PASS: Veyltrace UI → API → SQLite, four demos, evidence search, JSON and CSV imports, invalid preview, review decisions, 2 revisions, JSON, Markdown, offline HTML, case re-import, deletion, history and repeat run');
  } finally {w.close();}
}
run().catch(err=>{console.error(err);process.exitCode=1;}).finally(()=>{
  lines.close();
  process.stdin.pause();
});
