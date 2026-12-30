// Local fixture only. Exercise dropped, closed and out-of-sequence streams.
const saved = new Map(), replayRuns = new Map();
window.fetch = async (endpoint, options={}) => {
  const url = new URL(endpoint,'http://127.0.0.1');
  const [,op,id,path] = url.pathname.slice(7).split('/');
  const reply = data => Response.json(data);
  if(op==='settings') return reply({session:'replay',location:'Temporary replay',limit:5242880,policy:'triage-1',rules:'chains-2'});
  if(op==='demos') return reply(fixture.demos);
  if(op==='imports') {
    const key=url.searchParams.get('demo') || (options.headers['Content-Type']==='text/csv'?'multi':'example');
    const entries=fixture.records.filter(d=>d.demo===key);
    const batch=entries[0].imported;
    if(url.searchParams.has('preview')) return reply({count:batch.count,cases:batch.cases.length});
    for(const item of entries) {
      if(!saved.has(item.case.id)) saved.set(item.case.id,{...item,used:[]});
    }
    return reply(batch);
  }
  if(op==='cases'&&!id) return reply({cases:fixture.history.cases.filter(c=>saved.has(c.id))});
  if(op==='cases') {
    const item=saved.get(id);
    if(path==='runs'){
      const run=item.runs[item.used.length%2];
      item.used.unshift(run.initial.id);
      replayRuns.set(run.initial.id,{...run,live:true,review:false});
      return reply({run_id:run.initial.id});
    }
    return reply({...item.case,runs:item.used.map(rid=>item.case.runs.find(x=>x.id===rid))});
  }
  if(op==='runs'){
    const r=replayRuns.get(id);
    if(path==='recommendations'){r.review=true;return reply({revision:2});}
    if(r.live)return reply({...r.initial,report:null,state:'running',progress:r.initial.progress.slice(0,3)});
    return reply(r.review?r.approved:r.initial);
  }
  throw Error('Unexpected replay route');
};
let drop=true;
window.EventSource=class {
  constructor(url){
    const r=replayRuns.get(url.split('/')[4]);
    if(drop){drop=false;setTimeout(()=>{if(!this.closed)this.onerror();},100);}
    else setTimeout(()=>{
      if(this.closed)return;
      this.onopen();
      r.live=false;
      // Force two different recovery paths after the server finishes.
      if(window.streamFault==='closed'){
        this.readyState=2;
        this.onerror();
        return;
      }
      const skip=window.streamFault==='gap'?4:3;
      for(const e of r.initial.progress.slice(skip)){
        if(this.closed) return;
        this.onmessage({data:JSON.stringify(e)});
      }
    },150);
  }
  close(){this.closed=true;}
};
