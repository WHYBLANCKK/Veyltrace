'use strict';
// Normalize the public Loghub samples in memory. Never emit account names,
// addresses, hostnames or message text. Each input is a separate server.
function mapSample(name, text) {
  if(!['OpenSSH','Linux'].includes(name)) throw Error('Unknown sample');
  const users=new Map(), sources=new Map();
  function alias(map,key) {
    if(!key) return 0;
    if(!map.has(key)) map.set(key,map.size+1);
    return map.get(key);
  }
  let start;
  return text.trimEnd().split(/\r?\n/).map(line=>{
    const parts=line.match(/^([A-Z][a-z]{2}) +(\d+) (\d\d:\d\d:\d\d) \S+ (.+)$/);
    if(!parts) throw Error('Invalid log header');
    // Preserve elapsed time only. The original syslog omits year and zone.
    const t=Date.parse(parts[2]+' '+parts[1]+' 2000 '+parts[3]+' GMT')/1000;
    if(!Number.isFinite(t)) throw Error('Invalid date');
    start??=t;
    const message=parts[4];
    let kind=0,user,source;
    if(name==='OpenSSH') {
      // Skip PAM duplicate notifications and invalid-user preambles.
      const m=message.match(/^sshd\[\d+\]: (Failed password|Accepted \w+) for (?:invalid user )?(.*?) from (\S+) port /);
      if(m) {
        kind=m[1]==='Failed password'?1:2;
        user=m[2].trim();
        source=m[3];
      }
    } else if(/^sshd\(pam_unix\)\[\d+\]: authentication failure;/.test(message)) {
      kind=1;
      user=message.match(/\buser=(\S+)/)?.[1];
      source=message.match(/\brhost=(\S+)/)?.[1];
    }
    // No DNS resolution or fabricated account assignments.
    const ip=/^(?:\d{1,3}\.){3}\d{1,3}$/.test(source)?source:null;
    return [t-start,kind,alias(users,user),alias(sources,ip)];
  });
}

if(require.main===module) {
  const fs=require('node:fs');
  const [ssh,linux]=process.argv.slice(2);
  if(!ssh||!linux) throw Error('Expected OpenSSH_2k.log and Linux_2k.log');
  process.stdout.write(JSON.stringify({
    OpenSSH:mapSample('OpenSSH',fs.readFileSync(ssh,'utf8')),
    Linux:mapSample('Linux',fs.readFileSync(linux,'utf8'))
  }));
}
