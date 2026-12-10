// One-off migration: pull the item, link and thread arrays out of the map page into JSON.
const fs=require('fs');const [,,src,out]=process.argv;
const js=fs.readFileSync(src,'utf8').split('<script>').pop().split('</script>')[0];
const grab=(a,b)=>js.slice(js.indexOf(a)+a.length-1,js.indexOf(b));
const S=(n,u)=>[n,u];
const ev=t=>Function('S','return '+t.trim().replace(/;$/,''))(S);
const G=ev(grab('const G={','const ET=')),T=ev(grab('const T=[','const S=')),N=ev(grab('const N=[','const E=[')),E=ev(grab('const E=[','const TH=[')),TH=ev(grab('const TH=[','const esc='));
const items=N.map(n=>({id:n[0],area:n[1],title:n[2],grade:n[3],date:n[4],finding:n[5],response:n[6],sources:n[7].map(([name,url])=>({name,url})),hub:!!n[8],subject:'donald-trump',as_of:'2026-12-06'}));
const types={m:'proven_money_flow',s:'documented_sequence',t:'timing_or_shared_actors',a:'alleged_causation'};
const links=E.map(([from,to,t,why],i)=>({id:'L'+String(i+1).padStart(3,'0'),from,to,type:types[t],why}));
fs.writeFileSync(out,JSON.stringify({schema:1,grades:G,areas:Object.fromEntries(T),items,links,threads:TH.map(([title,summary,ids])=>({title,summary,items:ids}))},null,1));
console.log(items.length,'items',links.length,'links');
