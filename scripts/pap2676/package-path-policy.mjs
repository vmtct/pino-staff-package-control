// PAP-2676: narrowly admit actual Next/OpenNext generated package names.
// Preserve generic CI ZIP name handling; apply this only to package members.
const normal=/^[A-Za-z0-9_.@+() -]+$/;
const param=/^(?:\[(?:\.\.\.)?[A-Za-z_][A-Za-z0-9_]*\]|\[\[\.\.\.[A-Za-z_][A-Za-z0-9_]*\]\])$/;
const chunkToken=/\[\[[A-Za-z_][A-Za-z0-9_]*\]\]|\[(?:[A-Za-z_][A-Za-z0-9_]*|root-of-the-server)\]/g;
const secret=p=>p.split('/').some(x=>/^(?:\.env(?:\.|$)|\.git$|\.npmrc$|\.dev\.vars(?:\.|$)|credentials(?:\.|$)|secrets(?:\.|$)|id_rsa(?:\.|$)|id_ed25519(?:\.|$))|(?:\.pem|\.p12|\.pfx|\.key)$/i.test(x));
const APP='open-next/server-functions/default/.next/server/app';
const CHUNKS='open-next/server-functions/default/.next/server/chunks';
const validSegment=s=>s.length>0&&s!=='.'&&s!=='..'&&!s.endsWith('.')&&!s.endsWith(' ')&&!/^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(s);
export function safePackagePath(p){
 if(typeof p!=='string'||!p||p.length>300||secret(p))return false;
 if(p==='next/build-manifest.json'||p==='next/pap659-build-provenance.json')return true;
 if(!p.startsWith('open-next/'))return false;
 const parts=p.split('/');
 for(let i=0;i<parts.length;i++){
  const s=parts[i],parent=parts.slice(0,i).join('/');
  if(!validSegment(s))return false;
  if(normal.test(s))continue;
  if((parent===APP||parent.startsWith(APP+'/'))&&param.test(s))continue;
  if((parent===CHUNKS||parent===CHUNKS+'/ssr')&&i===parts.length-1&&s.endsWith('.js')&&normal.test(s.replace(chunkToken,'TOKEN')))continue;
  if(s==='$'&&/^open-next\/cache\/[A-Za-z0-9_-]+\/route-cache\/APP_PAGE\/[a-f0-9]{64}$/.test(parent))continue;
  return false;
 }
 return true;
}
export const safePackageArchivePath=p=>p==='package-manifest.json'||safePackagePath(p);
