'use strict'
const fs=require('node:fs'),http=require('node:http'),crypto=require('node:crypto'),path=require('node:path')
const {DatabaseSync}=require('node:sqlite'), lib=require('../frontend/project-library.js'),core=require('./core.cjs'),P=require('./prompts.cjs')
const env=process.env,root=path.resolve(env.DATA_DIR||'data'),port=Number(env.PORT||8080)
const origin=new URL(env.PUBLIC_URL||'http://localhost:'+port).origin
const secure=origin.startsWith('https:')
if(!secure&&!/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin))throw Error('远程访问需要 HTTPS')
fs.mkdirSync(root,{recursive:true,mode:0o700})
const db=new DatabaseSync(path.join(root,'team.sqlite'))
db.exec(fs.readFileSync(__dirname+'/../database/schema.sql','utf8'))
const one=(s,...p)=>db.prepare(s).get(...p),all=(s,...p)=>db.prepare(s).all(...p),run=(s,...p)=>db.prepare(s).run(...p)
const uuid=crypto.randomUUID, now=()=>new Date().toISOString(),json=JSON.stringify
function check(ok,message='无权操作',status=403){if(!ok)throw Object.assign(Error(message),{status})}
function digest(s){return crypto.createHash('sha256').update(s).digest('hex')}
function hash(p,s=uuid()){return s+':'+crypto.scryptSync(p,s,64).toString('hex')}
function add(name,password,admin=0){
 check(/^[a-zA-Z0-9_\u4e00-\u9fff-]{2,32}$/.test(name)&&typeof password==='string'&&password.length>=12&&password.length<=128,'用户名需 2–32 字，密码需 12–128 位',400)
 check(!one('select name from users where name=?',name),'账号已存在',409)
 run('insert into users values(?,?,?)',name,hash(password),admin)
}
if(!one('select name from users limit 1')){
 if(env.ADMIN_PASSWORD)add('admin',env.ADMIN_PASSWORD,1)
 else{
  const seed=new DatabaseSync(__dirname+'/../database/initial.db',{readOnly:true})
  const initial=seed.prepare('select name,hash from users where admin=1').get()
  run('insert into users values(?,?,1)',initial.name,initial.hash)
  seed.close()
 }
}
const models=JSON.parse(env.MODELS_JSON||'[]'),tries=new Map()
const personal=require('./connections.cjs')(db,root,models)
const {StreamRedactor,redact}=require('./model-service.cjs')
function access(id,u,trash=false){
 const r=one('select p.*,m.role from projects p left join members m on p.id=m.project and m.account=? where p.id=?',u,id)
 check(r&&(!r.deleted||trash)&&(r.owner===u||r.role))
 if(r.owner===u)r.role='owner'
 return r
}
function audit(id,u,msg){run('insert into audit values(null,?,?,?,?)',id,u,msg,now())}
function version(id,u,title,body,date=now()){
 run('insert into versions values(?,?,?,?,?,?,?)',uuid(),id,u,String(title).slice(0,300),date,JSON.parse(body).activeSession,body)
}
function save(u,obj,rev,title){
 const id=obj.id
 check(typeof id==='string'&&/^[\w-]{1,80}$/.test(id)&&typeof obj.name==='string'&&obj.name.trim()&&obj.sessions?.length&&Array.isArray(obj.files),'项目格式无效',400)
 lib.validatePackage({format:'forma-local-v2',state:obj},files=>files)
 const body=json(obj)
 check(body.length<=30000000,'项目过大',413)
 db.exec('begin immediate')
 try{
 let next=1
 if(one('select id from projects where id=?',id)){
 const r=access(id,u)
 check(r.role!=='reviewer')
 check(rev===r.rev,'项目已更新，请下载当前草稿后重新打开',409)
 next=r.rev
 if(body!==r.body){
 run('update projects set body=?,rev=rev+1,updated=?,editor=? where id=?',body,now(),u,id)
 next++
 const old=new Map(JSON.parse(r.body).files.map(f=>[f.path,f.content]))
 const changed=obj.files.filter(f=>old.get(f.path)!==f.content).map(f=>f.path)
 audit(id,u,'保存 r'+next+' '+changed.slice(0,8).join('、'))
 }
 }else{
 check(!rev,'项目不存在',409)
 run('insert into projects values(?,?,?,1,?,?,null)',id,u,body,now(),u)
 audit(id,u,'创建项目')
 }
 if(title)version(id,u,title,body)
 db.exec('commit')
 return next
 }catch(e){db.exec('rollback');throw e}
}
function dispatch(op,args,user){
 const u=user.username,[id,b,c]=args
 if(['accounts','resetPassword','disableAccount'].includes(op)){
  check(user.admin)
  if(op==='accounts')return all('select u.name,u.admin,d.name is not null as disabled from users u left join disabled_accounts d on d.name=u.name order by u.admin desc,u.name')
  check(id!==u&&one('select name from users where name=? and admin=0',id))
  if(op==='resetPassword'){
   check(typeof b==='string'&&b.length>=12&&b.length<=128,'密码需 12–128 位',400)
   run('update users set hash=? where name=?',hash(b),id);tries.delete(id)
  }else if(b===true)run('insert or ignore into disabled_accounts values(?)',id)
  else if(b===false)run('delete from disabled_accounts where name=?',id)
  else check(false)
  run('delete from sessions where account=?',id)
  return true
 }
 if(op==='addUser'){check(user.admin);add(id,b);return true}
 if(op==='password'){
 const h=one('select hash from users where name=?',u).hash
 check(hash(id,h.split(':')[0])===h&&b.length>=12&&b.length<=128,'原密码错误或新密码长度不符合要求',400)
 run('update users set hash=? where name=?',hash(b),u);run('delete from sessions where account=?',u);return true
 }
 if(op==='list'||op==='deletedProjects'){
 return all('select p.*,m.role from projects p left join members m on m.project=p.id and m.account=? where (p.owner=? or m.role is not null) order by updated desc',u,u).filter(r=>op==='list'?!r.deleted:r.deleted&&r.owner===u).map(r=>{
 const s=JSON.parse(r.body)
 return {...lib.summarize(s),id:r.id,name:s.name,updated_at:r.updated,deleted_at:r.deleted,owner:r.owner,editor:r.editor,rev:r.rev,role:r.owner===u?'owner':r.role}
 })
 }
 if(op==='activity')return all("select a.created_at,a.account||' · '||a.action action,json_extract(p.body,'$.name') project_name from audit a join projects p on p.id=a.project left join members m on p.id=m.project and m.account=? where p.owner=? or m.role is not null order by a.id desc limit 200",u,u)
 if(op==='save')return save(u,id,b,c)
 if(op==='import'){
 const data=lib.validatePackage(id,core.validateFiles),s=data.state
 s.id=uuid();save(u,s,0,'导入项目')
 for(const v of data.versions)version(s.id,u,v.title,json({...v.state,id:s.id}),v.created_at)
 return s
 }
 const r=access(id,u,op==='recoverProject'),owner=r.owner===u
 switch(op){
 case 'publish':{
  check(owner&&typeof b==='string'&&b.length>0&&b.length<8000000,'仅负责人可发布，页面需小于 800 万字符',403)
  check(c===r.rev,'请刷新后重新发布',409)
  const token=crypto.randomBytes(32).toString('hex')
  run('insert or replace into previews values(?,?,?,?)',id,token,b,now())
  audit(id,u,'发布静态预览');return token
 }
 case 'unpublish':check(owner);run('delete from previews where project=?',id);audit(id,u,'撤销预览');return true
 case 'revision':return {rev:r.rev,editor:r.editor}
 case 'load':return {state:JSON.parse(r.body),rev:r.rev,role:r.role}
 case 'team':return {role:r.role,owner:r.owner,editor:r.editor,rev:r.rev,members:all('select account,role from members where project=?',id),comments:all('select * from comments where project=? order by id desc limit 100',id)}
 case 'comment':check(typeof b==='string'&&b.trim()&&b.length<=2000,'请填写评审意见',400);run('insert into comments values(null,?,?,?,?,?)',id,u,String(c||'').slice(0,200),b,now());return true
 case 'share':
 check(owner&&u!==b)
 check(one('select name from users where name=?',b),'用户不存在，请先由管理员添加账号',400)
 if(c==='remove')run('delete from members where account=? and project=?',b,id)
 else{check(['editor','reviewer'].includes(c));run('insert or replace into members values(?,?,?)',id,b,c)}
 audit(id,u,'成员 '+b+' · '+c);return true
 case 'deleteProject':case 'recoverProject':
 check(owner);run('delete from previews where project=?',id);run('update projects set deleted=?,rev=rev+1 where id=?',op==='deleteProject'?now():null,id);audit(id,u,op==='deleteProject'?'移入回收站':'恢复项目');return true
 case 'logs':return all('select account,action,created_at from audit where project=? order by id desc limit 200',id)
 case 'versions':return all('select id,account,title,created_at,session_id from versions where project=? order by created_at desc',id)
 case 'zip':{
 const s=JSON.parse(r.body),zip=new (require('jszip'))()
 for(const f of core.validateFiles(s.files)){
 const content=/\.html$/i.test(f.path)?require('../frontend/prototype-interactions.js').exportHtml(f.content,{page:f.path,url:f.path,interactions:s.interactions||[]}):f.content
 zip.file(f.path,content)
 }
 const history=all('select title,created_at,body from versions where project=? order by created_at desc limit 500',id).map(x=>({title:x.title,created_at:x.created_at,state:JSON.parse(x.body)}))
 const bundle=require('./project-transfer.cjs').prepare(s,history)
 zip.file('lf-project.json',bundle.manifest)
 zip.file('lf-relations.json',bundle.relations)
 return zip.generateAsync({type:'base64'})
 }
 case 'export':return {format:'forma-local-v2',state:JSON.parse(r.body),versions:all('select title,created_at,body from versions where project=? order by created_at desc limit 500',id).map(x=>({title:x.title,created_at:x.created_at,state:JSON.parse(x.body)}))}
 case 'restore':case 'restoreProject':{
 check(owner||op==='restore'&&r.role==='editor')
 const v=one('select * from versions where id=? and project=?',b,id);check(v&&r.rev===c,'版本已变化，请刷新',409)
 const saved=JSON.parse(v.body),before=JSON.parse(r.body)
 const s=op==='restore'&&before.workspaceVersion?require('../frontend/session-workspaces.js').restoreActive(before,saved):saved
 version(id,u,'恢复前备份',r.body)
 return {state:s,rev:save(u,s,c,'恢复 '+v.title)}
 }
 default:check(false,'未知操作',404)
 }
}
async function generation(a,user,res){
 check(access(a.projectId,user.username).role!=='reviewer')
 let m
 try{m=personal(user).resolve(a.kind,a.kind==='HTML_REPAIR'?a.connectionId:null)}catch{check(false,'请检查当前任务的模型连接及 API 地址授权',400)}
 const system=({HTML:P.PROTOTYPE_SYSTEM_PROMPT+P.interactionPrompt(a.interactionMode),HTML_REPAIR:P.REPAIR_SYSTEM_PROMPT,PRD:P.PRD_SYSTEM_PROMPT,ANNOTATIONS:P.ANNOTATION_SYSTEM_PROMPT})[a.kind]
 check(typeof system==='string'&&Array.isArray(a.messages))
 const ctrl=new AbortController()
 let timer
 function tick(){clearTimeout(timer);timer=setTimeout(()=>ctrl.abort(),240000)}
 tick();res.on('close',()=>ctrl.abort())
 res.setHeader('Content-Type','application/x-ndjson');res.setHeader('X-Accel-Buffering','no')
 const emit=data=>res.write(json(data)+'\n')
 try{
 const filter=new StreamRedactor(m.key,chunk=>emit({chunk}))
 const result=await core.chatRequest({...m,messages:[{role:'system',content:system},...a.messages],signal:ctrl.signal,onActivity:tick,onDelta:chunk=>filter.push(chunk)})
 filter.finish();emit({result:{...result,text:redact(result.text,m.key),model:m.model,runId:a.runId,connectionId:m.id}})
 }catch{emit({error:'模型请求失败，请检查服务端模型配置或超时情况'})}finally{clearTimeout(timer);res.end()}
}
async function files(op,a){
 if(op==='word'){
 const {Document,Packer,Paragraph}=require('docx')
 return (await Packer.toBuffer(new Document({sections:[{children:a.split('\n').map(text=>new Paragraph(text))}]}))).toString('base64')
 }
 check(['.docx','.xlsx'].includes(a.ext))
 const tmp=path.join(root,uuid()+a.ext)
 try{fs.writeFileSync(tmp,Buffer.from(a.data,'base64'));return (await core.extractFile(tmp)).slice(0,300000)}finally{fs.rmSync(tmp,{force:true})}
}
const server=http.createServer(async(req,res)=>{
 res.setHeader('Cache-Control','no-store');res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('X-Frame-Options','DENY')
 try{
 const url=new URL(req.url,origin).pathname
 const token=digest((req.headers.cookie||'').match(/(?:^|; )lf_session=([a-f0-9]+)/)?.[1]||'')
 const user=one('select name username,admin from users join sessions on name=account where token=? and expires>? and account not in (select name from disabled_accounts)',token,Date.now())
 if(req.method==='GET'){
 if(url==='/admin.html'||url==='/admin.js'){check(user?.admin)}
 if(url.startsWith('/preview/')){
 const row=one('select html from previews join projects on projects.id=previews.project where token=? and deleted is null',url.slice(9))
 check(row,'预览不存在或已撤销',404)
 res.setHeader('Content-Type','application/json');return res.end(json(row))
 }
 if(url==='/health')return res.end('ok')
 const name=url==='/'?'index.html':url.slice(1)
 check(/^(?:(?:index|admin)\.html|[\w-]+\.(?:css|js))$/.test(name)&&fs.existsSync(__dirname+'/../frontend/'+name),'不存在',404)
 res.setHeader('Content-Type',({html:'text/html',js:'text/javascript',css:'text/css',svg:'image/svg+xml',png:'image/png',ico:'image/x-icon'})[name.split('.').pop()]+'; charset=utf-8')
 return fs.createReadStream(__dirname+'/../frontend/'+name).pipe(res)
 }
 check(req.method==='POST'&&url==='/api'&&req.headers.origin===origin&&req.headers['content-type']==='application/json')
 res.setHeader('Content-Type','application/json')
 let size=0,chunks=[]
 for await(const chunk of req){size+=chunk.length;check(size<=64*1024*1024,'请求超过 64 MB',413);chunks.push(chunk)}
 const {op,args=[]}=JSON.parse(Buffer.concat(chunks).toString());check(Array.isArray(args))
 const send=x=>res.end(json(x??null))
 if(op==='authStatus')return send(user)
 if(op==='login'){
 const {username,password}=args[0]
 const bucket=String(username).slice(0,32),t=tries.get(bucket)
 check(!t||t.until<Date.now()||t.count<8,'请稍后再试',429)
 const r=one('select * from users where name=?',username)
 if(!r||one('select name from disabled_accounts where name=?',username)||typeof password!=='string'||password.length>128||hash(password,r.hash.split(':')[0])!==r.hash){
 tries.set(bucket,!t||t.until<Date.now()?{until:Date.now()+300000,count:1}:{...t,count:t.count+1});return send(null)
 }
 tries.delete(bucket)
 const raw=crypto.randomBytes(32).toString('hex')
 run('delete from sessions where expires<=? or token=?',Date.now(),token)
 run('insert into sessions values(?,?,?)',digest(raw),username,Date.now()+43200000)
 res.setHeader('Set-Cookie','lf_session='+raw+'; Path=/; HttpOnly; SameSite=Strict; Max-Age=43200'+(secure?'; Secure':''))
 return send({username,admin:r.admin})
 }
 check(user,'登录已过期，请重新登录',401)
 if(op==='logout'){run('delete from sessions where token=?',token);return send(true)}
 if(op==='prompts')return send({prototype:P.PROTOTYPE_SYSTEM_PROMPT,prd:P.PRD_SYSTEM_PROMPT,annotations:P.ANNOTATION_SYSTEM_PROMPT})
 if(['models','saveModel','removeModel','routeModel','testConnection'].includes(op))return send(await personal(user).call(op,args[0],args[1],res))
 if(op==='generate')return await generation(args[0],user,res)
 if(op==='word'||op==='office')return send(await files(op,args[0]))
 send(await dispatch(op,args,user))
 }catch(e){if(res.headersSent)return res.end();res.statusCode=e.status||400;res.end(json({error:e.status?e.message:'操作失败，请检查文件格式或请求参数'}))}
})
server.listen(port,env.HOST||'127.0.0.1',()=>console.log('Team '+origin))
