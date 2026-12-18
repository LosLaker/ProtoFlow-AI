'use strict'
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto')
const {ModelRegistry,TASKS,redact}=require('./model-service.cjs')
const {validateEndpoint,chatRequest}=require('./core.cjs')
module.exports=function connections(db,root,models){
 const file=path.join(root,'model.key')
 if(!fs.existsSync(file)){
  if(db.prepare('SELECT 1 FROM model_settings LIMIT 1').get())throw Error('请恢复与数据库配套的 model.key')
  fs.writeFileSync(file,crypto.randomBytes(32),{flag:'wx',mode:0o600})
 }
 const key=fs.readFileSync(file)
 if(key.length!==32)throw Error('model.key 格式无效')
 const shared=models.map((m,i)=>({id:'shared-'+i,name:'团队 · '+(m.name||m.model),model:m.model,enabled:true,shared:true,hasKey:!!m.key}))
 function forUser(user){
  const account=user.username
  const read=db.prepare('SELECT registry FROM model_settings WHERE account=?')
  const secure={
   isEncryptionAvailable:()=>true,
   encryptString(value){
    const iv=crypto.randomBytes(12),cipher=crypto.createCipheriv('aes-256-gcm',key,iv)
    cipher.setAAD(Buffer.from(account))
    const bytes=Buffer.concat([cipher.update(value,'utf8'),cipher.final()])
    return Buffer.concat([iv,cipher.getAuthTag(),bytes])
   },
   decryptString(bytes){
    const cipher=crypto.createDecipheriv('aes-256-gcm',key,bytes.subarray(0,12))
    cipher.setAAD(Buffer.from(account));cipher.setAuthTag(bytes.subarray(12,28))
    return Buffer.concat([cipher.update(bytes.subarray(28)),cipher.final()]).toString()
   }
  }
  const registry=new ModelRegistry({
   getSetting(name){
    const row=read.get(account)
    const r=row?JSON.parse(row.registry):{connections:[],routing:{}}
    r.connections.push(...shared)
    for(const task of TASKS)if(!r.connections.some(c=>c.enabled&&c.id===r.routing[task]))r.routing[task]=r.connections.find(c=>c.enabled)?.id||null
    return r
   },
   setSetting(name,r){
    const personal={...r,connections:r.connections.filter(c=>!c.shared)}
    db.prepare('INSERT OR REPLACE INTO model_settings VALUES(?,?)').run(account,JSON.stringify(personal))
   }
  },secure)
  function allowed(endpoint){
   if(user.admin)return
   const admins=db.prepare('SELECT registry FROM model_settings JOIN users ON name=account WHERE admin=1').all()
   const approved=[...models,...admins.flatMap(x=>JSON.parse(x.registry).connections.filter(c=>c.enabled))]
   if(!approved.some(m=>validateEndpoint(m.endpoint)===endpoint))throw Error('请管理员先在设置中保存并启用此 API 地址，然后使用你自己的密钥。')
  }
  function resolve(kind,id){
   const c=registry.resolve(kind==='HTML_REPAIR'?'HTML':kind,id)
   if(c.shared)return {...models[shared.findIndex(x=>x.id===c.id)],id:c.id}
   allowed(c.endpoint)
   return {...c,key:registry.reveal(c)}
  }
  async function call(op,a,b,res){
   try{
    if(op==='models')return registry.public()
    if(op==='routeModel')return registry.route(a,b)
    if(op==='removeModel'){
     if(shared.some(c=>c.id===a))throw Error('团队连接由服务器管理')
     return registry.remove(a)
    }
    const endpoint=validateEndpoint(a.endpoint)
    allowed(endpoint)
    const old=registry.get().connections.find(c=>a.id?c.id===a.id:c.name.toLowerCase()===String(a.name||a.model).trim().toLowerCase())
    if(old?.shared)throw Error('团队连接由服务器管理，请另选连接名称')
    if(old?.encryptedKey&&endpoint!==old.endpoint&&!a.key&&!a.clearKey)throw Error('地址已变更，请重新输入或清除原 Key')
    if(op==='saveModel')return registry.save(a)
    const m=registry.testConfig(a),start=Date.now(),ctrl=new AbortController()
    res.on('close',()=>ctrl.abort())
    try{
     const result=await chatRequest({...m,stream:false,signal:AbortSignal.any([ctrl.signal,AbortSignal.timeout(30000)]),messages:[{role:'user',content:'这是连通性测试。请只回复 OK。'}]})
     return {latency:Date.now()-start,reply:redact(result.text,m.key).slice(0,120)}
    }catch(e){throw Error('请检查 API 地址、密钥和模型名称。'+(e.name==='TimeoutError'?'测试超时':'连接未成功'))}
   }catch(e){throw Object.assign(Error(e.code==='ERR_INVALID_URL'?'请填写完整的 API 地址':e.code?'模型配置处理失败':e.message),{status:400})}
  }
  return {call,resolve}
 }
 return forUser
}
