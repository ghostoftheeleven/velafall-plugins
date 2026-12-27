export function createSirenaJobs({db,Worker,HttpError}) {
  const file=db.prepare('PRAGMA database_list').all().find(r=>r.name==='main')?.file;
  let thread=null,active=null,idle=null,closed=false,inline=null;
  const queue=[];
  const busy=()=>new HttpError(503,'Очередь анализа занята. Повторите запрос позже.');
  const stop=()=>{
    clearTimeout(idle);
    const worker=thread;
    thread=null;
    if(worker) void worker.terminate();
  };
  function complete(error,value) {
    if(!active)return;
    const job=active;
    active=null;
    clearTimeout(job.timer);
    if(error) job.reject(error);
    else job.resolve(value);
    drain();
  }
  function drain() {
    if(closed||active) return;
    if(!queue.length){idle=setTimeout(stop,20000);idle.unref();return;}
    clearTimeout(idle);
    active=queue.shift();
    try {
      if(!thread) {
        const module=SIRENA_SHARED_SOURCE+SIRENA_READER_SOURCE;
        const worker=thread=new Worker(new URL('data:text/javascript;base64,'+Buffer.from(module).toString('base64')),{
          workerData:{file},execArgv:[],resourceLimits:{maxOldGenerationSizeMb:128,maxYoungGenerationSizeMb:12,stackSizeMb:3}
        });
        worker.on('message',msg=>{
          if(worker===thread)complete(msg.error ? new HttpError(400,msg.error):null,msg.value);
        });
        const fail=()=>{
          if(worker!==thread)return;
          stop();
          complete(new HttpError(503,'Фоновый анализ прерван. Сузьте период или уменьшите размер выборки.'));
        };
        worker.on('error',fail);
        worker.on('exit',fail);
      }
      active.timer=setTimeout(()=>{
        stop();
        complete(new HttpError(503,'Время фонового анализа исчерпано. Сузьте период.'));
      },10000);
      thread.postMessage({name:active.name,args:active.args});
    } catch {
      stop();
      complete(busy());
    }
  }
  async function run(name,args) {
    if(closed||queue.length>=5)throw busy();
    if(!file){
      inline ||= createSirenaReader(db);
      try {return inline(name,args);}catch(error){throw new HttpError(400,error.message);}
    }
    return new Promise((resolve,reject)=>{queue.push({name,args,resolve,reject});drain();});
  }
  function dispose() {
    closed=true;
    stop();
    for(const job of queue.splice(0))job.reject(busy());
    complete(busy());
  }
  return {run,dispose,busy:()=>closed||!!active||queue.length>0};
}
